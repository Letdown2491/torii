// Package store opens and configures the embedded event store.
package store

import (
	"fmt"
	"iter"
	"log"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore"
	"fiatjaf.com/nostr/eventstore/lmdb"
	rawlmdb "github.com/PowerDNS/lmdb-go/lmdb"
)

// OpenLMDB creates (if needed) and initializes an LMDB event store at dir.
// mapSize is the maximum size the memory-mapped DB may grow to; it must exceed
// the on-disk data size or writes fail with MDB_MAP_FULL.
func OpenLMDB(dir string, mapSize int64) (*lmdb.LMDBBackend, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("creating data dir %s: %w", dir, err)
	}
	db := &lmdb.LMDBBackend{Path: dir, MapSize: mapSize}
	if err := db.Init(); err != nil {
		return nil, fmt.Errorf("initializing lmdb at %s: %w", dir, err)
	}
	return db, nil
}

// Compaction thresholds. LMDB never returns freed pages to the OS — it only
// reuses them internally — so a store churned by retention pruning and
// replaceable-event rewrites accumulates dead pages that inflate the file well
// past the live data. Compaction rewrites the file without those pages.
const (
	compactFloorBytes = 256 << 20        // don't bother below this file size
	compactFreeRatio  = 0.5              // compact once >=50% of allocated pages are dead
	compactLockWait   = 60 * time.Second // how long to poll for a quiet moment before deferring
	compactPauseWarn  = 3 * time.Second  // log the store pause loudly once the copy blocks access this long
)

// Handle is a swappable wrapper around the LMDB event store. It implements
// eventstore.Store by forwarding every operation to the current backend under a
// read lock, which lets Compact swap in a freshly defragmented database file
// without a process restart: all consumers keep querying through the Handle and
// never observe the underlying pointer change.
type Handle struct {
	mu      sync.RWMutex
	b       *lmdb.LMDBBackend
	dir     string
	mapSize int64
}

var _ eventstore.Store = (*Handle)(nil)

// OpenHandle opens the LMDB store at dir behind a swappable Handle, compacting
// first if the file is bloated (safe here because nothing else has it open yet).
func OpenHandle(dir string, mapSize int64, logger *log.Logger) (*Handle, error) {
	recoverSwap(dir) // clean up after a crash mid-compaction
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("creating data dir %s: %w", dir, err)
	}
	if fileBytes(dir) >= compactFloorBytes {
		if before, after, ok, err := maybeCompactDir(dir, mapSize, compactFreeRatio); err != nil {
			logger.Printf("store: startup compaction skipped: %v", err)
		} else if ok {
			logger.Printf("store: compacted on startup %s -> %s (reclaimed %s)",
				humanMB(before), humanMB(after), humanMB(before-after))
		}
	}
	b, err := OpenLMDB(dir, mapSize)
	if err != nil {
		return nil, err
	}
	return &Handle{b: b, dir: dir, mapSize: mapSize}, nil
}

// Init is a no-op: OpenHandle already initialized the backend, and we own its
// lifecycle. (khatru never calls this for a store it didn't init, but the
// interface requires it.)
func (h *Handle) Init() error { return nil }

func (h *Handle) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.b.Close()
}

// QueryEvents holds the read lock for the whole iteration so a concurrent
// Compact (which needs the write lock) waits for in-flight queries to drain
// before closing the backend.
func (h *Handle) QueryEvents(filter nostr.Filter, maxLimit int) iter.Seq[nostr.Event] {
	return func(yield func(nostr.Event) bool) {
		h.mu.RLock()
		defer h.mu.RUnlock()
		for ev := range h.b.QueryEvents(filter, maxLimit) {
			if !yield(ev) {
				return
			}
		}
	}
}

func (h *Handle) SaveEvent(e nostr.Event) error {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.b.SaveEvent(e)
}

func (h *Handle) ReplaceEvent(e nostr.Event) ([]nostr.Event, error) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.b.ReplaceEvent(e)
}

func (h *Handle) DeleteEvent(id nostr.ID) error {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.b.DeleteEvent(id)
}

func (h *Handle) CountEvents(f nostr.Filter) (uint32, error) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.b.CountEvents(f)
}

// MaybeCompact compacts the store in place if it has accumulated enough dead
// pages, swapping in a defragmented file without a restart. Compaction copies the
// whole live data set (mdb_env_copy2 with MDB_CP_COMPACT) while the exclusive lock
// is held, so ALL store access — client REQs, dashboard reads, ingestion writes —
// pauses for the copy's duration: sub-second near the size floor, but seconds to
// tens of seconds on a multi-GB live set. The pause can't be avoided with this
// backend (its env is unexported, so we can't copy-compact the live env under a
// read lock), so instead it is bounded and made observable: only when actually
// bloated (>=50% dead pages past the floor), only in a quiet moment (tryLockUntil
// never parks readers behind the writer), with the pause logged. Returns whether
// it compacted and the before/after sizes.
func (h *Handle) MaybeCompact(logger *log.Logger) (compacted bool, before, after int64) {
	if fileBytes(h.dir) < compactFloorBytes {
		return false, 0, 0
	}
	// Acquire the exclusive lock with TryLock rather than a blocking Lock: a
	// blocking Lock would make Go's RWMutex park all *new* readers behind the
	// pending writer, so a single long in-flight query (e.g. a full-DB negentropy
	// reconcile) would freeze all ingestion and dashboard reads until it drained.
	// Instead we poll for a quiet moment and, if the store stays busy, defer
	// compaction to the next cycle — readers keep flowing the whole time.
	if !h.tryLockUntil(compactLockWait) {
		logger.Printf("store: compaction deferred: store busy (will retry next cycle)")
		return false, 0, 0
	}
	defer h.mu.Unlock()

	h.b.Close() // release the env so the file can be inspected and swapped
	start := time.Now()
	before, after, ok, err := maybeCompactDir(h.dir, h.mapSize, compactFreeRatio)
	pause := time.Since(start)

	b, oerr := OpenLMDB(h.dir, h.mapSize)
	if oerr != nil {
		// The compacted file is intact at h.dir; a restart will reopen it.
		logger.Fatalf("store: FATAL could not reopen store after compaction: %v", oerr)
	}
	h.b = b

	if err != nil {
		logger.Printf("store: compaction check failed: %v", err)
		return false, 0, 0
	}
	if ok {
		msg := "store: compacted %s -> %s (reclaimed %s); store paused %s during the copy"
		if pause > compactPauseWarn {
			msg = "store: WARNING compacted %s -> %s (reclaimed %s); store was PAUSED %s during the copy " +
				"(all reads and writes blocked) — a large live set makes this unavoidable with LMDB compaction"
		}
		logger.Printf(msg, humanMB(before), humanMB(after), humanMB(before-after), pause.Round(time.Millisecond))
	}
	return ok, before, after
}

// tryLockUntil polls for the exclusive lock without parking new readers behind a
// pending writer, giving up after d. Returns true if the lock was acquired.
func (h *Handle) tryLockUntil(d time.Duration) bool {
	deadline := time.Now().Add(d)
	for {
		if h.mu.TryLock() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// maybeCompactDir inspects the LMDB at dir (which must NOT be open elsewhere)
// and, if its dead-page ratio meets minFreeRatio, rewrites it compacted via an
// atomic directory swap. The original is preserved until the new file is in
// place, so a crash at any point leaves a recoverable copy.
func maybeCompactDir(dir string, mapSize int64, minFreeRatio float64) (before, after int64, compacted bool, err error) {
	before = fileBytes(dir)
	alloc, used, err := pageBytes(dir, mapSize)
	if err != nil {
		return before, before, false, err
	}
	if alloc <= 0 || float64(alloc-used)/float64(alloc) < minFreeRatio {
		return before, before, false, nil
	}

	// Free-space guard: compaction writes a full second copy of the live data
	// (~used bytes) before swapping, so a nearly-full disk would fail the copy
	// partway and, worse, could wedge the whole system. Require the compacted
	// footprint plus a 20% margin to be available; skip (not an error) otherwise
	// so the next pass retries once space frees up. If statfs itself fails we
	// proceed rather than block compaction forever on an unreadable mount.
	if avail, err := availableBytes(dir); err == nil {
		need := used + used/5
		if avail < need {
			return before, before, false, nil
		}
	}

	tmp := dir + ".compact"
	old := dir + ".old"
	_ = os.RemoveAll(tmp)
	_ = os.RemoveAll(old)
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		return before, before, false, err
	}
	if err := copyCompact(dir, tmp, mapSize); err != nil {
		_ = os.RemoveAll(tmp)
		return before, before, false, fmt.Errorf("compact copy: %w", err)
	}
	if err := os.Rename(dir, old); err != nil {
		_ = os.RemoveAll(tmp)
		return before, before, false, err
	}
	if err := os.Rename(tmp, dir); err != nil {
		_ = os.Rename(old, dir) // restore
		return before, before, false, err
	}
	_ = os.RemoveAll(old)
	after = fileBytes(dir)
	return before, after, true, nil
}

// copyCompact writes a defragmented copy of the LMDB at srcDir into dstDir using
// mdb_env_copy2 with MDB_CP_COMPACT (which omits free pages and renumbers).
func copyCompact(srcDir, dstDir string, mapSize int64) error {
	env, err := rawlmdb.NewEnv()
	if err != nil {
		return err
	}
	defer env.Close()
	env.SetMaxDBs(12)
	if mapSize > 0 {
		env.SetMapSize(mapSize)
	}
	if err := env.Open(srcDir, rawlmdb.Readonly|rawlmdb.NoTLS, 0o644); err != nil {
		return err
	}
	return env.CopyFlag(dstDir, rawlmdb.CopyCompact)
}

// pageBytes reports the allocated (high-water) and live (in-use) byte counts of
// the LMDB at dir, opening it read-only. free = alloc - used is the reclaimable
// dead space.
func pageBytes(dir string, mapSize int64) (alloc, used int64, err error) {
	env, err := rawlmdb.NewEnv()
	if err != nil {
		return 0, 0, err
	}
	defer env.Close()
	env.SetMaxDBs(64)
	if mapSize > 0 {
		env.SetMapSize(mapSize)
	}
	if err := env.Open(dir, rawlmdb.Readonly|rawlmdb.NoTLS, 0o644); err != nil {
		return 0, 0, err
	}
	info, err := env.Info()
	if err != nil {
		return 0, 0, err
	}
	st, err := env.Stat()
	if err != nil {
		return 0, 0, err
	}
	ps := int64(st.PSize)
	err = env.View(func(txn *rawlmdb.Txn) error {
		txn.RawRead = true
		root, err := txn.OpenRoot(0)
		if err != nil {
			return err
		}
		cur, err := txn.OpenCursor(root)
		if err != nil {
			return err
		}
		defer cur.Close()
		var names []string
		for {
			k, _, e := cur.Get(nil, nil, rawlmdb.Next)
			if e != nil {
				break
			}
			names = append(names, string(k))
		}
		for _, name := range names {
			dbi, e := txn.OpenDBI(name, 0)
			if e != nil {
				continue
			}
			s, e := txn.Stat(dbi)
			if e != nil {
				continue
			}
			used += int64(s.BranchPages+s.LeafPages+s.OverflowPages) * ps
		}
		return nil
	})
	alloc = (int64(info.LastPNO) + 1) * ps
	return alloc, used, err
}

// recoverSwap restores a database left half-swapped by a crash during
// compaction: if the live dir is gone but the pre-swap backup survives, move it
// back; then clear any stale temp/backup dirs.
func recoverSwap(dir string) {
	if !exists(dir) && exists(dir+".old") {
		_ = os.Rename(dir+".old", dir)
	}
	_ = os.RemoveAll(dir + ".compact")
	_ = os.RemoveAll(dir + ".old")
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// availableBytes returns the free space (bytes available to an unprivileged
// process) on the filesystem holding dir, via statfs.
func availableBytes(dir string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

func fileBytes(dir string) int64 {
	fi, err := os.Stat(filepath.Join(dir, "data.mdb"))
	if err != nil {
		return 0
	}
	return fi.Size()
}

// DirBytes returns the actual on-disk bytes used under dir (sparse-aware via
// block counts, so LMDB's reserved-but-unused map space isn't counted). Shared
// by the retention GC and the dashboard's DB-size readout.
func DirBytes(dir string) int64 {
	var total int64
	_ = filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			total += st.Blocks * 512 // actual blocks on disk, not apparent size
		}
		return nil
	})
	return total
}

func humanMB(b int64) string { return fmt.Sprintf("%.1f MB", float64(b)/1e6) }
