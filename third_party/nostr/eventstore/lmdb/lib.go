package lmdb

import (
	"encoding/binary"
	"fmt"
	"os"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore"
	"github.com/PowerDNS/lmdb-go/lmdb"
)

var _ eventstore.Store = (*LMDBBackend)(nil)

type LMDBBackend struct {
	Path    string
	MapSize int64

	lmdbEnv    *lmdb.Env
	extraFlags uint // (for debugging and testing)

	settingsStore   lmdb.DBI
	rawEventStore   lmdb.DBI
	indexCreatedAt  lmdb.DBI
	indexId         lmdb.DBI
	indexKind       lmdb.DBI
	indexPubkey     lmdb.DBI
	indexPubkeyKind lmdb.DBI
	indexTag        lmdb.DBI
	indexTag32      lmdb.DBI
	indexTagAddr    lmdb.DBI
	indexPTagKind   lmdb.DBI

	hllCache          lmdb.DBI
	EnableHLLCacheFor func(kind nostr.Kind) (useCache bool, skipSavingActualEvent bool)
}

func (b *LMDBBackend) Init() error {
	// create directory if it doesn't exist and open it
	if err := os.MkdirAll(b.Path, 0755); err != nil {
		return err
	}

	return b.initialize()
}

func (b *LMDBBackend) Close() {
	b.lmdbEnv.Close()
}

func (b *LMDBBackend) serial(txn *lmdb.Txn) []byte {
	cursor, err := txn.OpenCursor(b.rawEventStore)
	if err != nil {
		return nil
	}
	defer cursor.Close()
	k, _, err := cursor.Get(nil, nil, lmdb.Last)
	if lmdb.IsNotFound(err) {
		vb := make([]byte, 4)
		binary.BigEndian.PutUint32(vb[:], 1)
		return vb
	}
	if err != nil {
		return nil
	}
	lastId := binary.BigEndian.Uint32(k)
	nextId := lastId + 1
	vb := make([]byte, 4)
	binary.BigEndian.PutUint32(vb[:], nextId)
	return vb
}

// PageStats reports the allocated (high-water) and live (in-use) byte counts of the
// live database, so a caller can decide whether compaction is worth it (free =
// alloc - used is the reclaimable dead space) without opening a second env on the
// same path (which LMDB forbids in-process). Safe to call on the open env.
//
// [torii vendor patch] Added so torii can check the dead-page ratio on the LIVE env
// before a live compaction, instead of closing the env to inspect it. Pending
// upstream in fiatjaf.com/nostr.
func (b *LMDBBackend) PageStats() (allocBytes, usedBytes int64, err error) {
	info, err := b.lmdbEnv.Info()
	if err != nil {
		return 0, 0, err
	}
	stat, err := b.lmdbEnv.Stat()
	if err != nil {
		return 0, 0, err
	}
	ps := int64(stat.PSize)
	err = b.lmdbEnv.View(func(txn *lmdb.Txn) error {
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
			k, _, e := cur.Get(nil, nil, lmdb.Next)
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
			usedBytes += int64(s.BranchPages+s.LeafPages+s.OverflowPages) * ps
		}
		return nil
	})
	allocBytes = (int64(info.LastPNO) + 1) * ps
	return allocBytes, usedBytes, err
}

// CopyCompactTo writes a defragmented copy of the live database to dstPath (which
// must be an existing empty directory), omitting free pages via MDB_CP_COMPACT.
// Unlike Compact it does NOT close or swap the env: mdb_env_copy2 takes an internal
// consistent snapshot, so this is safe to call while the env stays open and keeps
// serving reads and writes. The caller coordinates the swap (close + rename +
// reopen), which lets it hold an exclusive lock only for that brief final step
// instead of across the whole multi-GB copy.
//
// [torii vendor patch] Added so torii's live compaction doesn't freeze all store
// access for the copy's duration. The existing Compact uses plain Copy (no compact
// flag, so it doesn't reclaim dead pages) and bundles the close+swap. Pending
// upstream in fiatjaf.com/nostr.
func (b *LMDBBackend) CopyCompactTo(dstPath string) error {
	if err := os.MkdirAll(dstPath, 0755); err != nil {
		return err
	}
	return b.lmdbEnv.CopyFlag(dstPath, lmdb.CopyCompact)
}

// Compact can only be called when the database is not being used because it will overwrite everything.
// It will temporarily move the database to a new location, then move it back.
// If something goes wrong crash the process and look for the copy of the data on tmppath.
func (b *LMDBBackend) Compact(tmppath string) error {
	if err := os.MkdirAll(tmppath, 0755); err != nil {
		return err
	}

	if err := b.lmdbEnv.Copy(tmppath); err != nil {
		return fmt.Errorf("failed to copy: %w", err)
	}

	if err := b.lmdbEnv.Close(); err != nil {
		return err
	}
	if err := os.RemoveAll(b.Path); err != nil {
		return err
	}
	if err := os.Rename(tmppath, b.Path); err != nil {
		return err
	}

	return b.initialize()
}

func (b *LMDBBackend) initialize() error {
	env, err := lmdb.NewEnv()
	if err != nil {
		return err
	}

	env.SetMaxDBs(12)
	env.SetMaxReaders(1000)
	if b.MapSize == 0 {
		env.SetMapSize(1 << 38) // ~273GB
	} else {
		env.SetMapSize(b.MapSize)
	}

	if err := env.Open(b.Path, lmdb.NoTLS|b.extraFlags, 0644); err != nil {
		return err
	}
	b.lmdbEnv = env

	var multiIndexCreationFlags uint = lmdb.Create | lmdb.DupSort | lmdb.DupFixed

	// open each db
	if err := b.lmdbEnv.Update(func(txn *lmdb.Txn) error {
		if dbi, err := txn.OpenDBI("settings", lmdb.Create); err != nil {
			return err
		} else {
			b.settingsStore = dbi
		}
		if dbi, err := txn.OpenDBI("raw", lmdb.Create); err != nil {
			return err
		} else {
			b.rawEventStore = dbi
		}
		if dbi, err := txn.OpenDBI("created_at", multiIndexCreationFlags); err != nil {
			return err
		} else {
			b.indexCreatedAt = dbi
		}
		if dbi, err := txn.OpenDBI("id", lmdb.Create); err != nil {
			return err
		} else {
			b.indexId = dbi
		}
		if dbi, err := txn.OpenDBI("kind", multiIndexCreationFlags); err != nil {
			return err
		} else {
			b.indexKind = dbi
		}
		if dbi, err := txn.OpenDBI("pubkey", multiIndexCreationFlags); err != nil {
			return err
		} else {
			b.indexPubkey = dbi
		}
		if dbi, err := txn.OpenDBI("pubkeyKind", multiIndexCreationFlags); err != nil {
			return err
		} else {
			b.indexPubkeyKind = dbi
		}
		if dbi, err := txn.OpenDBI("tag", multiIndexCreationFlags); err != nil {
			return err
		} else {
			b.indexTag = dbi
		}
		if dbi, err := txn.OpenDBI("tag32", multiIndexCreationFlags); err != nil {
			return err
		} else {
			b.indexTag32 = dbi
		}
		if dbi, err := txn.OpenDBI("tagaddr", multiIndexCreationFlags); err != nil {
			return err
		} else {
			b.indexTagAddr = dbi
		}
		if dbi, err := txn.OpenDBI("ptagKind", multiIndexCreationFlags); err != nil {
			return err
		} else {
			b.indexPTagKind = dbi
		}
		if dbi, err := txn.OpenDBI("hllCache", lmdb.Create); err != nil {
			return err
		} else {
			b.hllCache = dbi
		}
		return nil
	}); err != nil {
		return err
	}

	return b.migrate()
}
