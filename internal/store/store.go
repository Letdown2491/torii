// Package store opens and configures the embedded event store.
package store

import (
	"fmt"
	"os"

	"fiatjaf.com/nostr/eventstore/lmdb"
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
