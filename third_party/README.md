# third_party/nostr — vendored patch of `fiatjaf.com/nostr`

torii carries a **patched copy** of the `fiatjaf.com/nostr` module here, wired in via
a `replace` directive in the repo's `go.mod`:

    replace fiatjaf.com/nostr => ./third_party/nostr

## Why

Two performance wins need a few extra methods on the LMDB event store backend
(`eventstore/lmdb`) that access unexported fields, so they can only be added inside
the package. Rather than block on an upstream release, the methods live here until
they land upstream. Each addition is marked in-code with a `[torii vendor patch]`
comment.

The three added methods (both files under `eventstore/lmdb/`):

- **`LMDBBackend.DeleteEvents(ids)`** (`delete.go`) — deletes many events in one
  transaction (one commit/fsync) instead of one per id. Used by retention pruning,
  which deletes in pages.
- **`LMDBBackend.CopyCompactTo(dst)`** (`lib.go`) — a compacting copy
  (`MDB_CP_COMPACT`) of the **live** env, without the close+swap the existing
  `Compact` bundles. Lets torii run the long copy while the store keeps serving.
- **`LMDBBackend.PageStats()`** (`lib.go`) — dead-page stats of the live env, so
  torii can decide whether a compaction is worth it without opening a second env on
  the same path (which LMDB forbids in-process).

## What's here vs upstream

A trimmed copy of the module at the version in `nostr/UPSTREAM_VERSION`, minus:
`libsecp256k1/` (cgo; torii uses the pure-Go decred secp), `testdata/`, and
`*_test.go`. Everything torii imports is present. `go build ./...` uses this copy,
not the module cache.

**Gotcha:** while the `replace` is active, `go get -u fiatjaf.com/nostr` will NOT
actually update the dependency — the replace pins torii to this copy. Bumping the
dep means re-syncing this directory (below).

## Re-syncing on a dependency bump

1. Update the require in `go.mod` to the new version, `go mod download fiatjaf.com/nostr`.
2. Re-copy, excluding the same paths (from repo root):

       src=$(go env GOMODCACHE)/fiatjaf.com/nostr@<new-version>
       rm -rf third_party/nostr && mkdir -p third_party/nostr
       rsync -a --exclude='libsecp256k1/' --exclude='testdata/' --exclude='*_test.go' "$src"/ third_party/nostr/
       chmod -R u+w third_party/nostr
       go list -m -f '{{.Version}}' fiatjaf.com/nostr > third_party/nostr/UPSTREAM_VERSION

3. Re-apply the three `[torii vendor patch]` methods (grep the old copy for that
   marker before overwriting, or cherry-pick from git history).
4. `go build ./... && go test ./internal/store/...` (the store tests cover
   `DeleteEvents` and `CopyCompactTo`).

## Removing the patch (once upstream merges)

When the three methods are in a tagged `fiatjaf.com/nostr` release: drop the
`replace` from `go.mod`, bump the require to that version, `rm -rf third_party`,
`go mod tidy`, and run the build + store tests. Nothing torii-side changes — it
already calls the methods by name.
