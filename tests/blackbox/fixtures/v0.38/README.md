# A torii 0.38 event store

`events/data.mdb` is an event store written by torii 0.38's own store code, and `manifest.json` lists what went into it. `tests/upgrade.rs` checks that 0.39 moves it all into its new store on first start.

To regenerate both, from a checkout of `v0.38.0` with Go installed:

```sh
mkdir -p cmd/legacygen && cp <this folder>/legacygen.go cmd/legacygen/main.go
go run ./cmd/legacygen /tmp/out
cp /tmp/out/events/data.mdb /tmp/out/manifest.json <this folder>/
```

The keys are derived from fixed labels, so the test can sign in as the same members. Signatures differ on every run.
