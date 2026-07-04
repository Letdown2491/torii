# torii

A private, outbox-aware nostr aggregator relay. It continuously ingests the
events of everyone you follow (via the NIP-65 outbox model) into a local store,
so your client points at **one** relay and gets a complete, fresh, deduplicated
feed — no per-follow relay fan-out.

Not a public relay. Access is gated to a trusted set of npubs via NIP-42 AUTH,
and it never advertises itself as a write target.

## Stack

- **Go** on [`fiatjaf.com/nostr`](https://pkg.go.dev/fiatjaf.com/nostr)
- **khatru** relay framework (NIP-01 / NIP-11 / NIP-42)
- **LMDB** event store (`eventstore/lmdb`), negentropy-capable
- Thin, dependency-light; server-rendered dashboard (no npm)

## Build & run

```sh
go build ./cmd/torii
cp config.example.toml config.toml   # then edit
./torii -config config.toml
```

Check the NIP-11 document:

```sh
curl -s -H 'Accept: application/nostr+json' http://127.0.0.1:3334/ | jq
```

## Build plan

| Phase | Delivers |
|------:|----------|
| **0** | Scaffold, config, khatru + LMDB serving NIP-11 + landing page ← *current* |
| 1 | NIP-42 AUTH + trusted-group allowlist (private read surface) |
| 2 | Follow-graph resolver + live ingestion + replace-aware dedup |
| 3 | Backfill (until-cursor) + retention/GC |
| 4 | Relay profiler + seen-relays discovery + minimal live dashboard |
| 5 | Negentropy (NIP-77) sync with capable sources |
| 6 | Tor in/out + write-mirror + ops |
| 7 | Full operational dashboard |
| 8 | *(optional)* Web-of-Trust ingestion gating |
