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

## Run with Docker (recommended)

Brings up torii plus a Tor sidecar that provides both an outbound SOCKS5 proxy
and an inbound `.onion` hidden service — no manual Tor setup.

```sh
# add your npub(s) to config.docker.toml first, then:
docker compose up -d --build

# your relay's onion address (reachable over Tor):
docker compose exec tor cat /var/lib/tor/torii/hostname

# dashboard (localhost): http://127.0.0.1:3334/
```

The dashboard and local clients reach it on `127.0.0.1:3334`; anyone you trust
reaches it over the `.onion`. Add its URL to your client (e.g. Satori) — it's a
plain nostr relay.

## Run from source

```sh
go build ./cmd/torii
cp config.example.toml config.toml   # then edit (add your npub as a member)
./torii -config config.toml
```

Check the NIP-11 document:

```sh
curl -s -H 'Accept: application/nostr+json' http://127.0.0.1:3334/ | jq
```

A bare-metal systemd unit is in `deploy/torii.service`. A future
[Start9](https://start9.com) package fits naturally: StartOS provides Tor per
service, and torii is already Tor-agnostic (configurable bind + SOCKS endpoint +
`/healthz`), so the packaging is mostly a manifest.

## NIP compliance

torii is a *relay*, so it speaks the relay wire protocol strictly and stores
everything else type-agnostically.

- **Serve to spec:** NIP-01 (incl. replaceable/addressable keep-newest),
  NIP-11, NIP-42 (auth), NIP-09 (author-only deletes), NIP-40 (expiration),
  NIP-45 (count), NIP-70 (protected), NIP-77 (negentropy),
  NIP-67 (EOSE completeness hint).
- **Consume for routing/discovery (not served/advertised):** NIP-65 (relay
  lists), NIP-02 (follows), NIP-66 (relay-liveness monitors — used to *find*
  productive sources; torii never announces itself).
- **Admin:** NIP-86 management API.
- **Store type-agnostically:** every content kind (notes, comments, articles,
  pictures, videos, highlights, wiki, calendar, code, lists, zaps, …).
- **Deliberately not:** announcing via NIP-66; public/open writes.

Target advertised set: `supported_nips = [1, 9, 11, 40, 42, 45, 67, 70, 77, 86]`.

## Build plan

| Phase | Delivers |
|------:|----------|
| **0** | Scaffold, config, khatru + LMDB serving NIP-11 — **done ✓** |
| **1** | NIP-42 AUTH + trusted-group allowlist — **done ✓** |
| **2** | Follow-graph resolver + relay-grouped live ingestion + replace-aware dedup — **done ✓** |
| **3** | Backfill (until-cursor) + kind-tiered retention/GC — **done ✓** |
| **4** | Relay profiler + seen-relays + operational dashboard — **done ✓** |
| **5** | Negentropy (NIP-77): serve to clients + gap-fill from sources — **done ✓** |
| **6** | Docker + Tor sidecar (in/out) + write-mirror + healthz/ops — **done ✓** |
| **7** | Dashboard redesign + live data/sparkline + controls + settings — **done ✓** |
| 7b | NIP-86 management API · NIP-67 completeness hints · settings hot-reload |
| 8 | *(optional)* Web-of-Trust ingestion gating |
| 9 | *(optional)* NIP-17/59 gift-wrapped DM inbox zone |
| — | *(deferred)* NIP-50 full-text search; NIP-66 source discovery |
