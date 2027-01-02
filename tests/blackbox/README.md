# torii black-box suite

These tests treat torii as a sealed box. They start the binary, then talk to it only the way clients and other relays do: websockets for NIP-01, NIP-42, NIP-45 and NIP-77, and HTTP for NIP-11, NIP-86, `/healthz` and the dashboard's API. Nothing imports torii's code. The suite was written against the Go build (v0.38.0) and used to check the Rust rewrite behaved the same, so it doubles as the specification of what torii does.

## Running it

The binary under test comes from `TORII_BIN`:

```sh
cd tests/blackbox
TORII_BIN=/path/to/torii cargo test
cargo test --test isolation        # one area
```

Building torii and the suite both need a C compiler (LMDB, aws-lc and secp256k1), and the dashboard signer's tests need Node 22 or later. On a host without them, `run.sh` builds torii and runs the suite inside the `node` image, which has both, using your own rustup toolchain and cargo cache. It uses Podman, or Docker when Podman isn't installed (set `TORII_CONTAINER=docker` to choose Docker):

```sh
tests/blackbox/run.sh                      # build torii, run everything
tests/blackbox/run.sh --test outbox        # one area
TORII_BIN=/src/path/in/container tests/blackbox/run.sh   # skip the build
```

CI runs the whole suite on every push and pull request, with `TORII_UI_TESTS=1` so the browser test fails rather than skips when Chromium is missing. `run.sh` doesn't install Playwright, so locally the browser test skips unless you first run `npm ci` and `npx playwright-core install chromium` in `js/`.

## What a binary must do to be tested

- Start as `$TORII_BIN --config <path>`, reading the TOML format of `config.example.toml`.
- Answer `GET /healthz` with 200 and `{"status": "ok"}` once it is ready. While a binary is still getting ready (moving a 0.38 store, say) it may answer anything else, and the harness keeps waiting.
- Shut down cleanly on SIGTERM and keep its data dir for the next start.
- With `TORII_TEST_ALLOW_LOOPBACK_RELAYS=1`, dial relays on literal loopback IPs. torii's SSRF guard blocks them otherwise, and the suite's fake upstream relays live on `127.0.0.2` (nostr libraries drop `localhost` and `127.0.0.1` relay URLs from outbox routing). Hostnames and other private ranges stay blocked.

## What it covers

| File | Area |
| --- | --- |
| `info.rs` | NIP-11 document (private posture, NIP list, limits), `/healthz`, and the `-health` flag a container health check runs |
| `auth.rs` | NIP-42 gating of REQ, EVENT and COUNT; forged and misdirected AUTH; the per-address connection cap behind a trusted proxy, and silent connections dropped after a minute |
| `isolation.rs` | Per-member scoping on REQ, live subscriptions, COUNT and negentropy |
| `nip01.rs` | Replaceable and addressable events, deletion, expiration, protected events, ephemeral kinds, duplicates, invalid events, limits, oversized client messages |
| `outbox.rs` | Blasting to write relays, routing replies to recipients' read relays, gift-wrap routing, retrying failed deliveries (a fast schedule via `TORII_TEST_FAST_RETRIES`) and the Archive's manual retry |
| `ingest.rs` | Follows' feeds from their write relays, the inbox from read relays, DMs from DM relays |
| `wot.rs` | The web-of-trust inbox filter and its direct-reply exception |
| `retention.rs` | Tiered age pruning, and what is never pruned |
| `nip86.rs` | Owner-only management (NIP-86): members, banned keys and events, and the relay's NIP-11 details, applied live and persisted |
| `dashboard.rs` | The dashboard page and its CSP, NIP-98 sign-in and its refusals, role gating, members' scoped stats, settings applied live and persisted |
| `dashboard_member.rs` | Members' own lists, follows and deletions (signed by them, sent to their write relays), inbox and outbox pages with dismissals and delivery, export and file import, private lists kept from retention, trust overrides on what clients get, suggestions, history import |
| `tor.rs` | With Tor on, every relay is reached through the SOCKS proxy, with names resolved by the proxy |
| `pool.rs` | One connection per relay is reused for many events, and a relay that refuses connections isn't redialed for each one |
| `profile.rs` | The owner's per-relay feed numbers (authors, events, last delivery, dead weight), and routing that skips relays a saved reputation shows deliver nothing, while keeping an author whose relays are all dead |
| `coverage.rs` | Feed coverage: each member's follows classed as covered or unreachable (no relay list, a relay that's down, a relay that refuses with CLOSED), the Overview's count, and one member never seeing another's follows |
| `monitors.rs` | Relay monitors (NIP-66): a follow's relay a trusted monitor reports offline isn't dialled and the follow is looked for on the discovery relays, an untrusted key's reports count for nothing, a member's own relay is read whatever the monitors say, Feed coverage and Sources show it, and removing the monitors brings the relay back live |
| `negentropy.rs` | A NIP-77 reconcile fetches an event the live feed missed, the relay table shows which relays can do NIP-77, and one that can't is asked once and then left alone |
| `hydrate.rs` | Notes a follow's reply, quote, repost or `nostr:` link points at, and notes a member bookmarks publicly or privately, are fetched from their hints and readable by id; saved private bookmarks are fetched at startup. The author's profile too |
| `threads.rs` | Replies under a member's note become readable to that member alone and survive a restart; a mention brings its own replies but not a thread it merely claims; comments on a member's article are fetched by address, readable to the author only, and kept past retention |
| `signer.rs` | Signing in to the dashboard through a NIP-46 remote signer, with a pasted `bunker://` URI or a scanned `nostrconnect://` one: the page's served signer script runs in Node against a fake bunker, signs in as the member, decrypts through it, survives a reload, refuses a wrong secret and ignores an impostor's answer. It also checks the NIP-46 extras: client metadata on connect, moving to the relays the signer names in `switch_relays`, and `logout` on sign-out. Also the QR endpoint. Needs Node 22 or later; `js/` holds the Node side and NIP-44's test vectors, which run too |
| `upgrade.rs` | Upgrading from 0.38: the first start moves a store written by 0.38's own code (`fixtures/v0.38`) into the new one, unchanged, including a follow list past the old format's 64 KiB offset wrap; expired events stay behind; private events stay private; deletions still hold; the owner's dashboard reports it and can delete the old store; a restart doesn't move anything twice; an interrupted move carries on |
| `compliance.rs` | Points from the December 2026 NIP audit: the AUTH challenge sent on connect and several keys on one connection (NIP-42), author-only kinds kept from other members even by id (NIP-78, NIP-37), empty filter lists matching nothing and `limit: 0` (NIP-01), the `finish` hint on EOSE (NIP-67), ephemeral gift wraps delivered only to their recipient (NIP-59), CORS and unset fields (NIP-11), and a 401 without auth (NIP-86) |
| `limits.rs` | What one connection may ask for: open subscriptions, filters per REQ, values per filter, subscription id length and negentropy sessions, each published in NIP-11, refused with a reason, and checked just inside the limit |
| `timeouts.rs` | Sockets that do nothing are closed: no request, unfinished headers, or a websocket that never signs in (short timeouts via `TORII_TEST_SHORT_TIMEOUTS`) |
| `promises.rs` | Promises SECURITY.md makes that nothing else tests: who may sync with negentropy, what a ban does to an open connection, what an AUTH must look like, author-only kinds on live delivery, and never treating torii's own addresses as relays |
| `mutes.rs` | Members' mute lists (kind 10000), public and private: a muted account is hidden from that member only, and comes back when unmuted |
| `vanish.rs` | Requests to vanish (NIP-62): a kind 62 naming torii or ALL_RELAYS erases its author's events up to its time and refuses them afterwards, across restarts |
| `live_settings.rs` | Every setting applies live: addresses, limits, the map size and the data directory change without a restart, and connected clients stay connected |
| `public.rs` | Public mode: anyone may read an opted-in member's public events and reply from their web of trust; everything else stays behind sign-in |
| `public_switch.rs` | Public mode's dashboard switches, the members' opt-in, and the bundled proxy's certificate question (`/tls-ask`) |
| `haven_import.rs` | Importing from Haven: a `haven backup` ZIP, and a pull from a running Haven in Node (`js/haven_pull.mjs`), keeping only what is the member's |
| `logging.rs` | Log lines carry a timestamp and level, debug shows only when asked (`RUST_LOG`), and `TORII_LOG_FORMAT=json` writes JSON lines |
| `metrics.rs` | Prometheus metrics only on `[metrics] listen_addr`, counting a member's EVENTs, REQs and subscriptions, and turned off live |
| `dashboard_ui.rs` | The dashboard in Chromium (Playwright, `js/dashboard_ui.mjs`): an owner and a member sign in with a NIP-07 extension, open every view with no console errors or failed requests, and publish a relay list, save settings, export, retry a refused delivery and delete. Skipped, saying so on stderr, without Playwright; with `TORII_UI_TESTS=1`, as in CI, it fails instead. `TORII_UI_SHOTS=<folder>` saves screenshots |

## Writing tests

- Each test starts its own torii (`Torii::start`) with a fresh data dir and port, so tests run in parallel. When a test panics, the last 80 lines of torii's log are printed.
- `FakeSocks` stands in for Tor's SOCKS proxy; `onion_style` gives a fake relay a `.test` name only the proxy can resolve.
- `FakeRelay` stands in for public relays, and counts the connections torii opens; `DeadRelay` hangs up on every attempt and counts them. `FakeRelay::start_negentropy` gives a relay that answers NIP-77 and counts NEG-OPENs; the others refuse it. `seed` puts events on it before torii starts, `push` delivers one live, and `got` and `reqs` show what torii sent it.
- Anything torii does in the background (ingest, routing, the WoT filter) needs polling: use `query_until` or `eventually`, never a fixed sleep.
- For "this must not happen", first prove the path works with a positive control, then use `never` or a short `live_has` wait. Otherwise a broken path passes by doing nothing.
- Assert what clients and the network can observe, not how torii does it. Where the NIPs allow more than one answer (for example a refused COUNT, which Go torii answered with `0` and a NOTICE instead of CLOSED), accept each answer that keeps the property under test.

## Against the Docker image

`image-torii.sh` stands in for the binary and runs torii from an image instead, so the suite can test what users run. CI runs part of the suite this way:

```sh
docker build -t torii:ci .
TORII_BIN=$PWD/tests/blackbox/image-torii.sh cargo test --manifest-path tests/blackbox/Cargo.toml --test auth --test nip01 --test isolation --test dashboard
```

It shares the host's network and `/tmp` with the container. `TORII_IMAGE` picks another image, and `TORII_CONTAINER` picks Docker or Podman.

## The soak test

`src/bin/soak.rs` runs one torii for minutes or hours under a steady, realistic load, and fails when its memory, open descriptors, threads, store growth or query latency keep climbing. It catches what the suite's seconds-long tests can't: slow leaks, maps that are never pruned, caps that fill, descriptors held by half-open sockets, and latency that drifts under bursts.

The load runs against fake relays: 40 follows post notes, replies, reactions and profile updates to their write relays, about ten a second, and torii ingests them for three members. Members connect, query, count, publish and drop, half of them without closing; live subscribers come and go. From a second address, 127.0.0.3, come sockets that send half a request and stall, websockets that never sign in, and clients that ask for a lot and never read. Every 30 seconds 300 strangers mention a member at once, and every 45 seconds a follow's relay sends an event over the size limit, one with 2,000 tags, and one with a broken signature.

It samples torii's anonymous and file-backed memory, descriptors and threads from `/proc`, the store's size (the length of LMDB's file, which grows only when its free pages run out), a probe's query latency and the load's p50 and p95, to a CSV. At the end it compares the last fifth of the run with the stretch from a fifth to two fifths in: a median that grew by more than the tolerance (25%) plus a small fixed slack fails the run. The store grows with what torii ingests, so only its growth rate is judged, and file-backed memory follows the store, so it's recorded but not judged.

```sh
tests/blackbox/soak.sh                     # build torii, soak for ten minutes
tests/blackbox/soak.sh --minutes 360       # six hours
TORII_BIN=$PWD/target/release/torii cargo run --release --bin soak -- --minutes 10 --out soak.csv
```

`soak.sh` writes its CSV to `soak-results/`. Other flags: `--sample-secs` (a sixtieth of the run, at least 5) and `--tolerance` (0.25). Ten minutes is enough to catch a fast leak; the slow ones need hours, which is what the weekly CI run (`.github/workflows/soak.yml`, three hours, or longer by hand) is for. Keep the machine otherwise idle, or the latencies mean little.
