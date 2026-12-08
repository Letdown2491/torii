# torii

A private, outbox-model nostr relay for you and a trusted group. Point your
client at **one** relay and torii runs both directions of the outbox model on
your behalf:

- **Feed in**: ingests everyone you follow (from their NIP-65 write relays) into
  a local store: one complete, fresh, deduplicated feed, no per-follow fan-out.
- **Notes out**: re-publishes your signed events to your own write relays and
  routes replies/mentions to the tagged recipients' read relays. Keyless: torii
  never holds your key.
- **Inbox**: collects the replies and mentions addressed to you from your read
  relays, privately.
- **Archive**: keeps your own events indefinitely (import your history; nothing
  of yours is auto-pruned) while everyone else's stays age-bounded.

Each member is an isolated tenant; nobody sees another's feed, inbox, or archive.
Not a public relay: reads and writes are gated to a trusted set of npubs via
NIP-42 AUTH, and torii never advertises itself or appears in your public relay list.

> ⚠️ **Status: beta (0.x).** torii is in daily use and has been through security,
> resilience, and performance audits, but it is still pre-1.0: expect occasional
> rough edges and breaking changes. It is designed to run
> **privately** (bound to localhost and reached over Tailscale or a Tor hidden
> service). A public instance is supported but hardened, behind a TLS reverse
> proxy (see [deploy/PUBLIC-DEPLOYMENT.md](deploy/PUBLIC-DEPLOYMENT.md));
> exposing the relay port directly with no proxy is not. See [SECURITY.md](SECURITY.md).

## Stack

- **Rust**: [axum](https://github.com/tokio-rs/axum) for HTTP and websockets, [`nostr`](https://crates.io/crates/nostr) for events and signatures, [`negentropy`](https://crates.io/crates/negentropy) for NIP-77
- **LMDB** event store (`crates/torii-store`, through [heed](https://crates.io/crates/heed))
- A black-box test suite (`tests/blackbox`) that drives the binary only as clients and relays do
- Thin, dependency-light; server-rendered dashboard (no npm)

torii was written in Go up to 0.38. From 0.39 it is a Rust program that keeps the same config, dashboard, state files and behaviour. See [Upgrading from 0.38](#upgrading-from-038).

## Run with Docker (recommended)

Brings up torii plus a Tor sidecar that provides both an outbound SOCKS5 proxy
and an inbound `.onion` hidden service, no manual Tor setup.

```sh
# create your config + env from the templates, then add your npub as a member:
cp config.docker.toml.example config.docker.toml   # then edit: add your npub
cp .env.example .env                                # optional: UID/GID, bind addr

docker compose up -d --build

# your relay's onion address (reachable over Tor):
docker compose exec tor cat /var/lib/tor/torii/hostname

# dashboard (localhost): http://127.0.0.1:3334/
```

(`config.docker.toml` and `.env` are gitignored, they're your live, editable
config; the `.example` files are the checked-in templates.)

The dashboard and local clients reach it on `127.0.0.1:3334`; anyone you trust
reaches it over the `.onion`. Add its URL to your client (e.g. Satori), it's a
plain nostr relay.

## Run from source

```sh
cargo build --release -p torii
cp config.example.toml config.toml   # then edit (add your npub as a member)
./target/release/torii -config config.toml
```

Building needs a Rust toolchain and a C compiler (LMDB and the TLS library are C).

Then open the dashboard at `http://127.0.0.1:3334/` in a browser and sign in with
your nostr extension (NIP-07) or a remote signer (NIP-46) to configure and monitor the relay, and point your
nostr client (e.g. Satori) at the same URL. If you leave `owner` blank, the first
member to sign in becomes owner.

Check the NIP-11 document:

```sh
curl -s -H 'Accept: application/nostr+json' http://127.0.0.1:3334/ | jq
```

A bare-metal systemd unit is in `deploy/torii.service`. To run torii on a public
address, follow [deploy/PUBLIC-DEPLOYMENT.md](deploy/PUBLIC-DEPLOYMENT.md) (TLS
proxy, private dashboard, per-IP limits). A future
[Start9](https://start9.com) package fits naturally: StartOS provides Tor per
service, and torii is already Tor-agnostic (configurable bind + SOCKS endpoint +
`/healthz`), so the packaging is mostly a manifest.

## Upgrading from 0.38

Upgrade and start torii; there's nothing else to do. Your config, settings, trust lists, dismissed notifications and other dashboard state carry over unchanged, and so do your events.

0.38 kept events in `data_dir/events`, and 0.39 keeps them in `data_dir/store`, in a different layout. On its first start, 0.39 moves everything from the old store into the new one before it starts serving: every member's events and DMs, follows' feeds, threads and everything else, with each event's signature checked on the way. Expired events stay behind. This takes a few minutes on a large store. Meanwhile `/healthz` answers `{"status": "upgrading"}` (with a 200, so a container health check waits), and everything else gets a 503 asking clients to retry shortly. If torii is stopped partway, it carries on from where it stopped at the next start.

The move needs about as much free disk as the old store takes. If there isn't enough, torii starts without moving anything, says so in its log and on the owner's dashboard, and tries again at the next start.

Once it's done, the owner's dashboard says how many events moved, and offers to delete the old store. You can also delete `data_dir/events` yourself. Members don't see any of this.

## Dashboard

Served at the relay URL in a browser (`http://127.0.0.1:3334/`); nostr clients
get NIP-11 + websockets there, browsers get the dashboard. Sign in with your
nostr key, through a NIP-07 browser extension or a NIP-46 remote signer: paste a `bunker://` URI, or scan the page's QR code with a phone signer such as Amber. Your key never reaches torii. The owner sees everything; other members get a view scoped to
only their own data.

- **Overview**: relay identity, addresses, and at-a-glance stats (yours, or the
  relay aggregate for the owner).
- **Notifications**: replies, mentions, reactions and zaps collected for you
  (searchable, paged), filtered to your web of trust; remove items you don't want,
  or toggle the filter to see everything.
- **Archive**: your event archive (searchable, paged) with per-event delivery
  status. Import your history here, and delete your own events (signed NIP-09,
  propagated to your write relays).
- **Sources** *(owner)*: the source-relay fleet, kind breakdown, and manual
  controls (backfill / reconcile / re-resolve / prune).
- **WoT**: your web of trust, in three tabs. **Your Circle** maps you, your best-connected follows and the accounts most of them follow; select anyone to see who connects you, and follow them from there. **Extended Circle** lists the accounts your follows trust that you don't follow yet. **Outside Your Circle** shows whose notifications are being held back, with an allow/block list.
- **Settings** *(owner, in the account menu)*: NIP-65 relay list, aggregation
  config, retention, Tor, and network access; most changes apply live (hot-reload).

## Using torii with a client

torii is not a general public relay, and it behaves differently from one on
purpose. Point a normal nostr client at it, but know what to expect:

- **Use it as your primary (ideally only) relay.** torii serves a curated mirror
  of your world: your own events, your follows' events, and your inbox. Added as
  one relay among many, its scoped results merge confusingly with other relays'
  full results. It never lists itself in your NIP-65, so it stays your private
  back-end.
- **Your client must speak NIP-42.** All reads require auth; a client that can't
  authenticate sees an empty relay (Damus, Amethyst, Primal, nostrudel, Coracle
  all handle it automatically).
- **A "global" / "explore" feed will be empty**, and a stranger's profile you
  don't follow won't resolve. That's the design: torii mirrors your follow graph
  and inbox, not the whole network. Fetching a specific note or profile by id
  still works.
- **Notifications are filtered to your web of trust** (people you follow plus
  their follows). A mention, reaction, or zap from a brand-new account outside that
  graph is held back; review and rescue it from the WoT tab in the dashboard, or
  toggle the filter off in Settings if you'd rather see everything. One exception:
  a **direct reply to one of your own notes always comes through**, even from
  outside your web of trust, so an answer to something you posted is never silently
  dropped. An account you have explicitly blocked stays blocked regardless.
- **Engagement (reactions, zaps) reflects your circle.** torii aggregates your
  follows' reactions and zaps, so like/zap counts show your network's engagement,
  not the whole network's.

## NIP compliance

torii is a *relay*, so it speaks the relay wire protocol strictly and stores
everything else type-agnostically.

- **Serve to spec:** NIP-01 (incl. replaceable/addressable keep-newest, and empty filter lists matching nothing), NIP-11 (with CORS), NIP-42 (auth, challenged on connect, several keys per connection), NIP-09 (author-only deletes), NIP-40 (expiration), NIP-45 (count), NIP-67 (`finish` on EOSE when nothing was left out), NIP-70 (protected), NIP-77 (negentropy).
- **Private by kind:** DMs (NIP-17/59 gift wraps, including ephemeral kind 21059) go only to their recipient, and app data and drafts (NIP-78 kinds 78 and 30078, NIP-37 kinds 31234, 1234 and 10013) only to their author, even to a member who has the event's id.
- **Consume for routing/discovery (not served/advertised):** NIP-65 (relay lists), NIP-02 (follows).
- **Admin:** NIP-86 management API (owner-only HTTP control plane).
- **Store type-agnostically:** every content kind (notes, comments, articles,
  pictures, videos, highlights, wiki, calendar, code, lists, zaps, …).
- **Deliberately not:** announcing via NIP-66; public/open writes.

Advertised set: `supported_nips = [1, 9, 11, 40, 42, 45, 67, 70, 77, 86]`.

## Build plan

| Phase | Delivers |
|------:|----------|
| **0** | Scaffold, config, khatru + LMDB serving NIP-11 · **done ✓** |
| **1** | NIP-42 AUTH + trusted-group allowlist · **done ✓** |
| **2** | Follow-graph resolver + relay-grouped live ingestion + replace-aware dedup · **done ✓** |
| **3** | Backfill (until-cursor) + kind-tiered retention/GC · **done ✓** |
| **4** | Relay profiler + seen-relays + operational dashboard · **done ✓** |
| **5** | Negentropy (NIP-77): serve to clients + gap-fill from sources · **done ✓** |
| **6** | Docker + Tor sidecar (in/out) + write-mirror + healthz/ops · **done ✓** |
| **7** | Dashboard redesign + live data/sparkline + controls + settings · **done ✓** |
| **7b** | NIP-86 management API + settings hot-reload · **done ✓** |
| **8** | Outbox proxy, re-publish your signed notes to your NIP-65 write relays + route replies to the recipients' inbox relays · **done ✓** |
| **9** | Inbox aggregation, collect your mentions from your read relays (private, backfilled) · **done ✓** |
| **10** | Per-member read isolation, each member an isolated tenant (feed / inbox / archive) · **done ✓** |
| **11** | Personal archive, member events kept indefinitely + on-demand history import · **done ✓** |
| **12** | Delete, signed NIP-09 for your own events + local inbox remove · **done ✓** |
| **13** | NIP-17/59 encrypted DM zone, blind transport (collect + route gift wraps), kind:10050 management, DM history import · **done ✓** |
| **14** | Web-of-Trust inbox filter (degree≤2), on by default, with a WoT dashboard tab (filtered-account review, allow/block, circle follow suggestions) · **done ✓** |
| **15** | Rewrite in Rust, checked against the Go build by a shared black-box suite · **done ✓** |
|  | *(deferred)* NIP-50 full-text search; NIP-66 source discovery |

## Contributing & license

Contributions welcome, see [CONTRIBUTING.md](CONTRIBUTING.md) for build/test/PR
guidance, and [SECURITY.md](SECURITY.md) to report a vulnerability privately.

Licensed under the [MIT License](LICENSE).
