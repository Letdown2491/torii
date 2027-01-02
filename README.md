# torii

torii is a private nostr relay for you and people you trust. Use it as your only relay and it does the outbox model's legwork: it gathers your follows' notes from wherever they publish, sends your notes to your relays and to the people you reply to, and collects what's addressed to you. It never holds your key.

## What it does

- **One complete feed.** torii reads everyone you follow from their own write relays (NIP-65) and keeps a local copy, so your client gets one deduplicated feed over one connection. When someone can't be reached, the dashboard says who and why.
- **Your notes go where they belong.** Your events go to your write relays, and replies and mentions to the read relays of the people they tag. A relay that was down gets them on a later try.
- **Notifications from your circle.** Replies, mentions, reposts, reactions and zaps (Lightning, nutzaps and Scruple) from your web of trust, with what each zap brought. Strangers are held back for you to review, except direct replies to your notes.
- **Private messages.** NIP-17 DMs are collected from and delivered to DM relays, served only to their recipient, and never readable by torii.
- **Your archive.** Your own events stay until you delete them. Everyone else's age out on a schedule you choose.
- **Several people, kept apart.** Each member sees only their own feed, notifications, archive and DMs.
- **Private by default.** Reading and writing need a member's NIP-42 sign-in, and torii never announces itself. [Public mode](#public-mode) is opt-in, per member.

torii is in beta (0.x): in daily use and reviewed for security and performance, but expect rough edges. Run it on your own machine or server, reached over Tailscale or Tor, or publicly behind a TLS proxy (see [deploy/PUBLIC-DEPLOYMENT.md](deploy/PUBLIC-DEPLOYMENT.md)).

## Install

### Docker

The compose file runs torii with a Tor sidecar, which gives it an onion address and carries its outbound connections over Tor.

```sh
cp config.docker.toml.example config.docker.toml   # add your npub under [[members]]
cp .env.example .env                                # your UID/GID and the bind address
docker network create nostr-shared                  # once, for other containers to reach torii
docker compose pull torii && docker compose up -d
```

The image (`ghcr.io/letdown2491/torii`) is built for x86-64 and ARM64. Set `TORII_VERSION` in `.env` to pin a version. If your UID or GID isn't 1000, build locally instead with `docker compose up -d --build`. Create `.env` even if you keep its defaults, since the compose file mounts it.

The dashboard and relay are at `http://127.0.0.1:3334/`. The Overview shows your onion address once Tor has published it. Set `TORII_BIND` in `.env` to listen on your LAN or Tailscale address.

### Release binary

Each [release](https://github.com/Letdown2491/torii/releases) has static Linux binaries for x86-64 and ARM64 (including a Raspberry Pi 4 or 5 on a 64-bit OS). They run on any distribution, but answer queries about 20% slower than the Docker image or a source build.

```sh
v=0.43.0 name=torii-v$v-$(uname -m)-linux-musl
curl -LO https://github.com/Letdown2491/torii/releases/download/v$v/$name.tar.gz
curl -LO https://github.com/Letdown2491/torii/releases/download/v$v/$name.tar.gz.sha256
sha256sum -c $name.tar.gz.sha256 && tar -xzf $name.tar.gz && cd $name
cp config.example.toml config.toml   # add your npub under [[members]]
./torii -config config.toml
```

### From source

You need Rust 1.88 or later and a C compiler (for LMDB, secp256k1 and aws-lc).

```sh
cargo build --release -p torii
cp config.example.toml config.toml   # add your npub under [[members]]
./target/release/torii -config config.toml
```

Then open `http://127.0.0.1:3334/` for the dashboard, and point your client at `ws://127.0.0.1:3334`. To run it as a service, put the binary in `/usr/local/bin/` and use `deploy/torii.service`.

## Running it

- **Flags:** `-config <path>` (default `config.toml`), `-verbose` for debug logs, and `-health`, which exits 0 if the torii on that config answers `/healthz`.
- **Settings** apply within seconds, with no restart, whether you change them in the dashboard or edit the config file. If an edit breaks the file, torii keeps its old settings and says why on the Overview.
- **Logs** go to stderr with a timestamp and level. Use `RUST_LOG` to pick modules (for example `RUST_LOG=info,torii::outbox=debug`) and `TORII_LOG_FORMAT=json` for JSON. Keys, sessions and DM content are never logged.
- **Metrics:** set `[metrics] listen_addr` (for example `127.0.0.1:9334`) to serve Prometheus metrics at `/metrics`. Keep that address private.
- **Backups:** everything lives in `data_dir` (the `torii-data` volume under Docker). Stop torii and copy the folder, or copy a running store with `mdb_copy -c <data_dir>/store <dest>` plus the JSON files beside it. Back up your config and `.env` too.

## The dashboard

Open torii's address in a browser and sign in with a NIP-07 extension or a NIP-46 signer (paste a `bunker://` URI or scan the QR code). Your key never reaches torii. It works on phones too.

Every member gets:

- **Overview:** your numbers, follows that may be missing notes, and how to connect a client.
- **Notifications:** what torii collected for you, filterable by type and trust.
- **Archive:** your events and which relays took each. Failed deliveries retry after 1 minute, 10 minutes, 1 hour and 6 hours, or at once with "retry failed".
- **Relays:** your outbox, inbox and DM relay lists, and **feed coverage**: who you follow that torii can't read, and why.
- **WoT:** your web of trust, accounts your follows trust, and who's being held back.
- **Import / Export:** JSONL in and out, and import from [Haven](#coming-from-haven).

The owner (`owner` under `[dashboard]`, or the first member) also gets switches for Tor, the web-of-trust filter, pausing and public mode on the Overview, a **Sources** tab showing every relay torii reads from, and **Settings** for members, kinds, retention, network and discovery.

## Using torii with a client

torii mirrors your world, not the whole network, so it behaves differently from a public relay:

- **Use it as your only relay**, or at least your main one. Mixed with other relays, its scoped results are confusing.
- **Your client must support NIP-42** sign-in. Most do.
- **Global feeds are empty**, and strangers' profiles won't load. A note torii holds can still be fetched by id.
- **Notifications are filtered** to your web of trust, and your NIP-51 mute list (private mutes included) is honoured.
- **Reaction and zap counts** only reflect your circle.

## Public mode

torii can also serve your public notes to anyone, as Haven does, so you can list it in your NIP-65 relays. The owner turns on **Public mode** and enters a domain, and the dashboard checks DNS, ports and the certificate. Then each member turns on **Serve my public notes**, and torii offers to add itself to their relay lists. Members who don't opt in stay private.

- **Anyone can read** your public events and the replies to you that passed your filters. Never DMs, drafts, app data or your follows' notes.
- **Your web of trust can write** replies and mentions, and a stranger's direct reply is accepted too. To receive Lightning zaps, allow your wallet's key on the WoT tab.
- **Blocked and muted accounts** are silently dropped, and anonymous readers are rate-limited.

With Docker, start the bundled TLS proxy with `docker compose --profile public up -d`, point your domain at the machine and open ports 80 and 443. Without Docker, see [deploy/PUBLIC-DEPLOYMENT.md](deploy/PUBLIC-DEPLOYMENT.md).

### Coming from Haven

Import / Export takes a Haven backup (`haven_backup.zip`) or pulls from a running Haven, signed in with your own signer. torii checks every signature, skips repeats and sends nothing on. One import takes up to 100 MiB and 100,000 events.

## Supported NIPs

NIP-11 advertises 1, 9, 11, 40, 42, 45, 50, 62, 67, 70, 77 and 86.

- **Served:** NIP-01, 09 (author-only deletions), 11, 40 (expiration), 42 (sign-in), 45 (counts), 50 (search), 62 (requests to vanish), 67, 70 (protected events) and 77 (negentropy).
- **Search** finds notes, comments, articles and profiles you can see by their words, newest first. Every word must match, and the last may be the start of one.
- **Private by kind:** DMs (NIP-17, NIP-59 gift wraps, NIP-04) go only to their parties. App data and drafts (NIP-78, NIP-37) go only to their author.
- **Used for routing:** NIP-02 follows, NIP-65 relay lists and NIP-17 DM relays.
- **Dashboard and management:** NIP-07, NIP-46 and NIP-98.
- **Optional:** NIP-66 relay monitors (below). torii never announces itself through NIP-66.

### Relay monitors

List NIP-66 monitors you trust under `[discovery] monitors` (up to 16, also in Settings) and torii fetches their reports hourly from your discovery relays. It skips a follow's relay when every trusted monitor reporting on it says it's offline, and reads fast relays first. It never skips members' own relays or relays no monitor mentions, and ignores the monitors if they'd rule out more than three quarters of its relays. The discovery relays must carry the monitors' reports. Asking reveals to them which relays torii reads, much as relay-list lookups already reveal whom you follow.

### Managing torii over NIP-86

The owner can manage torii from any NIP-86 client at the relay's URL. Changes apply at once.

- **Members:** `listallowedpubkeys`, `allowpubkey`, `unallowpubkey`.
- **Banned keys:** `banpubkey`, `unbanpubkey`, `listbannedpubkeys`. A banned key loses membership and can't write. What it already wrote stays stored.
- **Banned events:** `banevent`, `unbanevent` (or `allowevent`), `listbannedevents`. A banned event is deleted and refused from then on.
- **Relay details:** `changerelayname`, `changerelaydescription`, `changerelayicon`.
- `supportedmethods` lists them all.

Bans also show under Settings > Aggregator, with an Unban button on each.

## Development

torii is written in Rust, with axum, nostr and LMDB (through heed). The dashboard is plain HTML, CSS and JavaScript with no build step.

- `crates/torii`: the relay, ingest, outbox, retention and dashboard.
- `crates/torii-store`: the event store.
- `tests/blackbox`: end-to-end tests and the soak test ([README](tests/blackbox/README.md)).
- `fuzz/`: fuzz targets for the parsers ([README](fuzz/README.md)).
- `deploy/`: the systemd unit, Caddy configs and the public deployment guide.

See [CONTRIBUTING.md](CONTRIBUTING.md) for building and testing, and [CHANGELOG.md](CHANGELOG.md) for release history.

## Security and license

Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes. torii is MIT licensed; see [LICENSE](LICENSE).
