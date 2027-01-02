# torii

torii is a private nostr relay for you and people you trust. Point your client at it as your only relay, and torii does the outbox model's legwork for you: it gathers your follows' notes from wherever they publish, sends your notes to your own relays and to the people you reply to, and collects what's addressed to you. It never holds your key.

## What it does

- **Your feed in one place.** torii reads everyone you follow from the relays they publish to (their NIP-65 write relays) and keeps a local copy, so your client gets one complete, deduplicated feed from a single connection. When someone you follow can't be read (they publish no relay list, or their relays are down or turn torii away), the dashboard says who and why.
- **Your notes go where they belong.** When you publish, torii passes your signed event on to your own write relays, and sends replies and mentions to the read relays of the people they tag. A relay that was down gets it on a later try.
- **Notifications from your circle.** torii collects the replies, comments, mentions, reposts, reactions and zaps (Lightning, nutzaps and Scruple eCash) addressed to you from your read relays, and shows what each zap brought. It holds back the ones from accounts outside your web of trust (the people you follow and the people they follow), except direct replies to your own notes, and you can review what it held back.
- **Private messages.** torii collects your NIP-17 DMs from your DM relays and delivers the ones you send to your recipients' DM relays. It can't read them, and it serves each one only to the person it's addressed to.
- **Your archive.** Your own events stay until you delete them, while everyone else's age out on a schedule you choose. You can pull in your history from your relays, and export everything as JSONL.
- **Several people, kept apart.** Each member sees only their own feed, notifications, archive and DMs.
- **Private by design.** Reading and writing need a member's NIP-42 sign-in. torii never announces itself or appears in anyone's public relay list. The exception is [public mode](#public-mode), which the owner and each member turn on for themselves.

torii is in beta (0.x). It's in daily use and has been through security, resilience and performance reviews, but expect rough edges and the occasional breaking change. It's meant to run privately, on your own machine or server, reached over Tailscale or a Tor onion address. A public instance is supported behind a TLS reverse proxy: see [deploy/PUBLIC-DEPLOYMENT.md](deploy/PUBLIC-DEPLOYMENT.md) and [SECURITY.md](SECURITY.md).

## Run it with Docker

The compose file starts torii with a Tor sidecar. The sidecar gives torii an onion address and carries all its connections to other relays over Tor, with no Tor setup on your side.

```sh
cp config.docker.toml.example config.docker.toml   # then add your npub under [[members]]
cp .env.example .env                                # your UID and GID, and where to publish the port
docker network create nostr-shared                  # once; see below
docker compose pull torii                           # the published image
docker compose up -d
```

The image is published at `ghcr.io/letdown2491/torii` for x86-64 and ARM64 (a Raspberry Pi 4 or 5 on a 64-bit OS, or an ARM server), and Docker picks the right one. Compose runs `latest`; set `TORII_VERSION` in `.env` to hold a version. To build the image from your checkout instead, run `docker compose up -d --build`. Build it yourself too if your user's UID or GID isn't 1000, since the published image runs as 1000:1000 and a local build takes yours from `.env`.

The dashboard is then at `http://127.0.0.1:3334/`, and so is the relay for clients on the same machine. The dashboard's Overview shows your onion address once Tor has published it; give it to the people you trust, or add it to clients on other devices. To reach torii over your LAN or Tailscale instead, set `TORII_BIND` in `.env`.

`config.docker.toml` and `.env` are yours to edit, and git ignores them. The dashboard's Settings write to `config.docker.toml` too. Create `.env` even if you keep its defaults: the compose file mounts it, and without it Docker makes an empty folder in its place, so the dashboard can't change the bind.

`nostr-shared` is a Docker network for other containers on the same host, such as a nostr client, to reach torii at `ws://torii:3334` without publishing it anywhere. Create it once even if you don't use it, or remove it from `docker-compose.yml`.

## Run a release binary

Each [release](https://github.com/Letdown2491/torii/releases) has a static Linux binary for x86-64 and for ARM64 (a Raspberry Pi 4 or 5 on a 64-bit OS, or an ARM server). It needs nothing else installed and runs on any distribution. It answers queries about 20% slower than a build from source or the Docker image, which use the system's glibc. Download the one for your machine, check it, and unpack it:

```sh
v=0.43.0 arch=$(uname -m)   # x86_64 or aarch64
name=torii-v$v-$arch-linux-musl
curl -LO https://github.com/Letdown2491/torii/releases/download/v$v/$name.tar.gz
curl -LO https://github.com/Letdown2491/torii/releases/download/v$v/$name.tar.gz.sha256
sha256sum -c $name.tar.gz.sha256
tar -xzf $name.tar.gz && cd $name
cp config.example.toml config.toml   # then add your npub under [[members]]
./torii -config config.toml
```

To run it as a service, copy `torii` to `/usr/local/bin/` and use the systemd unit in `deploy/torii.service`.

## Run it from source

Building needs Rust 1.88 or later (with rustup, the version in `rust-toolchain.toml` is fetched for you) and a C compiler, for LMDB, secp256k1 and aws-lc, the TLS library's cryptography.

```sh
cargo build --release -p torii
cp config.example.toml config.toml   # then add your npub under [[members]]
./target/release/torii -config config.toml
```

Open `http://127.0.0.1:3334/` to reach the dashboard, and point your nostr client at `ws://127.0.0.1:3334`. To check that it's serving:

```sh
curl -s -H 'Accept: application/nostr+json' http://127.0.0.1:3334/ | jq
```

`deploy/torii.service` is a systemd unit for running it as a service.

torii takes three flags: `-config <path>` (`config.toml` in the current folder if left out), `-verbose` for debug logging (see [Logs](#logs)), and `-health`, which asks the torii running on that config's `listen_addr` for `/healthz` and exits 0 if it answers, for container health checks.

## Changing settings

The dashboard's Settings write to the config file, and torii also notices when you edit the file by hand. Either way, every setting applies within a few seconds, with no restart. A new address is bound before the old one closes, so connected clients stay connected, and if it can't be bound torii keeps the old one and says why on the owner's Overview. A new `data_dir` gets a copy of the store while torii serves, and the old one is left for you to delete. The copy needs free space for the whole store, and under `deploy/torii.service` the new folder must be one the unit lets torii write (`ReadWritePaths`). Under Docker, a new `TORII_BIND` applies on the next `docker compose up -d`, since it's a port mapping on the host.

If an edit leaves the file unreadable, torii keeps the settings it had, logs why, and shows the problem on the owner's Overview.

## Logs

torii logs to stderr (`docker logs torii`, or the journal under systemd), one line per message, with a timestamp and a level, and each message names the part of torii it comes from, such as `ingest:` or `outbox:`. Info and up are shown by default.

- **More detail:** run with `-verbose` for torii's debug messages too, or set `RUST_LOG` to choose per module, for example `RUST_LOG=info,torii::outbox=debug` to follow relay routing alone.
- **For log collectors:** `TORII_LOG_FORMAT=json` writes one JSON object per line, with the level, the module and the message.
- **Never logged,** at any level: private keys, dashboard sessions or the content of DMs.

If you filter torii's log with fail2ban or a similar tool, anchor your patterns on the message, not the start of the line, since each line begins with a timestamp and a level (or is JSON).

## Metrics

Set `[metrics] listen_addr` (for example `127.0.0.1:9334`) and torii serves Prometheus metrics at `/metrics` on that address: connections, subscriptions, EVENTs by outcome, query and commit times, store size, background queues, memory and file descriptors. The address is torii's alone for metrics, never the relay's or the dashboard's, so keep it private. Like every setting, it applies without a restart. Under Docker the address is inside the container, so use `0.0.0.0:9334` and let your scraper reach it over a Docker network; don't publish it on the host's public interface.

## Backups

Everything torii keeps is in its data directory (`data_dir`, or the `torii-data` volume under Docker): the event store in `store/`, and small JSON files beside it with dashboard state such as trust lists, dismissed notifications and thread context. Back up the whole directory, and your config file too (plus `.env` under Docker).

torii writes to the store all the time, so a plain copy taken while it runs can be inconsistent. Stop it while you copy:

```sh
# systemd, with data_dir = "/var/lib/torii"
sudo systemctl stop torii
sudo cp -a /var/lib/torii /var/backups/torii-$(date +%F)
sudo systemctl start torii

# Docker
docker compose stop torii
docker compose cp torii:/data ./torii-backup-$(date +%F)
docker compose start torii
```

To back up without stopping it, copy the store with LMDB's `mdb_copy` (in your distribution's `lmdb` or `lmdb-utils` package), which takes a consistent snapshot of a store in use, then copy the JSON files: `mdb_copy -c /var/lib/torii/store /var/backups/torii/store`. To restore, stop torii, put the directory back, and start it.

Members can also export their own events from the dashboard (Import / Export), which is the way to move one person's history elsewhere. It isn't a backup of the relay. Scheduled backups are planned (#5).

## Upgrading to 0.43

The store is unchanged from 0.42, so there's nothing to migrate.

- **Docker:** `docker-compose.yml` now runs the published image. Run `docker compose pull torii`, then `docker compose up -d`. If your UID or GID isn't 1000, keep building with `docker compose up -d --build`. The image is now distroless, with no shell, so `docker compose exec torii sh` no longer works.
- **Release binaries:** the glibc x86-64 tarball is gone. Download the static `x86_64` or `aarch64` tarball instead (see [Run a release binary](#run-a-release-binary)), or build from source if the static build's slower queries matter to you.

## Upgrading to 0.42

**Back up before the first start.** 0.42 adds two indexes to the event store (schema 2), so COUNT and negentropy can be answered from the indexes. The change is one-way: 0.41 refuses to open a schema 2 store, so the only way back is the backup. See [Backups](#backups).

- **It runs at startup, before torii listens.** torii reads every event once and logs when it starts and finishes. On a large store that takes a while, and until it's done nothing answers, not even `/healthz`. The Docker image's health check allows 15 minutes for it before counting failures.
- **It needs room in the map.** If the new entries don't fit in `map_size_gb`, torii stops with an error that says so and changes nothing. Raise `map_size_gb` in the config and start it again.
- **If it's stopped partway,** nothing was written, and it starts over at the next start.

Also new in 0.42:

- **Logs** come through `tracing`, with a timestamp and a level on each line. `-verbose` and `RUST_LOG` choose how much you see, and `TORII_LOG_FORMAT=json` writes JSON. Update any filter that matched the old lines. See [Logs](#logs).
- **Metrics** are off until you set `[metrics] listen_addr`. See [Metrics](#metrics).
- **Expired events are deleted** (NIP-40) during retention's regular pass, where before they were only hidden.
- **Public mode** stays off until the owner turns it on. See [Public mode](#public-mode).

## Upgrading from 0.38

Upgrade and start torii; there's nothing else to do. Your config, settings, trust lists, dismissed notifications and other dashboard state carry over unchanged, and so do your events.

0.38 kept events in `data_dir/events`, and 0.39 keeps them in `data_dir/store`, in a different layout. On its first start, 0.39 moves everything from the old store into the new one before it starts serving: every member's events and DMs, follows' feeds, threads and everything else, with each event's signature checked on the way. Expired events stay behind. This takes a few minutes on a large store. Meanwhile `/healthz` answers `{"status": "upgrading"}` (with a 200, so a container health check waits), and everything else gets a 503 asking clients to retry shortly. If torii is stopped partway, it carries on from where it stopped at the next start.

The move needs about as much free disk as the old store takes. If there isn't enough, torii starts without moving anything, says so in its log and on the owner's dashboard, and tries again at the next start.

Once it's done, the owner's dashboard says how many events moved, and offers to delete the old store. You can also delete `data_dir/events` yourself. Members don't see any of this.

## The dashboard

Open torii's address in a browser to get the dashboard; nostr clients get the relay at the same address. Sign in with a browser extension (NIP-07) or a remote signer (NIP-46): paste a `bunker://` URI, or scan the page's QR code with a phone signer such as Amber. Your key never reaches torii. The account menu shows which signer you're signed in with. The dashboard works on phones as well as on a desktop.

Every member gets:

- **Overview:** your own numbers, how many people you follow may be missing notes (when any are), and how to connect a nostr client to torii, with its address to copy. Hover over a number to see what it counts. Right after setup it also shows what torii is doing while it fills in: finding the members' follows, looking up their relays and fetching recent history.
- **Notifications:** what torii collected for you, searchable and paged. Remove what you don't want, or switch the web-of-trust filter off to see everything.
- **Archive:** your own events, with whether each reached your relays, and for each relay that didn't take one, why. torii retries a relay that was down or busy after a minute, ten minutes, an hour and six hours, but not one that refused the event for good, and "retry failed" sends it again at once. Import your history from your relays here, and delete your events (a signed NIP-09 deletion, sent to your relays too).
- **Relays:** your relay lists, the outbox and inbox relays (NIP-65) and your DM relays (NIP-17). Saving signs the new list with your signer and publishes it. Below them, **Feed coverage** counts how many of the people you follow torii can read, partly read or not read at all, and names the unreachable ones (the first 200) with the reason: no relay list, no usable relays, or relays that are offline, refuse torii or send nothing. It is worked out from what torii already knows, without asking any relay.
- **WoT:** your web of trust, while the filter is on. **Your Circle** maps you, your best-connected follows and the accounts most of them follow; select anyone to see who connects you, and follow them from there. **Extended Circle** lists accounts your follows trust that you don't follow yet. **Outside Your Circle** shows whose notifications are being held back, and lets you allow or block them.
- **Import / Export** (in the account menu): download your own events, or everything you can see, as JSONL, with or without your encrypted DMs, or load a JSONL file back in. You can also bring everything from Haven here, from its backup file or from the running relay (see "Coming from Haven" below).

The owner also gets:

- **Overview switches:** whether torii routes over Tor, filters inboxes by web of trust, or has paused fetching, flipped right there, and the public mode switch.
- **Sources:** every relay torii reads from and how much each delivers, what your trusted relay monitors say about it (when you list any), what's stored by kind, and buttons to reconcile, re-resolve the follow graph (which also backfills what the feed is missing) or prune now. The owner's Feed coverage sits here rather than on Relays. It covers the owner's own follows, like everyone else's, since members' follows are their own.
- **Settings** (in the account menu): members, which kinds torii gathers, retention, network access, the discovery relays and relay monitors, and the switches for the web-of-trust filter, thread completion and the rest. Every change applies straight away.

The owner is the key set as `owner` under `[dashboard]` in the config, or the first member listed if that's empty.

## Using torii with a client

torii isn't a general public relay, and on purpose it behaves differently from one:

- **Use it as your only relay, or at least your main one.** torii serves a curated mirror of your world: your events, your follows' events and your notifications. Added as one relay among many, its scoped results mix confusingly with other relays' full ones. Unless you turn on public mode (below), it never appears in your NIP-65 relay list, so it stays your private back end.
- **Your client must support NIP-42.** Every read needs a member's sign-in, so a client that can't authenticate sees an empty relay, or only members' public events in public mode. Most current clients sign in automatically.
- **A global or explore feed will be empty**, and the profile of a stranger you don't follow won't load. torii mirrors your follow graph and your notifications, not the whole network. A note torii already holds can still be fetched by its id.
- **Notifications are filtered to your web of trust.** A mention, reaction or zap from an account outside it is held back; review it on the WoT tab, or choose "show all" above your Notifications. The owner can also switch the filter off for everyone in Settings. A direct reply to one of your notes always comes through, and an account you've blocked stays blocked.
- **Your mute list is honoured.** Anyone on your NIP-51 mute list is hidden from everything torii serves you, whether or not the filter is on. Private mutes count too: the dashboard decrypts them with your signer when you sign in.
- **Reaction and zap counts reflect your circle**, since torii gathers your follows' reactions and zaps, not everyone's.

## Public mode

torii can also be a public relay for you, the way Haven is: it serves your public events to anyone and takes replies addressed to you, so you can list it in your NIP-65 relay list. Members who don't opt in stay private.

It's two switches on the dashboard's Overview. The owner turns on **Public mode** and types the domain, and torii sets `service_url` and checks, step by step, that the domain resolves, ports 80 and 443 answer, a certificate was issued and the domain reaches this relay. Then each member turns on **Serve my public notes**, and torii offers to add its address to their relay lists (NIP-65 and NIP-17), signed with their own signer. Turning either off makes those notes private again at once, and the dashboard offers to take the address back out of the lists. In the config, these are `[public] enabled` and `domain`, and `public = true` under a `[[members]]` entry.

- **Anyone may read** your public events, and the replies, mentions, reactions, reposts and zaps to you that passed your filters. Never a DM, a draft, app data, your follows' notes, or a relay list that names one of torii's private addresses.
- **Your web of trust may write.** Replies and mentions for you are accepted from accounts in it, and a stranger's direct reply to one of your notes is accepted too. Gift wraps need the sender to sign in as someone you trust. A Lightning zap receipt counts as its signer's, your wallet service, so to take those zaps in, allow your wallet's key on the dashboard's WoT tab. Nutzaps and Scruple zaps are signed by their senders, so the web of trust judges them like replies.
- **Blocked and muted accounts are dropped quietly:** they're told their event was taken, so a stranger can't use the answer to find out whom you muted. What you muted is still missing from what torii serves, so someone who knows you follow an account can tell from its absence that you muted or blocked it.
- **Nothing else is accepted**, and readers who don't sign in are rate-limited per address. Everyone on the onion address shares one allowance, since each Tor circuit looks like a new address.
- **Signing in changes nothing** for members: they still see their whole feed.

Public mode needs torii reachable over TLS. With Docker, start the bundled proxy once with `docker compose --profile public up -d`: it asks torii which domain to serve and gets the certificate itself, so the domain is only typed in the dashboard. You still point the domain's DNS at the machine and forward ports 80 and 443. The bundled proxy serves the dashboard at the domain too, behind a member's sign-in, so you can manage public mode from anywhere; the deployment guide says how to keep it private instead. Without Docker, see [deploy/PUBLIC-DEPLOYMENT.md](deploy/PUBLIC-DEPLOYMENT.md).

### Coming from Haven

Import / Export takes a Haven backup (the `haven_backup.zip` that `haven backup` writes), or pulls from a running Haven: your browser connects to it and your own signer signs in to its private and chat relays, so torii never needs your key. Either way, torii keeps your own events from Haven's outbox and private relays, the DMs sent to you from its chat relay, and what tags you from its inbox, which your web-of-trust filter then judges as usual. Every signature is checked, repeats are skipped, and nothing imported is sent anywhere. One import takes a file of up to 100 MiB and 100,000 events; split a larger history into several files. Then turn on public mode and your switch, and torii takes Haven's place in your relay lists.

## Supported NIPs

torii speaks the relay protocol strictly and stores every kind of event as it is.

- **Served to spec:** NIP-01 (including replaceable and addressable events, and empty filter lists matching nothing), NIP-09 (deletions, by the author only), NIP-11 (with CORS), NIP-40 (expiration), NIP-42 (sign-in, challenged on connect, with several keys on one connection), NIP-45 (counts), NIP-62 (requests to vanish, from anyone, members included, whether sent to torii or fetched from a follow's relays), NIP-67 (a `finish` hint on EOSE when nothing was left out), NIP-70 (protected events, and reposts that embed them) and NIP-77 (negentropy).
- **Private by kind:** DMs (NIP-17 and NIP-59 gift wraps, including ephemeral ones, kind 21059) go only to their recipient, and NIP-04 DMs (kind 4) only to their sender and recipient. App data and drafts (NIP-78 kinds 78 and 30078, NIP-37 kinds 31234, 1234 and 10013) go only to their author, even to a member who has the event's id.
- **Used for routing:** NIP-65 relay lists, NIP-02 follow lists and NIP-17 DM relay lists.
- **Management:** the NIP-86 API, for the owner only, signed with NIP-98. See [Managing torii over NIP-86](#managing-torii-over-nip-86).
- **Dashboard sign-in:** NIP-07 and NIP-46, signed with NIP-98.
- **Read, optionally:** NIP-66 relay monitors' reports, to skip follows' relays they say are offline. See [Relay monitors](#relay-monitors).
- **Deliberately not:** announcing itself through NIP-66, or open writes.

NIP-11 advertises `supported_nips = [1, 9, 11, 40, 42, 45, 62, 67, 70, 77, 86]`.

### Relay monitors

NIP-66 monitors check relays and publish what they find: whether a relay is up, and how fast it answers. If you list monitors you trust under `[discovery] monitors` (npubs or hex keys, up to 16, or in Settings next to the discovery relays), torii asks the discovery relays hourly for those monitors' reports on the relays your follows publish to, and uses them in three ways:

- **Dead relays aren't dialled.** torii skips a follow's relay when every trusted monitor that reports on it says it's offline, and reads that follow from the discovery relays instead. A monitor says a relay is offline when its newest report on it is fresh but has no round-trip time, and the monitor announces (kind 10166) that it checks connections, or when it has stopped reporting on that relay while still publishing about others. A report counts as fresh for three times the frequency the monitor announces, or a day if it announces none.
- **Fast relays come first.** Among a follow's relays, those the monitors report as answering within a second are read before the rest, and slow ones last. Otherwise the follow's own order stands.
- **Sources shows their view** next to torii's own numbers, and Feed coverage names follows whose relays the monitors all report offline.

A relay no monitor mentions is never skipped, nor are members' own relays (their outbox, inbox and DM relays) or the discovery relays. If the monitors would have torii skip more than three quarters of the relays it reads from, it ignores them for that round. No monitors are listed by default, and with none, torii fetches nothing. The discovery relays need to carry the monitors' reports: a monitor names the relays it publishes to in its relay list (kind 10002), and adding one of them as a discovery relay will do.

Asking about those relays tells the discovery relays which relays torii reads from, much as looking up relay lists already tells them whom you follow. The requests go only to your discovery relays, over Tor when Tor is on. torii never publishes monitor events, or announces itself, through NIP-66.

### Managing torii over NIP-86

The owner can manage torii from any NIP-86 client, at the relay's own URL. Every change applies at once and survives a restart. `supportedmethods` lists the methods below.

- **Members:** `listallowedpubkeys`, `allowpubkey` and `unallowpubkey` read and change the member list in `config.toml`, as the dashboard does. The owner can't be removed this way.
- **Banned keys:** `banpubkey` (with an optional reason), `unbanpubkey` and `listbannedpubkeys`. A banned key stops being a member, and torii refuses every event it signed from any client, members re-sending it included, and from strangers in public mode. What it wrote before stays stored, since a ban isn't an erase, but public mode no longer serves it. Members who follow the key still get its new notes from other relays, since what they follow is their choice; ban a single event for anything torii shouldn't hold. `unbanpubkey` lifts a ban without making the key a member, and `allowpubkey` lifts it and adds them, as NIP-86 says. The dashboard's member list won't add a banned key, so a ban isn't undone by a slip: unban it first.
- **Banned events:** `banevent` (with an optional reason), `unbanevent` and `listbannedevents`. A banned event is deleted and refused from then on, whoever sends it, from other relays too, and a member can't pass it on as a DM to someone outside the relay. Lifting the ban doesn't bring it back, but it can be sent again. torii keeps no separate list of allowed events, so `allowevent` lifts a ban, as `unbanevent` does.
- **The relay's details:** `changerelayname`, `changerelaydescription` and `changerelayicon` write `[relay_info]` in `config.toml`, and NIP-11 answers with them at once. An empty value clears one.

The owner sees both ban lists in the dashboard, under Settings > Aggregator > banned, with an Unban button on each. Each ban list holds up to 10,000 entries, with reasons of up to 500 characters, in `bans.json` in the data folder. Roles, invite codes, moderation queues, kind lists and IP blocks aren't supported.

## Building and testing

torii is written in Rust: [axum](https://github.com/tokio-rs/axum) for HTTP and websockets, [nostr](https://crates.io/crates/nostr) for events and signatures, and LMDB (through [heed](https://crates.io/crates/heed)) for the event store. The dashboard is plain HTML, CSS and JavaScript served by torii itself, with no build step. torii was written in Go up to 0.38.

- `crates/torii`: the relay, ingest, the outbox, retention and the dashboard.
- `crates/torii-store`: the event store and its indexes, and the reader for 0.38's store.
- `tests/blackbox`: the test suite, which starts the built binary and talks to it only as clients and relays do, and the soak test, which runs it for hours under load and watches for leaks. See [its README](tests/blackbox/README.md).
- `fuzz/`: fuzz targets for the parsers that read untrusted bytes. See [its README](fuzz/README.md).
- `deploy/`: the systemd unit (`torii.service`), a Caddy config for your own proxy (`Caddyfile.example`), the bundled Docker proxy's (`Caddyfile.docker`) and the guide for public instances (`PUBLIC-DEPLOYMENT.md`).
- `tor/`: the Tor sidecar's image.

[CONTRIBUTING.md](CONTRIBUTING.md) covers building, testing and sending changes, and [CHANGELOG.md](CHANGELOG.md) lists what changed in each release.

## Security and license

Please report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes.

torii is MIT licensed; see [LICENSE](LICENSE).
