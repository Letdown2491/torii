# Changelog

## v0.44.0 (unreleased)

A feature release: NIP-50 search over notes, comments, articles and profiles, on a new store layout.

**What to do.**

- **Back up before upgrading.** The first time 0.44 opens the store, it rewrites it in a new format (schema 3), which takes a while on a large store: about 14 seconds for 300,000 events on a laptop. Meanwhile `/healthz` answers `{"status": "upgrading"}` and clients are asked to come back shortly. The new store is written beside the old one, and with the search index it can be bigger than the old one, so the disk needs about one and a half times as much free space as the store takes now. If it hasn't, or the store's map has no room, torii stops, changes nothing and says what to do. 0.43 can't open the new format, so keep a copy of the data folder if you may want to go back.

Changes:

- **A smaller store (#141).** Each event now gets a serial number when it is stored, and its body and every index entry are keyed by that number instead of the 32-byte event id. New bodies go at the end of their table, so its pages fill up, and the index by author alone is gone: the author and kind index answers those filters now. On the benchmark's 301,017 events the store takes 354 MB, down from 500 MB, loads and takes writes about a quarter faster, and answers queries as fast as before with the same memory. COUNT and negentropy are still answered from the indexes without reading event bodies.
- **Search (NIP-50, #4).** Clients can now search notes, comments, long-form articles and profiles (by name, display name, NIP-05 and about) with a `search` filter, and NIP-11 lists NIP-50. A search covers exactly what the same filter without it would: each member's own view, and in public mode only the public view, so it never reaches another member's feed or inbox, and DMs and other kinds aren't indexed at all. Every word must match, in any case, and the last may be the start of a word, so search-as-you-type works. Results come newest first, with no ranking, and combine with the filter's kinds, authors, time range and limit; COUNT works too. Links, `nostr:` references, long hex strings and a few very common English words (the, and, is, and so on) are left out, Chinese, Japanese and Korean are matched in character pairs, and NIP-50's `key:value` extensions are ignored. The index lives in the store, so it needs no other service and is in every backup. It costs disk and write speed: on the benchmark's 301,017 events, whose notes average 39 words, the index takes 357 MB, so the store takes 714 MB instead of 355 MB (0.43 took 500 MB), and the relay takes about 9,100 writes a second instead of 14,400 and loads about 7,000 events a second instead of 11,300. Queries without a search are as fast as before. Shorter notes cost less. A 0.44 development build's store gets its index built on the first start, in about 12 seconds for 300,000 events.

## v0.43.1 (2027-01-02)

A bug fix release.

Changes:

- **A refused gift wrap now says `restricted:` (#145).** In public mode, a gift wrap sent by a connection signed in with a key its recipient doesn't trust was refused with `blocked:`. It now gets `restricted:`, the NIP-42 prefix for a signed-in key that isn't allowed, so a client that signed in with the wrap's one-time key can tell it should sign in as its user instead. The wrap is accepted once it does.

## v0.43.0 (2027-01-02)

A feature release: torii now shows which people you follow it can't reach, skips relays that trusted NIP-66 monitors report offline, retries failed deliveries, takes more NIP-86 management methods, and ships static binaries and Docker images for x86-64 and ARM64.

**What to do.**

- **Docker:** `docker-compose.yml` now runs the published image. Run `docker compose pull torii`, then `docker compose up -d`. If your UID or GID isn't 1000, keep building locally with `docker compose up -d --build`. The image no longer has a shell, so `docker compose exec torii sh` stops working.
- **Release binaries:** the glibc x86-64 tarball is gone. Download `torii-v0.43.0-x86_64-linux-musl.tar.gz` or `torii-v0.43.0-aarch64-linux-musl.tar.gz` instead. These static builds answer queries about 20% slower, so build from source or use the Docker image if that matters to you.
- **The store is unchanged:** 0.42's data folder opens as it is.

Changes:

- **More NIP-86 management methods (#23).** The owner's NIP-86 API can now ban keys and events, with a reason, and list and lift those bans, remove a member without banning them (`unallowpubkey`), and change the relay's name, description and icon, which NIP-11 shows at once. A banned key stops being a member and can't write here; a banned event is deleted and refused from everyone. The owner sees both lists in Settings and can lift a ban there, and the dashboard won't add a banned key as a member until its ban is lifted. `banpubkey` now keeps a real ban list: before, it only removed the member. README's "Managing torii over NIP-86" has the details.
- **Failed deliveries are retried (#6).** When one of your relays doesn't take an event you publish, torii tries it again after a minute, ten minutes, an hour and six hours, then gives up and leaves the failure on the Archive. A relay that was unreachable, timed out, or answered `rate-limited:` or `error:` is retried; one that refused the event for good (`blocked:`, `invalid:`, `restricted:` and the like) is not, since it would refuse it again. A relay still in torii's penalty box for unreachable relays isn't dialled: it is tried again when the penalty ends, without using up one of the tries. Retries count against the same per-member sending rate as new posts, and at most 200 deliveries per member, and 5,000 in all, wait for a retry at once. The schedule is kept with the delivery records, so a restart picks it up where it left off. The Archive's per-relay detail now shows why each relay failed and when torii will try again, and a "retry failed" button sends the event again to the relays that didn't take it, now. The old single retry five seconds after the first send is gone: the first scheduled retry takes its place.
- **Feed coverage (#2).** torii now shows which of the people you follow it can't read, and why: no relay list, no usable relays, or relays that are offline, refuse torii or send nothing. Each member sees their own follows: counts of covered, partly covered and unreachable ones, and the unreachable ones by name (the first 200), on the Relays tab, or on Sources for the owner. The Overview says how many may be missing notes when any are. It is built from what torii already knows, with no new traffic to other relays.
- **Relay monitors (NIP-66, #25).** List the relay monitors you trust under `[discovery] monitors`, or in Settings next to the discovery relays, and torii reads their reports (kind 30166) from the discovery relays every hour for the relays your follows publish to. A follow's relay that every trusted monitor reporting on it calls offline isn't dialled; that follow is read from the discovery relays instead, and Feed coverage says why. Among a follow's relays, the ones monitors report fast are read first. Sources shows the monitors' view next to torii's own numbers, and how many relays it skips. A relay no monitor mentions is never skipped, nor are members' own relays, and when the monitors would rule out most relays torii ignores them. Nothing is fetched with no monitors listed, which is the default. Asking reveals the relays torii reads from to the discovery relays; README's "Relay monitors" has the details.
- **Static binaries and a multi-arch image for x86-64 and ARM64 (#11).** Each release now carries static Linux binaries, `torii-vX-x86_64-linux-musl.tar.gz` and `torii-vX-aarch64-linux-musl.tar.gz`, each with a `.sha256`. They run on any distribution with nothing else installed, a Raspberry Pi 4 or 5 on a 64-bit OS included, and replace the glibc x86-64 tarball. They answer queries about 20% slower than a glibc build. Docker images for the same two architectures are published at `ghcr.io/letdown2491/torii`, tagged with the version and `latest`; they stay glibc builds, so they keep today's speed and memory. `docker-compose.yml` now runs the published image: `docker compose pull torii`, then `docker compose up -d`. `docker compose up -d --build` still builds it from your checkout, and you need it if your UID or GID isn't 1000, since the published image runs as 1000:1000. The image is now based on distroless, with no shell.

## v0.42.0 (2027-01-01)

A feature release: torii can now serve members' public notes the way Haven does, import from Haven, honour requests to vanish and mute lists, count zaps of every kind, apply every setting live, log and export metrics like a server should, and answer COUNT and negentropy from its indexes without reading event bodies. The dashboard was redesigned after a full review, and works on phones.

**What to do.**

- **Back up before upgrading.** The first time 0.42 opens the store, it moves it to a new format (schema 2) in one step, before it starts listening, which takes a while on a large store. 0.41 can't open the new format, so keep a copy of the data folder if you may want to go back. If the store's map has no room for the upgrade, torii stops, changes nothing and tells you to raise `map_size_gb`. README's "Upgrading to 0.42" has the details.
- **Docker:** rebuild with `docker compose up -d --build`. The image's health check now waits up to 15 minutes for that first start. For public mode, start the bundled proxy with `docker compose --profile public up -d`; it serves the dashboard at your domain too, and `deploy/PUBLIC-DEPLOYMENT.md` says how to keep it private instead.
- **Logs:** torii now logs through `tracing`, with a timestamp and a level on each line. Use `-verbose` or `RUST_LOG` for more detail, and `TORII_LOG_FORMAT=json` for JSON lines. If fail2ban or another tool reads the log, match the message rather than the start of the line.

Changes:

- **Public mode (#20).** The owner turns it on in the Overview with one switch and a domain, and each member chooses whether to serve their public notes at that address. Anyone may then read those notes and the replies to them that passed the member's web of trust, and people the member trusts may reply, zap and DM them. Everything else stays private. Under Docker a bundled Caddy proxy gets the certificate, and a Check button tests each step of the setup. Strangers are held to small limits: 16 subscriptions, bounded reads, per-address rates with all Tor traffic sharing one, and checked signatures before any work. A zap sent straight to torii counts as coming from the wallet that signed it, so allow your wallet's key on the WoT tab to receive zaps from strangers this way.
- **Haven import (#103).** Import / Export takes a `haven_backup.zip`, or pulls straight from a running Haven in the browser, signing in with your own signer.
- **Requests to vanish (NIP-62, #21).** torii erases an author's events when they ask, members included, and refuses them from then on, from clients and other relays alike.
- **Mute lists (#3).** Each member's mute list (kind 10000), public and private, hides muted accounts from everything torii serves that member.
- **Zaps show what they brought (#132).** torii now collects nutzaps (NIP-61) and Scruple eCash zaps (kind 9322) for members, alongside Lightning zaps. Notifications show each zap's amount, the Archive shows what each of your notes was zapped, and Notifications open with what you were zapped in the last 7 days. Sats and XSL are counted apart. Notifications also filter by type: replies and mentions, reposts, reactions or zaps. eCash amounts are what the sender wrote, since only your wallet can redeem the tokens, and torii keeps eCash zaps unless you add their kinds to a retention tier. In public mode, they count as coming from whoever sent them, so the web of trust judges the real sender.
- **Reposts of protected events** (NIP-70) that embed them are refused.
- **Every setting applies live,** including the listen addresses, the data folder and the map size. Connected clients stay connected while a listener moves.
- **Logs and metrics.** torii logs through `tracing`, with levels, `RUST_LOG` and JSON output, and an optional `[metrics]` listener serves Prometheus metrics: connections, subscriptions, EVENTs by outcome, query and commit times, store size, background queues, memory and file descriptors.
- **Faster COUNT and negentropy.** They decide what a member may see from the store's indexes, without reading event bodies, and each is capped in how much it may read. REQ opens one read transaction for all its filters instead of one per filter.
- **Expired events are deleted** (NIP-40) during retention's regular pass. Before, they were hidden but kept. Expired deletion requests stay, so what they deleted can't come back.
- **A redesigned dashboard (#7, #9, #10).** Members get a Relays tab for their relay lists, the Overview guides you through connecting a client and lists the clients that signed in as you lately, the account menu shows which signer you use and can disconnect a remote one, and the layout fits phones, with finger-sized controls. The owner's switches for public mode, Tor, the web-of-trust inbox and pausing fetches sit together as tiles at the top of the Overview, the public card folds away behind its tile, and the longer hints are shorter. Notifications and the Archive show names instead of raw keys and JSON, and stale or confusing copy is fixed throughout.
- **Security: the file import checks who's asking first (#116).** It read an upload of up to 100 MiB before checking for a member's session, so anyone who could reach the dashboard could make torii hold many such uploads at once. It also carries on past a malformed line instead of stopping there, and a dropped upload no longer blocks that member's imports until a restart.
- **Private addresses stay private, whatever the kind.** torii already kept relay lists naming its private addresses to itself; now no event naming one is sent on or shown to public readers, including a request to vanish sent to torii alone.
- **Security: only Tor can say which circuit an onion visitor is on (#124).** The onion listener took any address a PROXY header named, from anyone who could reach it, so a container on a shared Docker network could skip the per-address cap or get someone else's address banned. It now takes only Tor's circuit addresses, and only from loopback, a trusted proxy or the Tor sidecar (`TORII_ONION_FROM`).
- **Security: dashboard sign-ins carry a one-time challenge (#125).** The page asks torii for a challenge and signs it into the sign-in event; each works once, for two minutes, from the browser it was issued to. A sign-in event signed ahead of time, or taken from someone else's sign-in, is refused.
- **A Haven backup can't make torii inflate more than it holds.** Entries that share data or repeat a name are refused, sizes are checked against the data, the whole archive may inflate to 512 MiB, and reading stops when the import reaches its cap.
- **Settings can't strand the data or the dashboard.** A data folder move that fails puts `data_dir` back in the config, and one whose state files didn't all land says to keep the old copy. The dashboard stays on the relay port until its own address is actually listening. A config that gives two listeners one address, or a size torii can't map, refuses to load, and the examples now give the dashboard port 3336, apart from the onion listener's 3335.
- **The Network panel shows the real address** outside Docker, from `listen_addr`.
- **Docker:** the public proxy's network hands out addresses above the proxy's own, so torii can't take it first.
- **Dependencies** are up to date, including Rust 1.101, heed 0.23, Caddy 2.11 and noble-secp256k1 3.3.0.
- **For contributors:** the dashboard's JavaScript is type-checked (#17) and a browser test walks every page in Chromium (#12). CI now also builds the Tor sidecar, validates the compose file and the bundled Caddyfile, runs cargo-deny over the black-box suite and the benchmark (failing on yanked crates), checks that the Dockerfile's Rust matches `rust-toolchain.toml`, and fails the benchmark when torii never starts. Releases must be tagged on main, the Tor image's base is pinned by digest, and Dependabot watches every Dockerfile, the compose file, and the suite's and benchmark's dependencies. Fuzz targets in `fuzz/` cover every parser that reads untrusted bytes, briefly on pull requests and for longer every week (#67). A soak test (`tests/blackbox/soak.sh`) runs torii for hours under load, with hostile traffic, and fails when its memory, descriptors, threads, store growth or latency trend upwards. It replaces `deploy/soak-watch.sh` and runs weekly (#68). To let the fuzz targets reach its code, torii is now a library with a small `main.rs`.

## v0.41.0 (2026-12-09)

A performance release: torii takes writes nearly three times as fast without stalling, uses half the memory, and shows its first warm-up on the Overview instead of an empty dashboard.

**What to do.**

- **Docker:** rebuild with `docker compose up -d --build`.
- **On btrfs (optional):** new stores are created with copy-on-write off, which stops slow disk commits. An existing store keeps copy-on-write until it is next compacted, and that only happens once half of it is free space. To move it over now, stop torii and run this in its data folder: `mv store store.old && mkdir store && chattr +C store && cp --reflink=never -p store.old/* store/ && rm -r store.old`. Other filesystems need nothing.

Changes:

- **Writes no longer stall.** torii takes about 13,000 notes a second from 16 writers, up from about 4,900, and its slowest acknowledgements (p99) dropped from 938 ms to under 100 ms. A save no longer holds a thread while it waits for the disk, and a connection may now have 128 EVENTs waiting, up from 32. Live delivery takes about 14 ms, down from about 35.
- **Half the memory.** torii's heap peaks at about 120 MB, down from about 240 MB, and under the benchmark's load it peaks at about 250 threads, down from 525. glibc is now limited to eight memory arenas, which costs about 6% of peak query throughput. Set `MALLOC_ARENA_MAX` to choose another limit.
- **No copy-on-write on btrfs.** The store's folder is created with copy-on-write off, since on btrfs each disk commit took 100 ms or more, and up to 2 seconds now and then. Other filesystems are unaffected.
- **The first warm-up shows on the Overview.** Right after setup, the Overview shows torii finding who members follow, looking up where they post, and fetching recent history, with live numbers. It ends when every relay has answered, or after three minutes, and shows only once. Members see the steps without the relay's numbers.
- **For contributors:** `relaybench` no longer hangs when a relay stops acknowledging writes, tests wait for log lines instead of reading the log once, and heed is updated to 0.21.

## v0.40.0 (2026-12-09)

A security and performance release: it fixes everything a full audit of 0.39 found, including six security advisories, and makes torii much faster at writing, replying and reading broad queries.

**What to do.**

- **Docker:** rebuild both images with `docker compose up -d --build`. The Tor sidecar now connects to torii's new onion port, 3335, which only this release listens on.
- **Names torii can't discover:** if clients reach torii by a LAN hostname, a MagicDNS name, or the host's address when torii runs in Docker, list it in the new `private_hosts` setting, or their sign-ins are refused. localhost, the onion address and (outside Docker) the machine's own addresses work without it.
- **Public instances:** sign-ins are accepted for `service_url` on its own port only, and the per-address cap now closes a client's oldest connection behind your proxy too, instead of answering 429.

Changes:

- **Security: sign-ins are checked against torii's own addresses.** NIP-42 AUTH, the dashboard's NIP-98 sign-in and NIP-86 calls are accepted only when signed for an address torii knows is its own, never for the one in the request's Host header.
- **Security: NIP-04 DMs are private.** Kind 4 DMs are readable only by their sender and recipient, no longer by the sender's followers or by id.
- **Security: connections can't be used to lock members out.** Requests must send their headers within 30 seconds, websockets that haven't signed in close after two minutes, and a client address may hold `max_conns_per_ip` such connections: one more closes the oldest. Over the onion each Tor circuit counts on its own. A stranger's EVENT is refused before its signature is checked, and a connection may try AUTH 32 times.
- **Security: other relays can't fill the store or memory.** Only mentions a member will see make torii fetch what they point at, upstream events are checked like client ones, and torii holds at most 1,024 relay connections.
- **Security: the dashboard can't be driven from another page.** Changes must be JSON POSTs from the dashboard's own origin, each endpoint takes only its own methods, the https session cookie is `__Host-`, and a settings save without members no longer removes them all.
- **Security: torii won't dial tailnet or other non-public addresses**, including carrier-grade NAT (Tailscale's 100.64.0.0/10) and NAT64 or 6to4 forms of private addresses.
- **Private events stay home.** Drafts, app data, the private-relay list and NIP-70 protected events are no longer sent to your public relays, and torii's private addresses are never announced.
- **Much faster.** Saves share disk commits (about 50 times the write rate), replies skip a 40 ms wait and leave in one write, stored events go out as stored, and broad queries read only what the member may see. Live delivery is about 30 ms, and the release build is a quarter smaller. `bench/README.md` compares torii with strfry and rnostr.
- **Quick toggles and Pause fetching.** The Overview switches Tor routing, the web-of-trust filter and the new Pause fetching on and off, all live. Pausing stops every fetch from other relays and catches up when you resume.
- **The size cap works.** Retention prunes at `global_max_gb` but never past 90% of the store's map, members' own events always have room, and `map_size_gb` defaults to 16.
- **Your config stays yours.** Dashboard saves keep comments, key order and hand-made tiers, concurrent changes both land, and hand edits apply within seconds. Mistakes are named at startup and on the Overview.
- **Failures are reported.** State that can't be saved, broken exports and imports, store errors and rate limits say so instead of answering as if they worked.
- **Reliable deletions, compaction and shutdown.** A deletion and its tombstone are written together, compaction no longer stops writes and never swaps in an empty copy, and shutdown takes 30 seconds at most.
- **Threads, comments and the web of trust** survive slow relays, partial fetches and a bad load, and blocked authors stay hidden inside threads.
- **Members aren't linked.** Inbox and DM subscriptions go one REQ per member, and under Tor each on its own circuit.
- **Limits on what one connection may ask for**, published in NIP-11 and refused with a reason.
- **Dashboard accessibility**: keyboard and screen reader support, labels on every field, and 4.5:1 contrast.
- **Licences ship with torii**, served at `/licenses`.
- **Starts without CA certificates**, with profile pictures off.
- **For contributors:** a benchmark in `bench/` with a regression check in CI, cargo-deny dependency checks, a pinned toolchain, tests that fail when what they guard breaks, and releases made from tags by a workflow.

## v0.39.0 (2026-12-08)

torii is now written in Rust. It keeps the same config, dashboard and behaviour, moves your events over by itself on first start, and adds remote-signer sign-in and a map of your circle.

**What to do.** Nothing, in most cases: upgrade and start it.

- **Docker:** rebuild with `docker compose up -d --build`.
- **From source:** torii now builds with `cargo build --release -p torii`, which needs Rust and a C compiler instead of Go. The binary takes the same `-config` flag, and `deploy/torii.service` is unchanged.
- **Your events:** on its first start, 0.39 moves your events from `data_dir/events` into its new store, `data_dir/store`, before it serves. It needs about as much free disk as the old store takes. The owner's dashboard then offers to delete the old store.

Changes:

- **Rewritten in Rust.** Every feature of 0.38 came across, checked by a black-box suite that both versions passed. The image now builds and runs on Debian 13, and the Tor sidecar on Alpine 3.25.
- **Your events move over on first start.** Every event is checked on the way, expired ones are left behind, deletions still hold, and a move that's interrupted carries on at the next start. Meanwhile `/healthz` answers `{"status": "upgrading"}`, so container health checks wait.
- **Sign in with a remote signer (NIP-46).** Paste a `bunker://` URI, or scan the sign-in page's QR code with a phone signer such as Amber. torii sends signers its name and icon, follows a signer that moves to other relays, and tells it when you sign out. Extension sign-in is offered only when there's an extension.
- **Your Circle.** The WoT tab opens on a map of you, your best-connected follows and the accounts most of them follow. Select anyone to see who connects you, and follow them from there. The other tabs are now **Extended Circle** (was Suggestions) and **Outside Your Circle** (was Filtered).
- **Security: private kinds stay private.** Other members could read your app data (NIP-78) and drafts (NIP-37) if they followed you, and anyone holding the id of another member's DM or app data could fetch it by id. Both now go only to their owner.
- **Current NIPs.** torii sends its NIP-42 challenge as soon as a client connects and accepts several keys on one connection, treats empty filter lists as matching nothing, adds the NIP-67 `finish` hint to EOSE, delivers ephemeral gift wraps (kind 21059) to their recipient, sends full CORS headers on NIP-11, and answers an unsigned NIP-86 call with 401. The dashboard's signer handles NIP-44 messages over 64 KB.
- **Bigger events.** 0.38 couldn't store content over 64 KB. torii now takes any message up to 512 KB, and says so in NIP-11.
- **Public instances: refused sign-ins are logged**, with the client's address, for fail2ban.
- **Dashboard polish.** The Overview's numbers and the Sources buttons explain themselves on hover, dropdowns match the page, and the default relay description reads "A private relay for you and people you trust." instead of "private outbox aggregator".
- **Docs rewritten.** The README, the deployment guide, the security policy and the config templates are up to date. The Docker template's connection cap comment was wrong (0 means the default of 32; a negative value turns it off), and its retention now matches the defaults.

## Earlier releases

Versions up to 0.38.0 were written in Go. Their tags carry a one-line summary each: `git tag -n`.
