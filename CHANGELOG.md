# Changelog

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
