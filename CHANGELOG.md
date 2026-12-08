# Changelog

## v0.39.0 (unreleased)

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
