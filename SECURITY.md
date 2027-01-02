# Security policy

torii is beta software (0.x). It's designed to run privately: bound to localhost, reached over Tailscale or a Tor onion address, and open only to its members through NIP-42 sign-in. A public instance is supported behind a TLS reverse proxy, as [deploy/PUBLIC-DEPLOYMENT.md](deploy/PUBLIC-DEPLOYMENT.md) describes. Exposing torii's port directly to the internet, with no proxy, is not.

## Supported versions

Security fixes go into the latest release, currently 0.43.x. torii is in 0.x and moves quickly, so older versions aren't patched: upgrade to get a fix.

| Version | Supported |
| --- | --- |
| 0.43.x | Yes |
| Older | No |

## Reporting a vulnerability

Please report vulnerabilities privately, not as a public issue. Use GitHub's private reporting: **Security**, then **Report a vulnerability**, on this repository. Include:

- what the problem is and what it lets someone do;
- how to reproduce it, with a proof of concept if you have one;
- the version or commit, and how you run torii (Docker, a release binary or from source, Tor on or off).

You can expect a first reply within a few days. torii is a small project run on a best-effort basis, so there's no formal response time, but security reports come first.

## What's in scope

torii's security rests on a few promises. Anything that breaks one is in scope:

- **Members only.** Every read, write and count needs NIP-42 sign-in by a member, unless public mode is on, and then only within what [Public instances](#public-instances) describes. Anyone else getting at events, counts or metadata beyond that is a bug.
- **Members kept apart.** One member reading another's feed, notifications, archive, DMs, app data or drafts is a bug.
- **DMs carried blind.** torii never decrypts NIP-17 DMs, serves each gift wrap only to its recipient, and never stores one addressed to someone who isn't a member. Any way around that is a bug.
- **No keys.** torii never holds or receives a member's private key. Private NIP-51 list entries are decrypted by the member's own signer in the dashboard, and torii only receives the resulting references. Anything that needs a member's key to work is a bug.
- **Never announced.** torii never advertises itself, and must never appear in a member's published relay lists, unless that member turned on public mode for themselves, and then only at its public address.
- **No outbound abuse.** A relay list a member publishes must not be able to point torii's outbound connections at internal hosts, or turn torii into a spam amplifier.

## How torii handles what it exposes

Some of torii's features reach further than a relay usually does. This is how each is kept in bounds.

- **Signing in with a remote signer (NIP-46).** The dashboard can sign through a bunker or a phone signer instead of a browser extension. The page makes a throwaway key for the session and talks to the signer over the signer's relays, NIP-44 encrypted, so torii's server never sees anything that can sign. The session key lives in the tab's session storage and ends with the tab, unless you tick "Remember this browser for 30 days", which keeps it in local storage for that long. Signing out forgets it. When you connect by QR code or nostrconnect:// link, the signer must answer with the link's one-time secret before torii trusts it, so another signer listening on the same relay can't take the session over.
- **The dashboard's content security policy.** Scripts run only with a per-page nonce, and nothing may frame the page. Its `connect-src` allows `wss:` because a remote signer's relays can be anywhere. That lets the page open websockets, not load code.
- **Vendored cryptography.** The remote signer uses [noble-secp256k1](https://github.com/paulmillr/noble-secp256k1) for Schnorr signatures and ECDH. It's vendored unmodified in `crates/torii/src/dashboard/vendor/`, which records the release and its npm integrity hash, and is updated only by replacing it with a new release, checking the hash and running the black-box suite.
- **Connections and messages.** Each client address (an IPv6 /64 counts as one) may hold 32 connections without signing in (`max_conns_per_ip`). One more closes the oldest instead of being refused, so someone holding sockets open can't lock members out, and members' signed-in connections don't count. Over the onion each Tor circuit counts as an address of its own (with the bundled torrc, or `[tor] onion_listen`). Before signing in, a connection may try AUTH 32 times, and its EVENTs are refused before their signatures are checked. A message may be at most 512 KB. torii pings every 30 seconds and drops a connection that has been silent for 60. Signed-in members also have limits on subscriptions, filters and query sizes, which torii publishes in its NIP-11 document. In public mode, readers who don't sign in have tighter ones, which [deploy/PUBLIC-DEPLOYMENT.md](deploy/PUBLIC-DEPLOYMENT.md) lists; NIP-11 there shows the members' limits.
- **The dashboard's own requests.** Anything that changes something must be a JSON POST from the dashboard's own origin; each endpoint takes only its own methods, so a link or an image can't sign anyone out. Over https the session cookie is `__Host-`, Secure, HttpOnly and SameSite=Strict.
- **The QR code endpoint.** `/api/qr` answers before sign-in, because the sign-in page needs it to show a nostrconnect:// link as a QR code. It takes at most 2 KB of text by POST and returns an SVG image. It reads nothing and stores nothing.
- **The certificate check (`/tls-ask`).** The relay's port answers `/tls-ask?domain=<name>` without sign-in, so the bundled Caddy proxy can ask which name to get a certificate for. It answers 200 only for the public domain while public mode is on, and 404 otherwise, so a stranger pointing their own names at the machine can't make Caddy request certificates for them. It reads nothing else and stores nothing.
- **Metrics.** `[metrics] listen_addr` is off by default. When set, `/metrics` is served on that address only, never on the relay's or the dashboard's port, and without sign-in, so keep it on a private address. It holds counts and timings, never keys, events or member identities.
- **Importing a Haven backup.** The dashboard reads `haven_backup.zip` with a small ZIP reader of torii's own (`dashboard/unzip.rs`), for signed-in members only. It reads stored and deflated entries only, takes at most 100 MiB of upload and inflates at most 256 MiB per entry and 512 MiB in all, reads one entry at a time, and refuses anything malformed with an error. Every imported event's signature is checked, and an import keeps at most 100,000 events.
- **Pulling from a running Haven.** The member's browser connects to the Haven they name and signs its NIP-42 sign-in (kind 22242) with their own signer, so torii's server never connects to it and never sees a key. The events then go through the same import as a file.
- **The Rust rewrite.** torii was rewritten from Go in 0.39. The black-box suite in `tests/blackbox` is its specification: it drives the built binary over websockets and HTTP only, and covers every promise above, each refusal with a check that the allowed path still works. CI runs it on every push and pull request to main, and runs part of it against the Docker image.

## Public instances

Put a TLS reverse proxy in front (`deploy/Caddyfile.example` is a starting point), set `trusted_proxies` so per-address limits see real clients, and keep `max_conns_per_ip` on. The deployment guide goes through each step.

The dashboard may be public or private. The bundled Docker proxy serves it on the public domain on purpose, so members can manage public mode and their relay lists from anywhere. That is supported: the dashboard's API needs a member's NIP-98 sign-in (apart from the QR code endpoint above), failed sign-ins are rate limited per address and logged for fail2ban, the owner's pages need the owner's key, and the proxy caps request bodies. To keep it private instead, run your own proxy from `deploy/Caddyfile.example` and give the dashboard its own private address with `[dashboard] listen_addr`, reached over SSH or Tailscale. Either way, a way to use the dashboard without a member's key is in scope.

In public mode (`[public] enabled`), anyone may read the public events of members who opted in, and the replies to them that passed their filters, and accounts in those members' webs of trust may write replies to them. DMs, drafts, app data, members who didn't opt in, and everything torii gathered from other relays stay behind sign-in. A report that public mode serves or accepts more than that is in scope. One thing it reveals by design: what a member muted or blocked is missing from the public view, so someone who knows the member follows an account can infer a private mute or block from its absence. Writes from those accounts get the same answer as accepted ones.

## Out of scope

- Running torii's port directly on the internet with no reverse proxy.
- Attacks that need a member's cooperation, beyond the isolation and abuse promises above. Members are trusted by definition.
- Vulnerabilities in dependencies: please report those upstream, though we're glad to hear about them too.
