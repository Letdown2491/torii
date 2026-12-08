# Security policy

torii is beta software (0.x). It's designed to run privately: bound to localhost, reached over Tailscale or a Tor onion address, and open only to its members through NIP-42 sign-in. A public instance is supported behind a TLS reverse proxy, as [deploy/PUBLIC-DEPLOYMENT.md](deploy/PUBLIC-DEPLOYMENT.md) describes. Exposing torii's port directly to the internet, with no proxy, is not.

## Reporting a vulnerability

Please report vulnerabilities privately, not as a public issue. Use GitHub's private reporting: **Security**, then **Report a vulnerability**, on this repository. Include:

- what the problem is and what it lets someone do;
- how to reproduce it, with a proof of concept if you have one;
- the version or commit, and how you run torii (Docker or from source, Tor on or off).

You can expect a first reply within a few days. torii is a small project run on a best-effort basis, so there's no formal response time, but security reports come first.

## What's in scope

torii's security rests on a few promises. Anything that breaks one is in scope:

- **Members only.** Every read, write and count needs NIP-42 sign-in by a member. Anyone else getting at events, counts or metadata is a bug.
- **Members kept apart.** One member reading another's feed, notifications, archive, DMs, app data or drafts is a bug.
- **DMs carried blind.** torii never decrypts NIP-17 DMs, serves each gift wrap only to its recipient, and never stores one addressed to someone who isn't a member. Any way around that is a bug.
- **No keys.** torii never holds or receives a member's private key. Private NIP-51 list entries are decrypted by the member's own signer in the dashboard, and torii only receives the resulting references. Anything that needs a member's key to work is a bug.
- **Never announced.** torii never advertises itself, and must never appear in a member's published relay lists.
- **No outbound abuse.** A relay list a member publishes must not be able to point torii's outbound connections at internal hosts, or turn torii into a spam amplifier.

## Public instances

Put a TLS reverse proxy in front (`deploy/Caddyfile.example` is a starting point), set `trusted_proxies` so per-address limits see real clients, keep `max_conns_per_ip` on, and keep the dashboard off the public address with `[dashboard] listen_addr`, reached over SSH or Tailscale. The deployment guide goes through each step.

## Out of scope

- Running torii's port directly on the internet with no reverse proxy.
- Attacks that need a member's cooperation, beyond the isolation and abuse promises above. Members are trusted by definition.
- Vulnerabilities in dependencies: please report those upstream, though we're glad to hear about them too.
