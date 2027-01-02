# Running a public torii instance

torii is private first: by default it listens on localhost only, and you reach it over Tailscale or a Tor onion address. A public instance is supported, as long as a TLS reverse proxy sits in front. Exposing torii's port directly, with no proxy, is not supported. [SECURITY.md](../SECURITY.md) describes the security model.

## What changes when you go public

Access doesn't change unless you turn on public mode. Reads, counts and writes still need a member's NIP-42 sign-in, and the dashboard still needs a member's NIP-98 sign-in, so going public doesn't expose anyone's data. What changes is that strangers can now open connections, so the steps below are about coping with that: TLS, timeouts, seeing each client's real address, and limiting connections.

With `[public] enabled` on, torii is also a public outbox and inbox for each member who sets `public = true`: anyone may read their public events, and accounts in their web of trust may send them replies. Readers who don't sign in may stay connected, so the connection cap in step 5 matters more, and they are held to 120 REQs and 30 EVENTs a minute per address (per /64 for IPv6), four filters a REQ, 100 events a filter and 16 open subscriptions a connection. NIP-11 then says `auth_required: false`. The README's "Public mode" section has the details.

## With Docker: the bundled proxy

The Docker setup ships Caddy, preconfigured, under the `public` profile, so steps 1 to 4 below are done for you:

1. Point your domain's A (and AAAA) record at the machine, and forward ports 80 and 443 to it.
2. Start the proxy once: `docker compose --profile public up -d`.
3. On the dashboard's Overview, turn on **Public mode** and type the domain. torii sets `service_url`, trusts the proxy's forwarded addresses, and checks each step, saying which is missing.

Caddy asks torii which domain to serve (`/tls-ask`) and gets a certificate for that name only, so changing the domain later needs no restart. torii's own port stays on localhost. Keep the connection cap (step 5) in mind; the rest of this guide is for running without Docker.

The bundled proxy serves the dashboard at the same domain, on purpose, so members can manage public mode and their relay lists from anywhere. The dashboard's API still needs a member's NIP-98 sign-in, failed sign-ins are rate limited per address, and Caddy caps request bodies. If you'd rather keep the dashboard off the internet, skip the bundled proxy and follow the steps below with your own, giving the dashboard a private address (step 6).

## Steps

### 1. Listen on localhost only

The reverse proxy should be the only thing listening publicly. In `config.toml`:

```toml
listen_addr = "127.0.0.1:3334"
```

Don't also publish port 3334 on a public interface.

### 2. Put a TLS reverse proxy in front

Copy [`Caddyfile.example`](Caddyfile.example) and set your domain. Caddy gets you automatic HTTPS (so `wss://`), a time limit on reading request headers, a cap on request bodies, and websocket proxying with no extra setup. nginx works too, with `proxy_pass` and the upgrade headers; the Caddyfile's comments note the equivalents.

### 3. Set `service_url` to your public `wss://` address

```toml
service_url = "wss://relay.example.com"
```

torii needs this behind a proxy. Clients sign their NIP-42 sign-in for this address, so without it every sign-in is refused and the relay looks empty. The dashboard needs it too: its session cookie is only marked `Secure`, and its NIP-98 sign-in only matches, when `service_url` is your public `wss://` or `https://` address. torii warns at startup if `trusted_proxies` is set but `service_url` isn't `wss://`.

### 4. Trust the proxy's forwarded client address

```toml
trusted_proxies = ["127.0.0.1", "::1"]
```

Without this, torii ignores `X-Forwarded-For`, so a client connecting directly can't fake its address. Behind a proxy, though, every client would then count as the proxy's address. Set this to the proxy's address so the sign-in limit and the connection cap see real clients.

### 5. Keep the connection cap on

```toml
max_conns_per_ip = 32
```

A flood of connections that never sign in is the main abuse left. The cap is on by default at 32 connections per address (if this is unset or 0); a negative value turns it off. Localhost and your trusted proxies are exempt, so local clients are never limited. Onion visitors are counted per Tor circuit when `[tor] onion_listen` is set, as the Docker setup does; without it they arrive from localhost and aren't capped.

### 6. Decide where the dashboard lives

By default the dashboard shares the relay's address, so your proxy serves it publicly, behind a member's NIP-98 sign-in. That's what the bundled Docker proxy does. The safest choice is not to expose it at all:

```toml
[dashboard]
listen_addr = "127.0.0.1:3336"
```

The dashboard then listens on its own private address, which you reach over an SSH tunnel or Tailscale, while the relay stays public. `/healthz` stays on the relay's port for monitoring. Alternatively, restrict `/api/*` to your own addresses at the proxy (see the commented block in the Caddyfile), but a separate listener is cleaner.

### 7. Firewall

Allow only port 443, plus 80 for the certificate challenge. Block direct access to 3334 and to the dashboard's address from anywhere but your own admin path.

### 8. Raise the open-file limit

A flood of connections can run out of file descriptors before torii's own limits kick in. For the systemd unit:

```ini
[Service]
LimitNOFILE=65536
```

### 9. Ban repeat offenders

torii logs each refused dashboard sign-in, as `dashboard: sign-in refused from <address>`, and each address that reaches the per-address cap, as `conn: <address> is holding 32 connections that haven't signed in; closing the oldest`. Point fail2ban, or something like it, at those lines to block repeat offenders at the firewall. Each log line starts with a timestamp and a level, or is a JSON object with `TORII_LOG_FORMAT=json`, so match the message rather than anchoring on the start of the line.

### 10. Monitor it

`/healthz` on the relay's port answers `{"status":"ok"}`, for container and uptime checks. For more, set `[metrics] listen_addr` to a private address and scrape `/metrics` with Prometheus: connections, subscriptions, refused EVENTs, query times and the store. Watch connection counts and error rates, so a flood or a stuck relay shows up.

## A minimal public `config.toml`

```toml
listen_addr = "127.0.0.1:3334"
service_url = "wss://relay.example.com"
trusted_proxies = ["127.0.0.1", "::1"]
max_conns_per_ip = 32

[dashboard]
listen_addr = "127.0.0.1:3336"
```

## Check before you open the firewall

- `curl -s https://relay.example.com/healthz` answers `{"status":"ok"}`.
- torii's startup log has no `service_url` warning.
- The relay information document loads: `curl -s -H 'Accept: application/nostr+json' https://relay.example.com/ | jq`.
- Signing in to the dashboard works at the address you chose for it in step 6, and you stay signed in.
- From another machine, ports 3334 and the dashboard's port can't be reached; only 443 can.
