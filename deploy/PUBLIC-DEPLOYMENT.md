# Running a public torii instance

torii is private-first: by default it binds to localhost and is meant to be
reached over Tailscale or a Tor hidden service. A public instance is **supported,
but hardened**: you put a TLS reverse proxy in front and keep the control plane
off the open internet. Exposing torii's relay port directly, with no proxy, is
not a supported configuration. See [SECURITY.md](../SECURITY.md) for the security
model.

## What changes when you go public

Access control does not change: reads, counts, and writes are all NIP-42
AUTH-gated to your member allowlist, and the dashboard is NIP-98 + role gated. So
going public does not expose your data. What changes is that **anonymous
attackers can now touch the socket**, so the work below is about surviving that
(TLS, timeouts, real client IPs, connection limits) rather than access control.

## Steps

### 1. Bind torii to localhost

The reverse proxy should be the only public listener. In `config.toml`:

```toml
listen_addr = "127.0.0.1:3334"
```

Do not also publish `:3334` on a public interface.

### 2. Front it with a TLS reverse proxy

Copy [`deploy/Caddyfile.example`](Caddyfile.example) and set your domain. Caddy
gives you automatic HTTPS (so `wss://`), a header-read timeout, a request-body
cap, and transparent websocket proxying. nginx works too (`proxy_pass` with the
upgrade headers); the Caddyfile comments note the equivalents.

### 3. Set `service_url` to your public `wss://` URL

```toml
service_url = "wss://relay.example.com"
```

This is load-bearing for the dashboard: session cookies only get the `Secure`
flag, and NIP-98 login binding only matches, when `service_url` is your public
`wss://`/`https://` origin. If you set `trusted_proxies` (below) but leave
`service_url` non-`wss://`, torii logs a startup warning, because sign-in over TLS
will break.

### 4. Trust the proxy's forwarded client IP

```toml
trusted_proxies = ["127.0.0.1", "::1"]
```

Without this, torii ignores `X-Forwarded-For` (so a directly connected client
cannot spoof its IP), which means per-IP limits behind a proxy would bucket
everyone under the proxy's address. Set it to the proxy's address so the login
throttle and connection cap see real clients.

### 5. Optionally cap connections per IP

```toml
max_conns_per_ip = 32
```

An anonymous flood of never-authenticating sockets is the main abuse vector left.
`0` disables it. Loopback and trusted-proxy sources are exempt, so localhost and
Tor deployments are never throttled.

### 6. Keep the dashboard private

The strongest option is to not expose the control plane at all:

```toml
[dashboard]
  listen_addr = "127.0.0.1:3335"
```

The dashboard then binds to its own address (reach it over SSH port-forward or
Tailscale) while the relay stays public. `/healthz` remains on the relay port for
monitoring. Alternatively, restrict `/api/*` to your admin IPs at the proxy (see
the commented block in the Caddyfile), though the separate listener is cleaner.

### 7. Firewall

Allow only `443` (and `80` for the ACME challenge). Block direct access to
`3334` and to the dashboard's `listen_addr` from anything but your admin path.

### 8. Raise the file-descriptor limit

A connection flood can exhaust file descriptors before torii's own caps bite.
For the systemd unit:

```ini
[Service]
LimitNOFILE=65536
```

### 9. Watch the auth-failure logs

torii logs sign-in failures and rejected connections. Point fail2ban (or your
equivalent) at them to ban repeat offenders at the firewall.

### 10. Monitor

`/healthz` on the relay port returns `{"status":"ok"}` for container and uptime
checks. Watch connection counts and error rates so a flood or a wedged relay is
visible.

## Minimal public `config.toml`

```toml
listen_addr    = "127.0.0.1:3334"
service_url    = "wss://relay.example.com"
trusted_proxies = ["127.0.0.1", "::1"]
max_conns_per_ip = 32

[dashboard]
  listen_addr = "127.0.0.1:3335"
```

## Verify before you open the firewall

- `curl -s https://relay.example.com/healthz` returns `{"status":"ok"}`.
- The startup log shows **no** `service_url` warning.
- A NIP-11 fetch works: `curl -s -H 'Accept: application/nostr+json' https://relay.example.com/ | jq`.
- Sign in to the dashboard over its private address and confirm the session
  sticks (a working `Secure` cookie + NIP-98 binding).
- From another host, confirm `:3334` and the dashboard port are **not** reachable;
  only `443` is.
