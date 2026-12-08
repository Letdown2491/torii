# Contributing to torii

Thanks for your interest. torii is a small, deliberately thin codebase, a private
outbox-model nostr relay. Contributions are welcome; this doc covers how to build,
test, and propose changes.

## Prerequisites

- **Rust** (stable) and a C compiler, for LMDB and the TLS library.
- Optionally **Docker** + Docker Compose for the containerized run (with a Tor
  sidecar).

## Build & test

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --release
cargo build --release -p torii
```

The black-box suite in `tests/blackbox` starts the built binary and talks to it only as clients and other relays do. It is where most of torii's behaviour is tested, and CI runs all of it, so a change in behaviour should come with a test there. See [its README](tests/blackbox/README.md) for how to run it, including in a container.

Run locally from source:

```sh
cp config.example.toml config.toml   # then edit: add your npub as a member
cargo run --release -p torii -- -config config.toml
```

The dashboard is served at `http://127.0.0.1:3334/`; nostr clients get NIP-11 +
websockets at the same URL.

## Guidelines

- **Keep it thin and boring.** torii favors simple, durable mechanisms over
  cleverness, and reuses the existing engine machinery rather than adding parallel
  systems. New dependencies should earn their place.
- **Match the surrounding code.** Follow the existing naming, error-handling,
  logging (`subsystem:` prefixes), and doc-comment conventions.
- **Respect the core invariants** (see [SECURITY.md](SECURITY.md)): NIP-42 access
  gating, per-member isolation, blind DM transport, and the private (unadvertised)
  posture. Changes that touch these should say how they preserve them.
- **Tests.** Add tests for isolation/security-sensitive logic and for anything with
  non-obvious behavior. Keep CI green: formatting, Clippy, unit tests and the black-box suite.
- **Commits.** Write a clear message explaining the *why*, not just the *what*.

## Proposing changes

For anything beyond a small fix, open an issue first to discuss the approach.
Security issues should **not** be filed as public issues, see
[SECURITY.md](SECURITY.md).

## Versioning

torii uses semver: MINOR for a new capability/zone, PATCH for fixes and polish.
`1.0.0` is reserved for a complete, stable personal relay.
