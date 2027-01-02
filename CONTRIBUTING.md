# Contributing to torii

Thanks for your interest. torii is a small, deliberately plain codebase, and contributions are welcome. This covers how to build and test it, and how to send a change.

## What you need

- Rust, through rustup, and a C compiler, for LMDB, secp256k1 and aws-lc (the TLS library's cryptography).
- Node 22 or later, for the dashboard's tests and its type check.
- Optionally Docker, or Podman, to run torii with its Tor sidecar, or to run the test suite in a container without installing the rest.

## Build and test

```sh
cargo fmt --all --check
cargo fmt --manifest-path tests/blackbox/Cargo.toml --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked --manifest-path tests/blackbox/Cargo.toml --all-targets -- -D warnings
cargo test --locked --workspace
cargo test --locked --workspace --release
cargo build --locked --release -p torii
TORII_BIN=$PWD/target/release/torii cargo test --locked --manifest-path tests/blackbox/Cargo.toml
```

The black-box suite in `tests/blackbox` starts the built binary and talks to it only as clients and other relays do. Most of torii's behaviour is tested there, and CI runs all of it, so a change in behaviour should come with a test there. [Its README](tests/blackbox/README.md) explains how to run it, including in a container with `tests/blackbox/run.sh`, and the soak test, which runs torii for hours under load and fails on a leak (`tests/blackbox/soak.sh`).

A change to code that parses untrusted bytes (client messages, what upstream relays send, NIP-98 auth, the file import, negentropy, 0.38's store) should keep the fuzz targets in `fuzz/` passing: `fuzz/run.sh` runs each for a minute. [Its README](fuzz/README.md) has the details. CI fuzzes pull requests that touch those parsers for a few minutes, and everything for longer every week.

`rust-toolchain.toml` pins the Rust version CI uses, and rustup picks it up on its own. The oldest Rust torii builds with is the `rust-version` in `Cargo.toml`, which CI checks too.

The release tarballs carry static musl builds. To build one as the release workflow does, on Debian or Ubuntu, install `musl-tools` and the target, then point the C builds at `musl-gcc`:

```sh
rustup target add x86_64-unknown-linux-musl
CC_x86_64_unknown_linux_musl=musl-gcc cargo build --locked --release -p torii --target x86_64-unknown-linux-musl
```

On ARM64, use `aarch64` in place of `x86_64`. The musl build uses mimalloc rather than musl's own allocator (see `crates/torii/src/main.rs`). CI builds it on both architectures and checks that it's static and starts.

When a change adds, removes or updates a dependency, regenerate `THIRD-PARTY-NOTICES` with `scripts/notices.sh` (it needs `cargo install --locked --features cli cargo-about --version 0.9.3`, the version CI uses). CI fails when the file is out of date.

The dashboard's JavaScript is served as written, with no build step, and CI type-checks it with TypeScript. Its browser test drives the page in Chromium through Playwright, and is skipped, saying so, when Playwright isn't installed. Both are pinned in `tests/blackbox/js`:

```sh
cd tests/blackbox/js && npm ci && npm run typecheck
npx playwright-core install --with-deps chromium   # then run the suite as above
```

Set `TORII_UI_SHOTS=<folder>` when running the suite to save screenshots of every dashboard view, at desktop and phone widths, which helps when reviewing a change to the page.

The suite's crate has its own `rustfmt.toml`, with wider lines than the rest, so format it with its own command as above.

To run torii from source:

```sh
cp config.example.toml config.toml   # then add your npub under [[members]]
cargo run --release -p torii -- -config config.toml
```

The dashboard is at `http://127.0.0.1:3334/`, and nostr clients reach the relay at the same address.

## Guidelines

- **Keep it plain.** torii prefers simple, durable mechanisms to clever ones, and extends what's there rather than adding a parallel system. A new dependency should earn its place.
- **Match the code around you:** its naming, error handling, log lines (through `tracing`, at the right level, and prefixed with the subsystem, such as `ingest:`) and doc comments.
- **Keep the core promises** that [SECURITY.md](SECURITY.md) lists: NIP-42 gating, members kept apart, DMs carried blind, and torii never announcing itself. A change that touches one should say how it keeps it.
- **Test what matters.** Add tests for anything to do with access, isolation or abuse, and for anything that behaves in a way you wouldn't guess. Keep CI green.
- **Write commit messages that explain why,** not only what changed.

## Sending a change

For anything bigger than a small fix, open an issue first so we can agree on the approach. Don't file security problems as public issues: see [SECURITY.md](SECURITY.md).

Add a line to the next release in [CHANGELOG.md](CHANGELOG.md) for anything a user or operator would notice.

## Versioning

torii follows semver: a minor version for new capabilities, a patch version for fixes and polish. 1.0.0 is kept for when torii is a complete, stable personal relay.

## Releasing

1. Set the version in `Cargo.toml` and add a `## vX.Y.Z (date)` section to `CHANGELOG.md`: a one-line summary, what users must do (if anything), then the changes.
2. Merge to `main` and wait for CI to pass.
3. Tag that commit `vX.Y.Z` and push the tag.

The release workflow then checks that the tag matches the version, that the changelog has the section and that CI passed on the commit, builds static Linux binaries for x86-64 and ARM64 as tarballs with their checksums, pushes a multi-arch glibc image to `ghcr.io/letdown2491/torii` tagged with the version and `latest`, and publishes the release with the changelog section as its notes. `.github/scripts/release-notes.sh vX.Y.Z` runs the same checks locally and prints the notes.
