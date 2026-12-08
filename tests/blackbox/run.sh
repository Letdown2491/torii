#!/usr/bin/env bash
# Build torii and run the black-box suite against it, inside a container with
# the C toolchain that LMDB, aws-lc and secp256k1 need, and the Node the
# dashboard signer's tests run in. Uses the host's rustup toolchain and cargo
# cache, mounted at the same paths.
#
#   tests/blackbox/run.sh                                  # whole suite
#   tests/blackbox/run.sh --test auth                      # one test file
#   tests/blackbox/run.sh -- --include-ignored             # as CI runs it
#   TORII_BIN=/src/path/to/torii tests/blackbox/run.sh     # skip the build
set -euo pipefail
repo="$(cd "$(dirname "$0")/../.." && pwd)"
image="${TORII_BLACKBOX_IMAGE:-docker.io/library/node:24-trixie}"
bin="${TORII_BIN:-}"
build='cargo build --release -p torii'
if [ -n "$bin" ]; then build=true; else bin=/src/target/release/torii; fi
exec podman run --rm \
  -v "$repo":/src:z \
  -v "$HOME/.cargo":"$HOME/.cargo":z \
  -v "$HOME/.rustup":"$HOME/.rustup":z \
  -e CARGO_HOME="$HOME/.cargo" -e RUSTUP_HOME="$HOME/.rustup" \
  -e PATH="$HOME/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
  -e TORII_BIN="$bin" \
  -w /src "$image" \
  sh -c "$build && cd tests/blackbox && cargo test $*"
