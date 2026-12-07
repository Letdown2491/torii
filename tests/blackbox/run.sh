#!/usr/bin/env bash
# Build the Go torii and run the black-box suite against it, inside the
# golang image (it has the C toolchain that cgo/LMDB and secp256k1 need).
# Uses the host's rustup toolchain and cargo cache, mounted at the same paths.
#
#   tests/blackbox/run.sh                 # whole suite
#   tests/blackbox/run.sh --test auth     # one test file
#   TORII_BIN=/src/path/to/torii tests/blackbox/run.sh   # skip the Go build
set -euo pipefail
repo="$(cd "$(dirname "$0")/../.." && pwd)"
image="${TORII_BLACKBOX_IMAGE:-docker.io/library/golang:1.26}"
bin="${TORII_BIN:-}"
build='go build -buildvcs=false -o /src/tests/blackbox/target/torii-go ./cmd/torii'
if [ -n "$bin" ]; then build=true; else bin=/src/tests/blackbox/target/torii-go; fi
podman volume create torii-gocache >/dev/null 2>&1 || true
exec podman run --rm \
  -v "$repo":/src:z \
  -v torii-gocache:/root/go \
  -v "$HOME/.cargo":"$HOME/.cargo":z \
  -v "$HOME/.rustup":"$HOME/.rustup":z \
  -e CARGO_HOME="$HOME/.cargo" -e RUSTUP_HOME="$HOME/.rustup" \
  -e PATH="$HOME/.cargo/bin:/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
  -e TORII_BIN="$bin" \
  -w /src "$image" \
  sh -c "mkdir -p /src/tests/blackbox/target && $build && cd tests/blackbox && cargo test $*"
