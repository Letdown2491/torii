#!/usr/bin/env bash
# Build torii and run the soak test (src/bin/soak.rs) against it, inside the
# same container as run.sh. Flags go to the soak binary; the CSV lands in
# tests/blackbox/soak-results/ unless --out says otherwise.
#
#   tests/blackbox/soak.sh                     # ten minutes
#   tests/blackbox/soak.sh --minutes 360       # six hours
#   TORII_BIN=/src/path/in/container tests/blackbox/soak.sh   # skip the build
set -euo pipefail
repo="$(cd "$(dirname "$0")/../.." && pwd)"
image="${TORII_BLACKBOX_IMAGE:-docker.io/library/node:24-trixie}"
bin="${TORII_BIN:-}"
build='cargo build --release --locked -p torii'
if [ -n "$bin" ]; then build=true; else bin=/src/target/release/torii; fi
engine="${TORII_CONTAINER:-$(command -v podman >/dev/null && echo podman || echo docker)}"
user=()
jobs=()
if [ -n "${CARGO_BUILD_JOBS:-}" ]; then jobs=(-e CARGO_BUILD_JOBS="$CARGO_BUILD_JOBS"); fi
if [ "$(basename "$engine")" = docker ]; then user=(--user "$(id -u):$(id -g)"); fi
mkdir -p "$repo/tests/blackbox/soak-results"
args=("$@")
if [[ " ${args[*]} " != *" --out "* ]]; then
  args+=(--out "soak-results/soak-$(date -u +%Y%m%d-%H%M%S).csv")
fi
exec "$engine" run --rm "${user[@]}" "${jobs[@]}" \
  -v "$repo":/src:z \
  -v "$HOME/.cargo":"$HOME/.cargo":z \
  -v "$HOME/.rustup":"$HOME/.rustup":z \
  -e CARGO_HOME="$HOME/.cargo" -e RUSTUP_HOME="$HOME/.rustup" \
  -e PATH="$HOME/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
  -e TORII_BIN="$bin" \
  -w /src "$image" \
  sh -c "$build && cd tests/blackbox && cargo run --release --locked --bin soak -- ${args[*]}"
