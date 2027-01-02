#!/usr/bin/env bash
# Start a built torii on a scratch data folder and wait for it to pass its
# own health check, as a container's HEALTHCHECK asks it.
#
#   .github/scripts/smoke.sh target/x86_64-unknown-linux-musl/release/torii
set -euo pipefail
bin=$(realpath "$1")
dir=$(mktemp -d)
pid=
cleanup() {
  [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  rm -rf "$dir"
}
trap cleanup EXIT
sed -e 's|^listen_addr = .*|listen_addr = "127.0.0.1:3399"|' \
  -e "s|^data_dir = .*|data_dir = \"$dir/data\"|" \
  -e 's|^map_size_gb = .*|map_size_gb = 1|' \
  "$(dirname "$0")/../../config.docker.toml.example" >"$dir/config.toml"
"$bin" -config "$dir/config.toml" >"$dir/log" 2>&1 &
pid=$!
for _ in $(seq 1 30); do
  if "$bin" -config "$dir/config.toml" -health; then
    echo "torii started and passed its health check"
    exit 0
  fi
  sleep 1
done
cat "$dir/log" >&2
echo "torii didn't pass its health check in 30 seconds" >&2
exit 1
