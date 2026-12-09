#!/usr/bin/env bash
# Benchmark torii, and optionally other relays, on the same corpus and workload.
#
#   bench/run.sh                     torii alone
#   bench/run.sh torii strfry rnostr
#
# Each relay runs in a container pinned to RELAY_CPUS, on a fresh volume,
# while relaybench runs on CLIENT_CPUS. Results go to $OUT/<relay>.jsonl, one
# JSON object per test. A relay that won't start is recorded and skipped.
#
# Environment:
#   TORII_BIN     torii binary to test (default target/release/torii)
#   RELAYBENCH    relaybench binary (default: built from bench/relaybench)
#   PHASES        which tests to run (default "query write live")
#   SETTLE        seconds to wait after loading, before the tests (default 3)
#   RELAY_CPUS    cores for the relay (default 0-3)
#   CLIENT_CPUS   cores for relaybench (default 4-7)
#   OUT           results folder (default bench/results/run-<time>)
#   ENGINE        podman or docker (default: podman if installed)
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
ENGINE=${ENGINE:-$(command -v podman >/dev/null && echo podman || echo docker)}
TORII_BIN=$(realpath "${TORII_BIN:-$root/target/release/torii}")
PHASES=${PHASES:-query write live}
SETTLE=${SETTLE:-3}
RELAY_CPUS=${RELAY_CPUS:-0-3}
CLIENT_CPUS=${CLIENT_CPUS:-4-7}
OUT=${OUT:-$here/results/run-$(date +%Y%m%d-%H%M%S)}
corpus=$here/.corpus
relays=("$@")
[ ${#relays[@]} -eq 0 ] && relays=(torii)

if [ -z "${RELAYBENCH:-}" ]; then
  cargo build --quiet --release --manifest-path "$here/relaybench/Cargo.toml"
  RELAYBENCH=$here/relaybench/target/release/relaybench
fi
bench() { taskset -c "$CLIENT_CPUS" "$RELAYBENCH" "$@"; }

mkdir -p "$OUT" "$corpus"
[ -f "$corpus/meta.json" ] || bench gen "$corpus"

# Images by tag; the digests in use are saved with the results.
TORII_IMAGE=docker.io/library/debian:trixie-slim
STRFRY_IMAGE=docker.io/dockurr/strfry:latest
RNOSTR_IMAGE=docker.io/rnostr/rnostr:latest

run_relay() {
  local r=$1 out=$OUT/$1.jsonl name=relaybench-$1 vol=relaybench-$1
  : > "$out"
  $ENGINE rm -f "$name" >/dev/null 2>&1 || true
  $ENGINE volume rm -f "$vol" >/dev/null 2>&1 || true
  $ENGINE volume create "$vol" >/dev/null
  local common=(--network host --user 0 --security-opt label=disable)
  [ "$cpuset" = yes ] && common+=(--cpuset-cpus "$RELAY_CPUS")
  local port image preload="" start
  case $r in
    torii)
      port=4001 image=$TORII_IMAGE preload=load
      start=(-v "$vol:/data" -v "$TORII_BIN:/torii:ro" -v "$here/relays/torii.toml:/torii.toml:ro" "$image" /torii -config /torii.toml) ;;
    strfry)
      port=7777 image=$STRFRY_IMAGE
      $ENGINE run --rm -i "${common[@]}" -v "$vol:/app/strfry-db" -v "$here/relays/strfry.conf:/etc/strfry.conf:ro" \
        --entrypoint /app/strfry "$image" import < "$corpus/corpus.jsonl" > "$OUT/$r.preload.log" 2>&1
      start=(-v "$vol:/app/strfry-db" -v "$here/relays/strfry.conf:/etc/strfry.conf:ro" --entrypoint /app/strfry "$image" relay) ;;
    rnostr)
      port=8095 image=$RNOSTR_IMAGE
      $ENGINE run --rm -i "${common[@]}" -v "$vol:/data" --entrypoint rnostr "$image" import /data/events - \
        < "$corpus/corpus.jsonl" > "$OUT/$r.preload.log" 2>&1
      start=(-v "$vol:/data" -v "$here/relays/rnostr.toml:/rnostr.toml:ro" --entrypoint rnostr "$image" relay -c /rnostr.toml) ;;
    *) echo "unknown relay $r (torii, strfry, rnostr)" >&2; return 1 ;;
  esac
  local url=ws://127.0.0.1:$port
  echo "{\"test\":\"image\",\"image\":\"$image\",\"id\":\"$($ENGINE image inspect "$image" --format '{{.Id}}' 2>/dev/null || echo pulled)\"}" >> "$out"

  local t0; t0=$(date +%s.%N)
  $ENGINE run -d --name "$name" "${common[@]}" "${start[@]}" >/dev/null
  [ "$cpuset" = yes ] || pin "$name"
  if ! up "$port"; then
    echo "{\"test\":\"startup\",\"error\":\"never came up\"}" >> "$out"
    $ENGINE logs --tail 30 "$name" > "$OUT/$r.relay.log" 2>&1 || true
    $ENGINE rm -f "$name" >/dev/null; $ENGINE volume rm -f "$vol" >/dev/null
    echo "$r: never came up; see $OUT/$r.relay.log" >&2
    return 0
  fi
  echo "{\"test\":\"startup\",\"secs\":$(awk -v a="$(date +%s.%N)" -v b="$t0" 'BEGIN { printf "%.2f", a - b }')}" >> "$out"
  [ "$preload" = load ] && bench load "$url" "$corpus" >> "$out"

  sample "$name" > "$OUT/$r.stats" & local sampler=$!
  sleep "$SETTLE"
  for ph in $PHASES; do
    echo "$(date +%s) PHASE $ph" >> "$OUT/$r.stats"
    bench "$ph" "$url" "$corpus" >> "$out" 2>> "$OUT/$r.bench.err"
  done
  local bytes; bytes=$($ENGINE run --rm --user 0 --security-opt label=disable -v "$vol:/d:ro" "$TORII_IMAGE" du -sb /d | cut -f1)
  echo "{\"test\":\"disk\",\"bytes\":$bytes}" >> "$out"
  echo "{\"test\":\"peak_memory\",\"bytes\":$(peak "$OUT/$r.stats")}" >> "$out"
  $ENGINE logs "$name" > "$OUT/$r.relay.log" 2>&1 || true
  $ENGINE stop -t 10 "$name" >/dev/null; $ENGINE rm "$name" >/dev/null
  kill "$sampler" 2>/dev/null || true
  $ENGINE volume rm -f "$vol" >/dev/null
  echo "$r: done, $out"
}

# Without cpuset (rootless podman often has none), pin the relay's
# processes and threads from the host instead.
pin() {
  local pid; pid=$($ENGINE inspect "$1" --format '{{.State.Pid}}')
  for p in $pid $(pgrep -P "$pid" || true); do taskset -a -p -c "$RELAY_CPUS" "$p" >/dev/null; done
}

up() {
  for _ in $(seq 1 1200); do
    curl -sf -o /dev/null -H 'Accept: application/nostr+json' "http://127.0.0.1:$1/" && return 0
    sleep 0.25
  done
  return 1
}

# Memory as the container engine reports it: the cgroup's, which includes the
# page cache of files the relay reads, so it overstates the heap.
sample() {
  while $ENGINE container exists "$1" 2>/dev/null || $ENGINE inspect "$1" >/dev/null 2>&1; do
    echo "$(date +%s) $($ENGINE stats --no-stream --format '{{.MemUsage}}' "$1" 2>/dev/null)"
    sleep 1
  done
}

peak() {
  awk '$2 ~ /B$/ { v=$2; u=substr(v, length(v)-1); n=substr(v, 1, length(v)-2)+0;
       m = (u=="GB") ? 1073741824 : (u=="MB") ? 1048576 : (u=="kB") ? 1024 : 1;
       if (n*m > max) max = n*m } END { printf "%d", max }' "$1"
}

cpuset=no
$ENGINE run --rm --cpuset-cpus "$RELAY_CPUS" "$TORII_IMAGE" true >/dev/null 2>&1 && cpuset=yes
for r in "${relays[@]}"; do run_relay "$r"; done
