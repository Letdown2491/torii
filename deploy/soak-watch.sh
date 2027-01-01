#!/usr/bin/env bash
# soak-watch.sh — sample torii's runtime signals to a CSV during a pre-beta soak.
#
# It reads process RSS (the #1 leak signal) from the OS, so it works without
# [metrics]; with [metrics] on, torii_process_resident_memory_bytes has it
# too. This logs RSS, CPU, actual DB-on-disk size (sparse-aware, so LMDB's
# preallocated map reads correctly), and /healthz to a CSV every INTERVAL seconds,
# and prints a live line with RSS drift from the baseline.
#
# What to look for:
#   RSS      should sawtooth but PLATEAU; a steady climb = leak.
#   DB       should level off once retention windows fill, and drop after a
#            compaction; a steady climb = retention/compaction not keeping up.
#   healthy  should stay 200 the whole time.
#
# Usage:
#   deploy/soak-watch.sh                     # docker compose, sample every 5 min
#   INTERVAL=120 deploy/soak-watch.sh        # sample every 2 min
#   MODE=proc DATA_DIR=./data deploy/soak-watch.sh   # bare-metal (systemd) instance
#   OUT=~/torii-soak.csv deploy/soak-watch.sh
#
# Env: INTERVAL (300), SERVICE (torii), HEALTH_URL (http://127.0.0.1:3334/healthz),
#      DATA_DIR (docker:/data, proc:./data), MODE (auto: docker|proc), PID (proc),
#      OUT (soak-<timestamp>.csv).

set -uo pipefail

INTERVAL="${INTERVAL:-300}"
SERVICE="${SERVICE:-torii}"
HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:3334/healthz}"
OUT="${OUT:-soak-$(date +%Y%m%d-%H%M%S).csv}"

# Auto-detect docker vs bare-metal.
if [ -z "${MODE:-}" ]; then
  if command -v docker >/dev/null 2>&1 && [ -n "$(docker compose ps -q "$SERVICE" 2>/dev/null || docker ps -qf "name=^${SERVICE}$" 2>/dev/null)" ]; then
    MODE=docker
  else
    MODE=proc
  fi
fi
DATA_DIR="${DATA_DIR:-$([ "$MODE" = docker ] && echo /data || echo ./data)}"

cid() { docker compose ps -q "$SERVICE" 2>/dev/null || docker ps -qf "name=^${SERVICE}$" 2>/dev/null; }

# "45.6MiB" -> bytes (docker stats uses binary units).
to_bytes() {
  local n u; n=$(grep -oE '^[0-9.]+' <<<"$1"); u=$(grep -oE '[A-Za-z]+$' <<<"$1")
  case "$u" in
    B)         awk "BEGIN{printf \"%.0f\", $n}";;
    KiB|kB|KB) awk "BEGIN{printf \"%.0f\", $n*1024}";;
    MiB|MB)    awk "BEGIN{printf \"%.0f\", $n*1048576}";;
    GiB|GB)    awk "BEGIN{printf \"%.0f\", $n*1073741824}";;
    *)         echo 0;;
  esac
}

# echoes: "rss_bytes cpu_pct"
sample_mem() {
  if [ "$MODE" = docker ]; then
    local c; c=$(cid); [ -z "$c" ] && { echo "0 "; return; }
    local line mem cpu
    line=$(docker stats --no-stream --format '{{.MemUsage}}|{{.CPUPerc}}' "$c" 2>/dev/null)
    mem=$(cut -d'|' -f1 <<<"$line" | awk '{print $1}')
    cpu=$(cut -d'|' -f2 <<<"$line" | tr -d '% ')
    echo "$(to_bytes "$mem") ${cpu:-}"
  else
    local pid; pid="${PID:-$(pgrep -f 'torii -config' | head -1)}"
    [ -z "$pid" ] && { echo "0 "; return; }
    local kb cpu
    kb=$(awk '/VmRSS/{print $2}' "/proc/$pid/status" 2>/dev/null)
    cpu=$(ps -o %cpu= -p "$pid" 2>/dev/null | tr -d ' ')
    echo "$(( ${kb:-0} * 1024 )) ${cpu:-}"
  fi
}

# actual on-disk bytes (block-based, sparse-aware) — NOT apparent size
sample_db() {
  if [ "$MODE" = docker ]; then
    local c; c=$(cid); [ -z "$c" ] && { echo 0; return; }
    docker exec "$c" du -sB1 "$DATA_DIR" 2>/dev/null | awk '{print $1}'
  else
    du -sB1 "$DATA_DIR" 2>/dev/null | awk '{print $1}'
  fi
}

sample_health() { local c; c=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' "$HEALTH_URL" 2>/dev/null); echo "${c:-000}"; }

mb() { awk "BEGIN{printf \"%.1f\", ${1:-0}/1048576}"; }

echo "mode=$MODE service=$SERVICE data_dir=$DATA_DIR interval=${INTERVAL}s -> $OUT"
echo "ts,epoch,uptime_s,rss_bytes,rss_mb,cpu_pct,db_bytes,db_mb,health" > "$OUT"
trap 'echo; echo "stopped. wrote $OUT"; exit 0' INT TERM

start=$(date +%s); base_rss=""
while :; do
  now=$(date +%s); ts=$(date -u +%Y-%m-%dT%H:%M:%SZ); up=$((now - start))
  read -r rss cpu <<<"$(sample_mem)"; db=$(sample_db); h=$(sample_health)
  rss=${rss:-0}; db=${db:-0}
  [ -z "$base_rss" ] && base_rss=$rss
  echo "$ts,$now,$up,$rss,$(mb "$rss"),${cpu:-},$db,$(mb "$db"),$h" >> "$OUT"
  drift=$(awk "BEGIN{printf \"%+.1f\", (${rss:-0}-${base_rss:-0})/1048576}")
  printf '%s  rss=%sMB (%sMB vs start)  cpu=%s%%  db=%sMB  health=%s\n' \
    "$ts" "$(mb "$rss")" "$drift" "${cpu:-?}" "$(mb "$db")" "$h"
  sleep "$INTERVAL"
done
