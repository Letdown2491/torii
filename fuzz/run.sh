#!/usr/bin/env bash
# Run every fuzz target, or the ones named, for SECONDS each (default 60),
# one after another. New inputs go to fuzz/corpus/<target>/ (not checked in);
# fuzz/seeds/<target>/ is the checked-in seed corpus. A crash leaves its input
# in fuzz/artifacts/<target>/ and fails the run.
#
#   fuzz/run.sh                  # every target, a minute each
#   SECONDS_EACH=600 fuzz/run.sh upstream
#
# Needs cargo-fuzz and the nightly toolchain below.
set -euo pipefail
cd "$(dirname "$0")"
toolchain="${FUZZ_TOOLCHAIN:-nightly-2026-12-15}"
seconds="${SECONDS_EACH:-60}"
targets=("$@")
if [ ${#targets[@]} -eq 0 ]; then
  mapfile -t targets < <(cargo "+$toolchain" fuzz list)
fi
cargo "+$toolchain" fuzz build -O
for t in "${targets[@]}"; do
  mkdir -p "corpus/$t"
  echo "== $t for ${seconds}s"
  cargo "+$toolchain" fuzz run -O "$t" "corpus/$t" "seeds/$t" -- \
    -max_total_time="$seconds" -rss_limit_mb=4096 -timeout=30 -print_final_stats=1
done
