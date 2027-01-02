#!/usr/bin/env bash
# Write THIRD-PARTY-NOTICES: the licences of every crate torii is built
# from (by cargo-about, with about.toml and about.hbs), then those of the C
# libraries some crates bundle, which the crates' own metadata doesn't name,
# and noble-secp256k1, which the dashboard serves. The static musl release
# binaries add mimalloc.
#
#   cargo install --locked --features cli cargo-about --version 0.9.3  # as CI
#   scripts/notices.sh            # rewrite THIRD-PARTY-NOTICES
#   scripts/notices.sh --check    # fail if it is out of date (CI)
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(mktemp)
trap 'rm -f "$out"' EXIT

cargo about generate --locked -m crates/torii/Cargo.toml about.hbs -o "$out"

# The source directory of a crate in the build.
src() {
  cargo metadata --locked --format-version 1 --filter-platform x86_64-unknown-linux-musl |
    tr ',' '\n' | sed -n "s|.*\"manifest_path\":\"\(.*/$1-[0-9][^/]*\)/Cargo.toml\"|\1|p" | head -1
}
bundled() {
  local what="$1" file="$2"
  {
    printf '================================================================================\n'
    printf '%s\n' "$what"
    printf -- '--------------------------------------------------------------------------------\n'
    cat "$file"
    printf '\n'
  } >>"$out"
}

lmdb=$(src lmdb-master-sys)
awslc=$(src aws-lc-sys)
secp=$(src secp256k1-sys)
mimalloc=$(src libmimalloc-sys)
{
  printf '\n'
  printf 'C libraries bundled in the crates above, under their own licences\n'
  printf '\n'
} >>"$out"
bundled "LMDB (in lmdb-master-sys): copyright" "$lmdb/lmdb/libraries/liblmdb/COPYRIGHT"
bundled "LMDB (in lmdb-master-sys): The OpenLDAP Public License 2.8" "$lmdb/lmdb/libraries/liblmdb/LICENSE"
bundled "AWS-LC (in aws-lc-sys)" "$awslc/aws-lc/LICENSE"
bundled "Fiat Cryptography (in AWS-LC)" "$awslc/aws-lc/third_party/fiat/LICENSE"
bundled "libsecp256k1 (in secp256k1-sys)" "$secp/depend/secp256k1/COPYING"
bundled "mimalloc (in libmimalloc-sys; the static musl builds only)" "$mimalloc/c_src/mimalloc/v3/LICENSE"
bundled "noble-secp256k1 3.3.0 (served by the dashboard as part of /assets/signer.js)" \
  crates/torii/src/dashboard/vendor/noble-secp256k1.LICENSE

if [ "${1:-}" = --check ]; then
  if ! diff -q THIRD-PARTY-NOTICES "$out" >/dev/null; then
    echo "THIRD-PARTY-NOTICES is out of date: run scripts/notices.sh and commit the result." >&2
    exit 1
  fi
else
  cp "$out" THIRD-PARTY-NOTICES
fi
