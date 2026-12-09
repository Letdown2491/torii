#!/usr/bin/env bash
# Check a release tag against the tree and print its notes.
#
#   .github/scripts/release-notes.sh v0.40.0 > notes.md
#
# Fails unless the tag is v<version> for the version in Cargo.toml and
# CHANGELOG.md has a "## v<version> (date)" section. The notes are that
# section, then a Full Changelog link from the previous tag.
set -euo pipefail
tag="$1"
repo="${GITHUB_REPOSITORY:-$(gh repo view --json nameWithOwner -q .nameWithOwner)}"
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)
if [ "$tag" != "v$version" ]; then
  echo "tag $tag doesn't match Cargo.toml's version $version" >&2
  exit 1
fi
notes=$(awk -v h="## $tag (" '
  index($0, h) == 1 { on = 1; next }
  on && /^## / { exit }
  on { print }
' CHANGELOG.md | sed -e '/./,$!d')
if [ -z "$notes" ]; then
  echo "CHANGELOG.md has no \"## $tag (date)\" section" >&2
  exit 1
fi
printf '%s\n' "$notes" | sed -e :a -e '/^\n*$/{$d;N;ba' -e '}'
prev=$(git describe --tags --abbrev=0 --match 'v*' "$tag^" 2>/dev/null || true)
if [ -n "$prev" ]; then
  printf '\n**Full Changelog**: https://github.com/%s/compare/%s...%s\n' "$repo" "$prev" "$tag"
fi
