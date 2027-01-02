#!/usr/bin/env bash
# A stand-in for the torii binary that runs torii from the Docker image, so
# the black-box suite can test the image users run:
#
#   TORII_BIN=$PWD/tests/blackbox/image-torii.sh cargo test --test auth
#
# The harness keeps each torii's config and data under /tmp and talks to it
# on 127.0.0.1, and its fake relays listen on 127.0.0.2 and 127.0.0.3, so the
# container shares the host's network and /tmp, and runs as the caller so the
# files it writes stay theirs. A test that ends without stopping torii kills
# only the engine's client, not the container: a watchdog removes the
# container once the test process is gone.
#
# TORII_IMAGE picks the image (default torii:ci), TORII_CONTAINER the engine
# (podman if installed, else docker).
set -euo pipefail
engine="${TORII_CONTAINER:-$(command -v podman >/dev/null && echo podman || echo docker)}"
image="${TORII_IMAGE:-torii:ci}"
name="torii-blackbox-$$-$RANDOM"
args=(run --rm -i --name "$name" --network host -v /tmp:/tmp)
if [ "$(basename "$engine")" = podman ]; then
  # Rootless Podman maps users itself; keep-id makes the caller the user.
  # /tmp isn't relabelled for SELinux: label=disable instead.
  args+=(--userns keep-id --security-opt label=disable)
else
  args+=(--user "$(id -u):$(id -g)")
fi
for v in TORII_TEST_ALLOW_LOOPBACK_RELAYS TORII_TEST_SHORT_TIMEOUTS TORII_TEST_FAST_RETRIES TORII_ONION_LISTEN TORII_ENV_FILE TORII_BIND; do
  if [ -n "${!v:-}" ]; then args+=(-e "$v=${!v}"); fi
done
tests=$PPID
(
  while kill -0 "$tests" 2>/dev/null; do sleep 2; done
  "$engine" rm -f "$name"
) </dev/null >/dev/null 2>&1 &
exec "$engine" "${args[@]}" --entrypoint torii "$image" "$@"
