#!/bin/sh
# Start Tor and publish a world-readable copy of the hidden-service hostname to
# the shared volume, so the torii container can display the .onion address
# without needing access to Tor's mode-700 HiddenServiceDir.
set -e
tor -f /etc/tor/torrc &
pid=$!
(
  while [ ! -s /var/lib/tor/torii/hostname ]; do sleep 1; done
  cp /var/lib/tor/torii/hostname /share/onion
  chmod 644 /share/onion
) &
wait "$pid"
