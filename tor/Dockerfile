# Minimal, auditable Tor sidecar for torii: provides an outbound SOCKS5 proxy and
# an inbound hidden service pointing at the torii relay.
# The base image is pinned by digest, and Dependabot keeps it fresh. Tor comes
# from Alpine's repository for that release.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache tor \
    && mkdir -p /var/lib/tor /share \
    && chown -R tor:tor /var/lib/tor /share \
    && chmod 700 /var/lib/tor
COPY torrc /etc/tor/torrc
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
USER tor
VOLUME /var/lib/tor
EXPOSE 9050
ENTRYPOINT ["/entrypoint.sh"]
