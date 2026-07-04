# Minimal, auditable Tor sidecar for torii: provides an outbound SOCKS5 proxy and
# an inbound hidden service pointing at the torii relay.
FROM alpine:3.20
RUN apk add --no-cache tor \
    && mkdir -p /var/lib/tor \
    && chown -R tor:tor /var/lib/tor \
    && chmod 700 /var/lib/tor
COPY torrc /etc/tor/torrc
USER tor
VOLUME /var/lib/tor
EXPOSE 9050
ENTRYPOINT ["tor", "-f", "/etc/tor/torrc"]
