# syntax=docker/dockerfile:1

# ---- build (cgo: LMDB is a C library) ----
FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
# third_party/nostr is a vendored, patched copy of fiatjaf.com/nostr referenced by
# a `replace` in go.mod, so it must be present before `go mod download` can read its
# go.mod. Copied separately (before the full source) to keep the download layer
# cached across source-only changes. See third_party/README.md.
COPY third_party ./third_party
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -trimpath -ldflags="-s -w" -o /out/torii ./cmd/torii

# ---- runtime (needs glibc; not scratch) ----
FROM debian:bookworm-slim
# Match the container user to the host user (default 1000) so bind-mounted files
# (the config the dashboard writes) and the data volume are writable without a chmod.
ARG UID=1000
ARG GID=1000
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g ${GID} torii 2>/dev/null || true \
    && useradd -u ${UID} -g ${GID} -m -d /home/torii torii \
    && mkdir -p /data /etc/torii \
    && chown -R ${UID}:${GID} /data
COPY --from=build /out/torii /usr/local/bin/torii
# Bake the committed example as the in-image default so the image is self-contained
# (a plain `docker run` works) and the build doesn't depend on a gitignored file.
# docker-compose bind-mounts your real config.docker.toml over this.
COPY config.docker.toml.example /etc/torii/config.toml
USER torii
VOLUME /data
EXPOSE 3334
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["torii", "-config", "/etc/torii/config.toml", "-health"]
ENTRYPOINT ["torii", "-config", "/etc/torii/config.toml"]
