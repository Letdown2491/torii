# syntax=docker/dockerfile:1

# ---- build (cgo: LMDB is a C library) ----
FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -trimpath -ldflags="-s -w" -o /out/torii ./cmd/torii

# ---- runtime (needs glibc; not scratch) ----
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -m -d /home/torii torii \
    && mkdir -p /data /etc/torii \
    && chown -R torii:torii /data
COPY --from=build /out/torii /usr/local/bin/torii
COPY config.docker.toml /etc/torii/config.toml
USER torii
VOLUME /data
EXPOSE 3334
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["torii", "-config", "/etc/torii/config.toml", "-health"]
ENTRYPOINT ["torii", "-config", "/etc/torii/config.toml"]
