# syntax=docker/dockerfile:1

# ---- build (LMDB and aws-lc are C, so the image's C toolchain is needed) ----
# Base images are pinned by digest (Dependabot keeps them fresh); the Rust
# version matches rust-toolchain.toml.
FROM rust:1.101.0-trixie@sha256:5acc77a1b13f4770295cabb9bec92ad15fea1f773af2e468a26af954b2fb31be AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock THIRD-PARTY-NOTICES ./
COPY crates ./crates
# The registry and target caches persist across builds; the binary is copied
# out of the target cache in the same step, since a cache mount isn't part of
# the image.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p torii \
    && mkdir -p /out && cp target/release/torii /out/torii

# ---- runtime (needs glibc; not scratch) ----
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
# Match the container user to the host user (default 1000) so bind-mounted files
# (the config the dashboard writes) and the data volume are writable without a chmod.
ARG UID=1000
ARG GID=1000
# Only the groupadd may fail (the GID can already exist); a failed apt-get
# must fail the build, or the image ships without CA certificates.
RUN set -eu \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && (groupadd -g ${GID} torii 2>/dev/null || true) \
    && useradd -u ${UID} -g ${GID} -m -d /home/torii torii \
    && mkdir -p /data /etc/torii \
    && chown -R ${UID}:${GID} /data /etc/torii
COPY --from=build /out/torii /usr/local/bin/torii
COPY LICENSE THIRD-PARTY-NOTICES /usr/share/doc/torii/
# Bake the committed example as the in-image default so the image is self-contained
# (a plain `docker run` works) and the build doesn't depend on a gitignored file.
# docker-compose bind-mounts your real config.docker.toml over this.
COPY --chown=${UID}:${GID} config.docker.toml.example /etc/torii/config.toml
USER torii
VOLUME /data
EXPOSE 3334
# A long start period: upgrading the store's layout (0.42's schema 2) runs
# before torii listens, and takes a while on a large store. A passing check
# ends the start period early, so a normal start is marked healthy at its first check.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15m --retries=3 \
    CMD ["torii", "-config", "/etc/torii/config.toml", "-health"]
ENTRYPOINT ["torii", "-config", "/etc/torii/config.toml"]
