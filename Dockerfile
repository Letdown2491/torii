# syntax=docker/dockerfile:1

# The image is torii on distroless/cc: glibc and CA certificates, no shell.
# It's a glibc build, not the static musl one the release tarballs carry,
# because glibc's allocator (with the arena limit torii sets) keeps queries
# faster and memory lower. Built plainly, it compiles torii from source. The
# release workflow builds the `release` target instead, from the glibc
# binaries it has already built natively for each architecture.
#
# Base images are pinned by digest (Dependabot keeps them fresh); the Rust
# version matches rust-toolchain.toml.

# ---- build (LMDB, aws-lc and secp256k1 are C, so the image's C toolchain is needed) ----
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

# ---- the directories torii writes, owned by its user ----
# distroless has no shell to make them, so they're made here. The files are
# the same on every architecture, so this runs natively, not emulated.
FROM --platform=$BUILDPLATFORM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS dirs
# Match the container user to the host user (default 1000) so bind-mounted files
# (the config the dashboard writes) and the data volume are writable without a chmod.
ARG UID=1000
ARG GID=1000
COPY config.docker.toml.example /skel/etc/torii/config.toml
RUN mkdir -p /skel/data && chown -R ${UID}:${GID} /skel/data /skel/etc/torii

# ---- runtime (glibc; not static) ----
FROM gcr.io/distroless/cc-debian13:latest@sha256:d3060f1f46d2e4b2e11b5dfc1244df4402ec9f3e3cc2ecca5eae6bd1ee76890a AS runtime
ARG UID=1000
ARG GID=1000
COPY LICENSE THIRD-PARTY-NOTICES /usr/share/doc/torii/
# The committed example is the in-image default, so the image is
# self-contained (a plain `docker run` works). docker-compose bind-mounts your
# real config.docker.toml over it.
COPY --from=dirs --chown=${UID}:${GID} /skel/data /data
COPY --from=dirs --chown=${UID}:${GID} /skel/etc/torii /etc/torii
USER ${UID}:${GID}
VOLUME /data
EXPOSE 3334
# A long start period, for a first start that takes a while: moving 0.38's
# events over, or rewriting the store in a new layout (0.44's schema 3).
# /healthz answers "upgrading" during both, so the check passes once torii
# listens, and a passing check ends the start period early.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15m --retries=3 \
    CMD ["torii", "-config", "/etc/torii/config.toml", "-health"]
ENTRYPOINT ["torii", "-config", "/etc/torii/config.toml"]

# ---- the published image: the release's own glibc binaries ----
# The release workflow puts each architecture's binary at dist/<arch>/torii
# (dist/amd64, dist/arm64) and builds this target.
FROM runtime AS release
ARG TARGETARCH
COPY dist/${TARGETARCH}/torii /usr/local/bin/torii

# ---- the default: built from source ----
FROM runtime
COPY --from=build /out/torii /usr/local/bin/torii
