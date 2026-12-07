FROM rust:1.94-bookworm AS chef
# Compiled once; the layer is reused until the base image or the pin changes.
RUN cargo install cargo-chef --locked --version 0.1.78
WORKDIR /app

FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
RUN apt-get update && apt-get install -y libtss2-dev && rm -rf /var/lib/apt/lists/*
# Dependency layer: keyed on the recipe (Cargo.toml/lock graph), so it is
# reused across source-only changes instead of rebuilding every crate.
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p attestation-api --bin attestation-api

# Bump: crane digest debian:bookworm-slim
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

# Bump: a snapshot.debian.org timestamp, with the pam and zlib pins below.
ARG DEBIAN_SNAPSHOT=20261206T000000Z

# The base still ships pam and zlib from before CVE-2025-6020 and
# CVE-2026-85091; the pins pull the bookworm-security builds of the snapshot.
RUN sed -i "s|^URIs: http://deb.debian.org/\(.*\)|URIs: http://snapshot.debian.org/archive/\1/${DEBIAN_SNAPSHOT}|" \
        /etc/apt/sources.list.d/debian.sources \
    && ! grep -q deb.debian.org /etc/apt/sources.list.d/debian.sources \
    && apt-get -o Acquire::Check-Valid-Until=false update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        libpam-modules=1.5.2-6+deb12u3 \
        libpam-modules-bin=1.5.2-6+deb12u3 \
        libpam-runtime=1.5.2-6+deb12u3 \
        libpam0g=1.5.2-6+deb12u3 \
        libtss2-esys-3.0.2-0 \
        libtss2-tctildr0 \
        zlib1g=1:1.2.13.dfsg-1+deb12u1 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/target/release/attestation-api /attestation-api

EXPOSE 8400

ENTRYPOINT ["/attestation-api"]
