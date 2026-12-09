# Build image for reproducible program binaries: cargo-build-sbf 4.5.0 with
# platform-tools v1.57 (the toolchain in BENCHMARKS.md and CI, shipped with
# Agave 4.4.1), on the same pinned Rust base image as
# solanafoundation/solana-verifiable-build:4.3.0, which no published
# solana-verifiable-build image matches yet. Follows that project's template
# (generate_dockerfiles.py), so it works with `solana-verify --base-image`.
#
#   docker build --platform linux/amd64 -t starkraft-verifiable-build:4.5.0 \
#     -f scripts/verifiable-build.Dockerfile scripts
#
# scripts/verifiable-build.sh builds it on first use.
FROM --platform=linux/amd64 rust@sha256:4277ce860337f6cfa1b679891bbf689a447f4b3f4f55701742614ad31321cee7

LABEL agave.version="v4.4.1" cargo-build-sbf.version="4.5.0" platform-tools.version="v1.57"
RUN apt-get update && apt-get install -qy git gnutls-bin curl ca-certificates
RUN cargo install cargo-build-sbf --version 4.5.0 --locked
# Call cargo build-sbf to install the platform tools.
RUN cargo init temp --edition 2021 && \
    cd temp && \
    cargo build-sbf --tools-version v1.57 && \
    cd .. && rm -rf temp
WORKDIR /build

CMD ["/bin/bash"]
