FROM node:22 AS evm-builder

WORKDIR /build
COPY crates/wasm/package.json ./crates/wasm/package.json
COPY packages/interfold-react ./packages/interfold-react
COPY packages/interfold-sdk ./packages/interfold-sdk
COPY packages/user-data-encryption-prover ./packages/user-data-encryption-prover
COPY packages/interfold-config ./packages/interfold-config
COPY packages/interfold-contracts ./packages/interfold-contracts
COPY package.json .
COPY pnpm-workspace.yaml .
COPY pnpm-lock.yaml .

RUN npm install -g corepack
RUN corepack enable

# We just need the contracts to be compiled here
RUN cd packages/interfold-contracts && pnpm install && pnpm compile:contracts

# Build stage
FROM rust:1.91 AS ciphernode-builder

# Force incremental 
ENV CARGO_INCREMENTAL=1
ENV RUSTC_FORCE_INCREMENTAL=1
ENV CARGO_BUILD_JOBS=8

# Install deps. Each download has a deadline, so a stalled mirror fails the build instead of holding
# it until the CI job's timeout.
RUN timeout 600 apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=30 update \
    && timeout 600 apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=30 install -y --no-install-recommends jq protobuf-compiler
RUN timeout 300 wget -q --timeout=30 --tries=5 https://github.com/argotorg/solidity/releases/download/v0.8.27/solc-static-linux \
    && chmod +x solc-static-linux \
    && mv solc-static-linux /usr/local/bin/solc \
    && solc --version

# Create build directory

WORKDIR /build
COPY Cargo.lock ./Cargo.lock
COPY Cargo.toml ./Cargo.toml
COPY ./rust-toolchain.toml .

WORKDIR /build/crates
COPY --from=evm-builder /build/packages/interfold-contracts/artifacts ../packages/interfold-contracts/artifacts
COPY --from=evm-builder /build/packages/interfold-contracts/deployed_contracts.json ../packages/interfold-contracts/deployed_contracts.json

# find crates/* -name "Cargo.toml" -not -path "*/support/*" -printf "COPY %p %p\n" | sed 's|COPY \(.*\) crates/|COPY \1 ./|'
COPY crates/orchestration/aggregator/Cargo.toml ./orchestration/aggregator/Cargo.toml
COPY crates/bfv/client/Cargo.toml ./bfv/client/Cargo.toml
COPY crates/testing/bfv-support/Cargo.toml ./testing/bfv-support/Cargo.toml
COPY crates/cli/Cargo.toml ./cli/Cargo.toml
COPY crates/ciphernode/builder/Cargo.toml ./ciphernode/builder/Cargo.toml
COPY crates/ciphernode/config/Cargo.toml ./ciphernode/config/Cargo.toml
COPY crates/program/compute-provider/Cargo.toml ./program/compute-provider/Cargo.toml
COPY crates/committee/Cargo.toml ./committee/Cargo.toml
COPY crates/committee/hash/Cargo.toml ./committee/hash/Cargo.toml
COPY crates/console/Cargo.toml ./console/Cargo.toml
COPY crates/crypto/Cargo.toml ./crypto/Cargo.toml
COPY crates/state/storage/Cargo.toml ./state/storage/Cargo.toml
COPY crates/data-availability/Cargo.toml ./data-availability/Cargo.toml
COPY crates/ciphernode/entrypoint/Cargo.toml ./ciphernode/entrypoint/Cargo.toml
COPY crates/state/event-system/Cargo.toml ./state/event-system/Cargo.toml
COPY crates/events/Cargo.toml ./events/Cargo.toml
COPY crates/evm/runtime/Cargo.toml ./evm/runtime/Cargo.toml
COPY crates/evm/config/Cargo.toml ./evm/config/Cargo.toml
COPY crates/evm/contracts/Cargo.toml ./evm/contracts/Cargo.toml
COPY crates/evm/client/Cargo.toml ./evm/client/Cargo.toml
COPY crates/evm/transactions/Cargo.toml ./evm/transactions/Cargo.toml
COPY crates/bfv/runtime/Cargo.toml ./bfv/runtime/Cargo.toml
COPY crates/bfv/params/Cargo.toml ./bfv/params/Cargo.toml
COPY crates/fs/Cargo.toml ./fs/Cargo.toml
COPY crates/hamt/Cargo.toml ./hamt/Cargo.toml
COPY crates/evm/indexer/Cargo.toml ./evm/indexer/Cargo.toml
COPY crates/init/Cargo.toml ./init/Cargo.toml
COPY crates/orchestration/keyshare/Cargo.toml ./orchestration/keyshare/Cargo.toml
COPY crates/testing/layout-lock/Cargo.toml ./testing/layout-lock/Cargo.toml
COPY crates/diagnostics/logger/Cargo.toml ./diagnostics/logger/Cargo.toml
COPY crates/ciphernode/multithread/Cargo.toml ./ciphernode/multithread/Cargo.toml
COPY crates/net/Cargo.toml ./net/Cargo.toml
COPY crates/program/openvm-host/Cargo.toml ./program/openvm-host/Cargo.toml
COPY crates/program/openvm-types/Cargo.toml ./program/openvm-types/Cargo.toml
COPY crates/zk/prover/Cargo.toml ./zk/prover/Cargo.toml
COPY crates/polynomial/Cargo.toml ./polynomial/Cargo.toml
COPY crates/polynomial/fhe-adapter/Cargo.toml ./polynomial/fhe-adapter/Cargo.toml
COPY crates/program/runner/Cargo.toml ./program/runner/Cargo.toml
COPY crates/program/server/Cargo.toml ./program/server/Cargo.toml
COPY crates/state/request/Cargo.toml ./state/request/Cargo.toml
COPY crates/safe/Cargo.toml ./safe/Cargo.toml
COPY crates/sdk/Cargo.toml ./sdk/Cargo.toml
COPY crates/orchestration/slashing/Cargo.toml ./orchestration/slashing/Cargo.toml
COPY crates/orchestration/sortition/Cargo.toml ./orchestration/sortition/Cargo.toml
COPY crates/diagnostics/dashboard/Cargo.toml ./diagnostics/dashboard/Cargo.toml
COPY crates/ciphernode/daemon-server/Cargo.toml ./ciphernode/daemon-server/Cargo.toml
COPY crates/state/sync/Cargo.toml ./state/sync/Cargo.toml
COPY crates/testing/support/Cargo.toml ./testing/support/Cargo.toml
COPY crates/task-pool/Cargo.toml ./task-pool/Cargo.toml
COPY crates/testing/system/Cargo.toml ./testing/system/Cargo.toml
COPY crates/bfv/threshold/Cargo.toml ./bfv/threshold/Cargo.toml
COPY crates/utils/Cargo.toml ./utils/Cargo.toml
COPY crates/utils-derive/Cargo.toml ./utils-derive/Cargo.toml
COPY crates/wasm/Cargo.toml ./wasm/Cargo.toml
COPY crates/zk/config/Cargo.toml ./zk/config/Cargo.toml
COPY crates/zk/build/Cargo.toml ./zk/build/Cargo.toml
COPY crates/zk/witness/Cargo.toml ./zk/witness/Cargo.toml
COPY crates/zk/samples/Cargo.toml ./zk/samples/Cargo.toml
COPY crates/zk/benchmarks/Cargo.toml ./zk/benchmarks/Cargo.toml

RUN echo 'fn main() { println!("cargo:warning=dependency cache build"); }' > ./ciphernode/entrypoint/build.rs
RUN echo 'fn main() { println!("cargo:warning=dependency cache build"); }' > ./cli/build.rs
RUN for d in ./*/ ./*/*/ ; do \
        if [ -f "$d/Cargo.toml" ]; then \
          if [ "$d" = "./cli/" ]; then \
            mkdir -p "$d/src" && \
            echo "fn main() {}" > "$d/src/main.rs"; \
          elif [ "$d" = "./utils-derive/" ]; then \
            mkdir -p "$d/src" && \
            echo "" > "$d/src/lib.rs"; \
          else \
            mkdir -p "$d/src" && \
            echo "pub fn main() {}" > "$d/src/lib.rs"; \
          fi \
        fi \
    done

# Crates with [[bin]] in Cargo.toml need stub binaries so the first build succeeds
RUN mkdir -p ./bfv/params/src/bin && echo 'fn main() {}' > ./bfv/params/src/bin/search_params.rs
# Stub the unpublished build executable for the dependency-cache layer.
RUN mkdir -p ./zk/build/src && echo 'fn main() {}' > ./zk/build/src/main.rs

RUN cargo build --locked --release

COPY ./crates .
COPY circuits/qualification/sync-insecure-64/minimum/manifest.json /build/circuits/qualification/sync-insecure-64/minimum/manifest.json
COPY circuits/qualification/sync-secure-8192/minimum/ /build/circuits/qualification/sync-secure-8192/minimum/
COPY circuits/experiments/sync-prf-x3/request-pins/ /build/circuits/experiments/sync-prf-x3/request-pins/

RUN find . -name "*.rs" -exec touch {} +
ARG E3_CIRCUITS_ARCHIVE_SHA256
RUN cargo build --locked --release -p e3-cli
RUN if [ -n "$E3_CIRCUITS_ARCHIVE_SHA256" ]; then \
      /build/target/release/interfold noir status > /tmp/noir-status.txt && \
      grep -Fx "  Archive SHA-256: $E3_CIRCUITS_ARCHIVE_SHA256" /tmp/noir-status.txt; \
    fi

# Runtime stage
FROM debian:stable-slim

# Install runtime dependencies
RUN timeout 600 apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=30 update && \
    timeout 600 apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=30 install -y --no-install-recommends \
    iptables dnsutils iputils-ping ca-certificates jq && \
    apt-get clean && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN useradd -m -u 1000 -s /bin/bash ciphernode

# Create necessary directories with proper permissions
RUN mkdir -p /home/ciphernode/.config/interfold \
    /home/ciphernode/.local/share/interfold \
    /run/secrets && \
    chown -R ciphernode:ciphernode /home/ciphernode /run/secrets

# Switch to non-root user
USER ciphernode
WORKDIR /home/ciphernode

# Copy binary from builder
COPY --from=ciphernode-builder --chown=ciphernode:ciphernode /build/target/release/interfold /usr/local/bin/
COPY --from=ciphernode-builder --chmod=755 --chown=ciphernode:ciphernode /build/crates/ciphernode-entrypoint.sh /usr/local/bin/

# Environment variables for configuration. The entrypoint keeps node state on the volume at
# DATA_DIR. It sets E3_CONFIG_DIR and E3_DATA_DIR itself, so a container that runs the binary with
# `--entrypoint interfold` keeps the state location that its config file implies.
ENV CONFIG_DIR=/home/ciphernode/.config/interfold
ENV DATA_DIR=/home/ciphernode/.local/share/interfold

# Add entrypoint script
ENTRYPOINT ["ciphernode-entrypoint.sh"]
