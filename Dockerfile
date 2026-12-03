# syntax=docker/dockerfile:1
#
# lanlord image for linux/amd64 and linux/arm64:
#   docker buildx build --platform linux/amd64,linux/arm64 -t lanlord .
#
# The build stages run on the build machine's own platform and cross-compile
# for the target, which is much faster than emulating it with QEMU.

ARG DEBIAN=trixie

# --- Web UI (platform-independent static files) ---
FROM --platform=$BUILDPLATFORM node:24-${DEBIAN}-slim AS frontend
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# --- Crate sources, downloaded once for every target ---
# This stage does not depend on TARGETARCH, so a multi-platform build runs it
# once and both target builds reuse it (they would otherwise race to unpack
# crates into a shared cache).
FROM --platform=$BUILDPLATFORM rust:1-${DEBIAN} AS deps
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
# cargo fetch only needs the manifest; stub targets keep it valid.
RUN mkdir src && touch src/lib.rs && echo 'fn main() {}' > src/main.rs \
    && cargo fetch --locked \
    && rm -rf src

# --- Server binary, cross-compiled for TARGETARCH ---
FROM deps AS build
ARG BUILDARCH
ARG TARGETARCH
RUN set -eux; \
    case "$TARGETARCH" in \
      amd64) triple=x86_64-unknown-linux-gnu; gnu=x86_64-linux-gnu ;; \
      arm64) triple=aarch64-unknown-linux-gnu; gnu=aarch64-linux-gnu ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    if [ "$TARGETARCH" != "$BUILDARCH" ]; then \
      apt-get update; \
      apt-get install -y --no-install-recommends "gcc-$gnu" "libc6-dev-$TARGETARCH-cross"; \
      rm -rf /var/lib/apt/lists/*; \
    fi; \
    rustup target add "$triple"; \
    # Linker and C compiler (for crates with C code, e.g. ring) per target.
    { echo "export CARGO_BUILD_TARGET=$triple"; \
      echo "export CARGO_TARGET_$(echo "$triple" | tr a-z- A-Z_)_LINKER=$gnu-gcc"; \
      echo "export CC_$(echo "$triple" | tr - _)=$gnu-gcc"; } > /cross-env
# Compile the dependencies against stub sources. This layer depends only on
# Cargo.toml/Cargo.lock, so it is reused from the layer cache (including CI's)
# until they change. lanlord's own stub artifacts are cleaned so the real
# sources below are always rebuilt, whatever their timestamps.
RUN mkdir src && touch src/lib.rs && echo 'fn main() {}' > src/main.rs \
    && . /cross-env \
    && cargo build --release --locked --offline --bin lanlord \
    && cargo clean --release --offline -p lanlord \
    && rm -rf src
COPY build.rs ./
COPY src src
COPY migrations migrations
COPY data data
COPY --from=frontend /src/frontend/dist frontend/dist
RUN . /cross-env \
    && cargo build --release --locked --offline --bin lanlord \
    && cp "target/$CARGO_BUILD_TARGET/release/lanlord" /lanlord

# --- Runtime ---
FROM debian:${DEBIAN}-slim
COPY --from=build /lanlord /usr/local/bin/lanlord
# ca-certificates: TLS to Postgres. nmap: the nmap probe; this stage is built
# per target platform, so apt installs the build for its architecture and
# Debian release. The file capability lets the ARP sweep open raw sockets
# without root, and lanlord passes it on to nmap (OS detection); the container
# must still be granted NET_RAW (Docker does by default; see the Helm chart)
# and must not set no_new_privs (Kubernetes: allowPrivilegeEscalation must not
# be false).
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates libcap2-bin nmap; \
    setcap cap_net_raw+ep /usr/local/bin/lanlord; \
    apt-get purge -y --auto-remove libcap2-bin; \
    rm -rf /var/lib/apt/lists/*; \
    useradd --system --uid 10001 --user-group --home-dir /data --shell /usr/sbin/nologin lanlord; \
    install -d -o lanlord -g lanlord /data
# The default SQLite database (lanlord.db) lives in the working directory.
WORKDIR /data
USER 10001:10001
EXPOSE 8686
ENTRYPOINT ["lanlord"]
CMD ["serve"]
