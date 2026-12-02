FROM mcr.microsoft.com/devcontainers/rust:2.0.8-bookworm

RUN apt-get update

# install perf and flamegraph
RUN \
  apt-get install -y linux-perf \
  && cargo install flamegraph \
  && rm -rf /usr/local/cargo/registry

# network tooling used by netscan (nmap, snmp) and handy for debugging scans
RUN \
  apt-get install -y --no-install-recommends \
    nmap \
    arp-scan \
    snmp \
    iproute2 \
    iputils-ping \
    tcpdump \
    libcap2-bin \
    sqlite3 \
    postgresql-client \
  && rm -rf /var/lib/apt/lists/*

# base image toolchain lags behind; current crates (e.g. sqlx 0.9) need a newer rustc
RUN rustup update stable && rustup default stable && rustup component add rustfmt clippy

# sqlx-cli for database migrations (sqlite + postgres)
RUN \
  cargo install sqlx-cli --no-default-features --features rustls,sqlite,postgres \
  && rm -rf /usr/local/cargo/registry
