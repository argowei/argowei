FROM rust:1.90-slim@sha256:7fa728f3678acf5980d5db70960cf8491aff9411976789086676bdf0c19db39e AS builder

WORKDIR /app

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY migrations ./migrations

RUN cargo build --release --locked -p argowei-api

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates iproute2 libcap2-bin nmap tzdata \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

RUN groupadd --system argowei && useradd --system --gid argowei argowei

COPY --from=builder /app/target/release/argowei-api ./argowei-api
# Only the API binary gets NET_RAW (for ARP). nmap runs unprivileged
# (`--unprivileged`, TCP connect scans): it inherits no capabilities.
RUN setcap cap_net_raw=ep ./argowei-api

USER argowei

EXPOSE 8000

CMD ["./argowei-api"]
