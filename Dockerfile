FROM rust:1.97-slim-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked --bin nexv

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /src/target/release/nexv /usr/local/bin/nexv
VOLUME ["/var/lib/nexv"]
EXPOSE 7474
ENTRYPOINT ["/usr/local/bin/nexv", "serve", "--bind", "0.0.0.0:7474", "--allow-non-loopback", "--data", "/var/lib/nexv"]
