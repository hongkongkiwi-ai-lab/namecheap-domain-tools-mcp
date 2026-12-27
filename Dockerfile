# syntax=docker/dockerfile:1

FROM rust:1-slim-bookworm AS builder

WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN cargo build --release --locked

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home mcp

COPY --from=builder /src/target/release/namecheap-domain-tools-mcp /usr/local/bin/namecheap-domain-tools-mcp

USER mcp
ENV NAMECHEAP_MCP_HOST=0.0.0.0
ENV NAMECHEAP_MCP_PORT=8080
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/namecheap-domain-tools-mcp"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8080"]
