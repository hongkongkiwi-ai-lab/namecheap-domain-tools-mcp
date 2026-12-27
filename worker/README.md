# Pure-WASM Cloudflare Worker

This directory is the pure Rust WebAssembly Cloudflare Worker for `namecheap-domain-tools-mcp`. It compiles the root `namecheap-domain-tools-mcp` crate with `default-features = false` and replaces `ureq` with Cloudflare Workers `Fetch`.

## What is included

- Streamable HTTP MCP over `POST /mcp` and `POST /`
- `GET /health`
- Full Namecheap MCP tool suite (`domains`, `dns`, `security`, `transfers`, `account`, and gated `billing`), with all `NAMECHEAP_*` security policy modes (`read-only`, `free-write`, `paid`, `full`), domain allowlists/protections, and feature/tool/action filters
- Optional API-key auth via `NAMECHEAP_MCP_API_KEY` or `MCP_API_KEY`
- CORS headers for browser and remote MCP clients

## Prerequisites

- Rust with the `wasm32-unknown-unknown` target (`rustup target add wasm32-unknown-unknown`)
- `worker-build` (`cargo install worker-build`)
- Node.js (`npx`) and a Cloudflare account for deployment
- Namecheap API credentials (`NAMECHEAP_API_USER`, `NAMECHEAP_API_KEY`, and `NAMECHEAP_CLIENT_IP` or a proxy via `NAMECHEAP_PROXY_URL` + `NAMECHEAP_PROXY_TOKEN`)

## Build and deploy

```bash
cd worker
./build.sh
npx wrangler secret put NAMECHEAP_API_USER
npx wrangler secret put NAMECHEAP_API_KEY
npx wrangler secret put NAMECHEAP_CLIENT_IP   # or use NAMECHEAP_PROXY_URL + NAMECHEAP_PROXY_TOKEN
npx wrangler secret put NAMECHEAP_MCP_API_KEY # optional
npx wrangler deploy
```

Endpoint:

```text
https://<worker-name>.<account>.workers.dev/mcp
```

## Local Worker dev server

```bash
cd worker
npx wrangler dev --port 8787
```

Then connect to `http://127.0.0.1:8787/mcp` or check `http://127.0.0.1:8787/health`.
