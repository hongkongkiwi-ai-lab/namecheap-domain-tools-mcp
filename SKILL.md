---
name: namecheap-domain-tools-mcp
description: Manage Namecheap domains, safe merge-write DNS records, email forwarding, WhoisGuard, SSL certificates, transfers, and account balances from one Rust CLI and MCP server.
license: MIT
---

# Namecheap Domain Tools (`namecheap-domain-tools-mcp`)

`namecheap-domain-tools-mcp` lets an agent inspect and manage Namecheap domains, DNS records, email forwarding, WhoisGuard, SSL certificates, transfers, and account settings with configurable safety policies (`read-only`, `free-write`, `paid`, `full`).

## Install

From source:

```bash
cargo install --path .
```

The installed binary is `namecheap-domain-tools-mcp`.

## CLI Usage

List available MCP tools (respecting current `NAMECHEAP_*` policy env vars):

```bash
namecheap-domain-tools-mcp list-tools
namecheap-domain-tools-mcp cli list-tools
```

Invoke any tool directly from the CLI:

```bash
namecheap-domain-tools-mcp call domains --args '{"action":"list"}'
namecheap-domain-tools-mcp cli dns --args '{"action":"get","domain":"example.com"}'
namecheap-domain-tools-mcp call account --args '{"action":"balances"}'
```

Run in read-only mode:

```bash
NAMECHEAP_MODE=read-only namecheap-domain-tools-mcp list-tools
```

## MCP Server

Stdio (default):

```bash
namecheap-domain-tools-mcp
# or explicitly:
namecheap-domain-tools-mcp stdio
```

Streamable HTTP:

```bash
namecheap-domain-tools-mcp serve --host 127.0.0.1 --port 8080 --api-key "$NAMECHEAP_MCP_API_KEY"
```

Endpoints:
- `POST /mcp` — Streamable HTTP MCP (JSON-RPC 2.0)
- `GET /health` — unauthenticated health check

Example MCP client config:

```json
{
  "mcpServers": {
    "namecheap": {
      "command": "namecheap-domain-tools-mcp",
      "args": ["stdio"],
      "env": {
        "NAMECHEAP_API_USER": "your-user",
        "NAMECHEAP_API_KEY": "your-api-key",
        "NAMECHEAP_CLIENT_IP": "203.0.113.10",
        "NAMECHEAP_MODE": "free-write"
      }
    }
  }
}
```

## Cloudflare Worker

A pure Rust WASM Cloudflare Worker lives in `worker/`:

```bash
cd worker
./build.sh
npx wrangler deploy
```

## Tools

| Tool | Description |
| --- | --- |
| `domains` | List, check, inspect, configure nameservers, contacts, glue NS, registrar lock, and gated register/renew/reactivate |
| `dns` | Inspect, safe merge-write (`set`/`delete`), email forwarding, security audit, presets, backups, and gated full-zone `replace` |
| `security` | Manage WhoisGuard and free SSL lifecycle actions (`list`, `get`, `activate`, `reissue`, `parse_csr`, approver emails, gated `revoke`) |
| `transfers` | List, inspect, update status, and gated inbound domain transfers |
| `account` | Inspect balances, pricing, SSL list, and saved addresses |
| `billing` | Dedicated paid-action tool (only exposed in `paid` or `full` mode, or when explicitly enabled) |

## Environment Variables

| Variable | Description |
| --- | --- |
| `NAMECHEAP_API_USER` | Required Namecheap API username |
| `NAMECHEAP_API_KEY` | Required Namecheap API key |
| `NAMECHEAP_USERNAME` | Optional account username (defaults to `NAMECHEAP_API_USER`) |
| `NAMECHEAP_CLIENT_IP` | Whitelisted IPv4 address (auto-detected via `api.ipify.org` if omitted) |
| `NAMECHEAP_SANDBOX` | Set `1` to use the Namecheap sandbox API |
| `NAMECHEAP_MODE` | Safety preset: `read-only`, `free-write` (default), `paid`, or `full` |
| `NAMECHEAP_ALLOWED_DOMAINS` | Comma-separated allowlist of domains/wildcards |
| `NAMECHEAP_PROTECTED_DOMAINS` | Comma-separated domains blocked from mutations |
| `NAMECHEAP_MAX_PURCHASE_USD` | Spend cap in USD checked before paid actions |
| `NAMECHEAP_PROXY_URL` / `NAMECHEAP_PROXY_TOKEN` | Optional fixed-IP Namecheap API proxy endpoint and Bearer token |
| `NAMECHEAP_MCP_HOST` / `NAMECHEAP_MCP_PORT` | HTTP server bind host (default `127.0.0.1`) and port (default `8080`) |
| `NAMECHEAP_MCP_API_KEY` / `MCP_API_KEY` | Optional Bearer / `X-API-Key` token for HTTP server and Cloudflare Worker |
| `MCP_PROXY` / `HTTPS_PROXY` / `HTTP_PROXY` / `SOCKS5_PROXY` | Outbound proxy URL (`--proxy` CLI flag overrides env) |
| `NO_PROXY` | Comma-separated host/CIDR bypass list (`--no-proxy` overrides env) |

## Safety

- Default mode is `free-write`: paid actions (`register`, `renew`, `reactivate`, `transfer`, `billing`) and risky actions (`dns.replace`, `set_lock` unlock, `ssl_revoke`) are disabled unless explicitly opted in.
- Prefer `dns` `set`/`delete` over `replace` so existing MX/SPF/DMARC/TXT records are preserved automatically.
