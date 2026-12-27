![Domains  /  MCP · DNS and domains](.github/readme.svg)

# Namecheap Domain Tools

**Let an agent inspect Namecheap domains and DNS records. Choose separately whether it can edit records or make purchases.**

[Permissions](#mode-presets--paidfree-separation) · [Credentials](#credentials--networking) · [Run](#hosting-modes--cli-usage) · [Guardrails](#security-guardrails)

The default mode allows free writes. For a domain review, start in read-only mode and check the tools your client will see.

```sh
export NAMECHEAP_MODE=read-only
namecheap-domain-tools-mcp list-tools
```

The Rust server applies the same policy to discovery and execution against the Namecheap XML API.

## Tools

Tools and action enums are **dynamically filtered** in `tools/list` (and enforced on `tools/call`) based on your security policy and feature filters:

| Tool | Cost Tier | Actions |
| --- | --- | --- |
| `domains` | Free (paid actions gated) | `list`, `get`, `check`, `tld_list`, `get_nameservers`, `set_nameservers`, `set_lock`, `set_contacts`, `ns_create`, `ns_get`, `ns_update`, `ns_delete`, + paid `register`, `renew`, `reactivate` |
| `dns` | Free | `get`, `set`, `delete`, `replace`, `get_email_forwarding`, `set_email_forwarding`, `security_audit`, `apply_security_preset`, `list_backups`, `restore_backup` |
| `security` | Free | WhoisGuard (`whoisguard_list/enable/disable/allot/unallot/change_email`) & SSL lifecycle (`ssl_list/get/activate/reissue/revoke/parse_csr/approver_emails/resend_approver_email`) |
| `transfers` | Free + paid `create` | `list`, `get_status`, `update_status`, + paid `create` |
| `account` | Free | `balances`, `pricing`, `ssl_list`, `security_policy`, `address_list/get/create/update/delete/set_default` |
| `billing` | **Paid only** (hidden by default) | `domain_register`, `domain_renew`, `domain_reactivate`, `domain_transfer`, `ssl_create`, `ssl_renew`, `whoisguard_renew` |

## Mode Presets & Paid/Free Separation

Set `NAMECHEAP_MODE` for instant role separation (e.g. run a `read-only` instance for general agents and a `paid` instance for billing):

| `NAMECHEAP_MODE` | Read | Free Write | Paid (`billing` / purchases) | Risky (`unlock`, `dns.replace`, `ssl_revoke`) |
| --- | --- | --- | --- | --- |
| `read-only` | Yes | No | No (hidden) | No |
| `free-write` *(default)* | Yes | Yes | No (hidden) | Opt-in via env vars |
| `paid` | Yes | Yes | Yes (`billing` exposed) | Opt-in via env vars |
| `full` | Yes | Yes | Yes | Yes |

## Feature & Action Filtering

Filter what tools and actions are exposed in `tools/list` and permitted at runtime:

- `NAMECHEAP_ENABLED_FEATURES` / `NAMECHEAP_DISABLED_FEATURES` (comma-separated):
  `domains`, `glue_ns`, `dns`, `dns_audit`, `email_forwarding`, `backups`, `whoisguard`, `ssl`, `transfers`, `account`, `addresses`, `billing`
- `NAMECHEAP_ENABLED_TOOLS` / `NAMECHEAP_DISABLED_TOOLS` (comma-separated tool names)
- `NAMECHEAP_ENABLED_ACTIONS` / `NAMECHEAP_DISABLED_ACTIONS` (comma-separated patterns like `dns.set`, `domains.ns_*`, `*.delete`)

## Security Guardrails

| Variable | Default | Description |
| --- | --- | --- |
| `NAMECHEAP_MODE` | `free-write` | `read-only`, `free-write`, `paid`, or `full` |
| `NAMECHEAP_READ_ONLY` | `0` | Hard-block all mutating actions |
| `NAMECHEAP_ALLOW_WRITE` | `1` (except `read-only`) | Enable/disable non-destructive writes |
| `NAMECHEAP_ALLOW_DESTRUCTIVE` | `1` (except `read-only`) | Enable/disable destructive actions |
| `NAMECHEAP_ALLOW_PAID` / `NAMECHEAP_ALLOW_PURCHASE` | `0` | Enable paid actions & expose `billing` tool |
| `NAMECHEAP_ALLOW_TRANSFER` | `0` | Enable paid inbound domain transfers |
| `NAMECHEAP_ALLOW_UNLOCK` | `0` | Allow registrar unlock (`set_lock(locked: false)`) |
| `NAMECHEAP_ALLOW_DNS_WRITE` | `1` | Allow DNS writes (`set`, `delete`, presets, restore) |
| `NAMECHEAP_ALLOW_DNS_REPLACE` | `0` | Allow full-zone `dns.replace` |
| `NAMECHEAP_ALLOW_SSL_REVOKE` | `0` | Allow `security.ssl_revoke` |
| `NAMECHEAP_MAX_PURCHASE_USD` | unset | Spend cap in USD checked before paid actions |
| `NAMECHEAP_ALLOWED_DOMAINS` | unset | Comma-separated allowlist (supports `*.example.com`) |
| `NAMECHEAP_PROTECTED_DOMAINS` | unset | Comma-separated read-only denylist for production domains |
| `NAMECHEAP_BACKUP_DIR` | `~/.local/share/namecheap-mcp/backups` | Local DNS zone backup directory before every DNS write |
| `NAMECHEAP_DISABLE_BACKUPS` | `0` | Set `1` to disable automatic DNS backups |
| `NAMECHEAP_AUDIT_LOG` | unset | Path to append-only JSONL audit log (never logs API keys) |

## Credentials & Networking

| Variable | Required | Description |
| --- | --- | --- |
| `NAMECHEAP_API_USER` | Yes | Namecheap API username |
| `NAMECHEAP_API_KEY` | Yes | Namecheap API key |
| `NAMECHEAP_USERNAME` | No | Account username (defaults to `NAMECHEAP_API_USER`) |
| `NAMECHEAP_CLIENT_IP` | No | Whitelisted IPv4 address (auto-detected via `api.ipify.org` if omitted) |
| `NAMECHEAP_SANDBOX` | No | Set `1` to use `api.sandbox.namecheap.com` |
| `NAMECHEAP_PROXY_URL` | No | Optional static-IP reverse-proxy endpoint |
| `NAMECHEAP_PROXY_TOKEN` | No | Optional `Bearer` token for `NAMECHEAP_PROXY_URL` |

## Proxy Configuration

Outbound Namecheap API requests support HTTP, HTTPS, and SOCKS (`socks4`, `socks4a`, `socks5`, `socks5h`) proxies via CLI flags or environment variables.

### Precedence

1. `--proxy <URL>` (CLI flag)
2. `MCP_PROXY`
3. `HTTPS_PROXY` / `https_proxy`
4. `HTTP_PROXY` / `http_proxy`
5. `ALL_PROXY` / `all_proxy`
6. `SOCKS_PROXY` / `socks_proxy`

Bypass list precedence:

1. `--no-proxy <LIST>` (comma-separated)
2. `NO_PROXY` / `no_proxy`

Additional TLS setting:

- `MCP_PROXY_INSECURE=1` — disable TLS certificate verification for HTTPS proxy / MITM inspection environments.

### Override Warnings & Redaction

If `--proxy` is passed while any proxy environment variable (`MCP_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `SOCKS_PROXY`, case-insensitive) is also set, or if `--no-proxy` is passed while `NO_PROXY`/`no_proxy` is set, the CLI flag wins and a warning is written to `stderr` (never `stdout`). Any `user:pass@` credentials in proxy URLs are redacted to `***:***@` in warnings and error messages.

## Hosting Modes & CLI Usage

### 1. Stdio MCP Server (default)

```bash
# Default (no subcommand) or explicit `stdio`
namecheap-domain-tools-mcp
namecheap-domain-tools-mcp stdio --proxy socks5://127.0.0.1:1080
```

### 2. Streamable HTTP MCP Server (`serve`)

Exposes `POST /mcp` (JSON-RPC 2.0) and `GET /health`.

```bash
namecheap-domain-tools-mcp serve \
  --host 0.0.0.0 \
  --port 8080 \
  --api-key "$NAMECHEAP_MCP_API_KEY"
```

Environment variable defaults:

| Variable | Default | Description |
| --- | --- | --- |
| `NAMECHEAP_MCP_HOST` | `127.0.0.1` | Bind address |
| `NAMECHEAP_MCP_PORT` | `8080` | Bind port |
| `NAMECHEAP_MCP_API_KEY` | unset | Optional API key (checked via `Authorization: Bearer <key>` or `X-API-Key: <key>`) |
| `MCP_API_KEY` | unset | Fallback API key env var if `NAMECHEAP_MCP_API_KEY` is unset |

### 3. Direct CLI (`list-tools`, `call`, `cli`)

```bash
# List enabled tools as JSON
namecheap-domain-tools-mcp list-tools

# Invoke a tool directly
namecheap-domain-tools-mcp call domains --args '{"action":"list"}'
namecheap-domain-tools-mcp cli dns --args '{"action":"get","domain":"example.com"}'
```

## Containers (Docker & Apple Container)

The included multi-arch OCI `Dockerfile` builds for `linux/amd64` and `linux/arm64` and works with both Docker and Apple Container.

### Docker

```bash
docker build -t namecheap-domain-tools-mcp .

# Streamable HTTP mode (default container entrypoint)
docker run --rm -p 8080:8080 \
  -e NAMECHEAP_API_USER=... \
  -e NAMECHEAP_API_KEY=... \
  -e NAMECHEAP_CLIENT_IP=... \
  -e NAMECHEAP_MCP_API_KEY=secret \
  namecheap-domain-tools-mcp

# Stdio mode
docker run --rm -i \
  -e NAMECHEAP_API_USER=... \
  -e NAMECHEAP_API_KEY=... \
  -e NAMECHEAP_CLIENT_IP=... \
  namecheap-domain-tools-mcp stdio
```

### Apple Container

```bash
container build -t namecheap-domain-tools-mcp .

container run --rm -p 8080:8080 \
  -e NAMECHEAP_API_USER=... \
  -e NAMECHEAP_API_KEY=... \
  -e NAMECHEAP_CLIENT_IP=... \
  -e NAMECHEAP_MCP_API_KEY=secret \
  namecheap-domain-tools-mcp
```

## Build & Test

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
```
