# namecheap-domain-tools-mcp

Fast Rust `stdio` MCP server for Namecheap's XML API with granular read-only / write / paid-action separation, feature filtering, DNS security auditing, automatic DNS zone backups, dry-run diffs, and full domain/SSL/WhoisGuard/transfer management.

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
| `NAMECHEAP_PROXY_URL` | No | Optional static-IP proxy endpoint |
| `NAMECHEAP_PROXY_TOKEN` | No | Optional `Bearer` token for `NAMECHEAP_PROXY_URL` |

## Build & Test

```bash
cargo test
cargo build --release
```
