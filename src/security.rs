use std::collections::HashMap;
#[cfg(feature = "native")]
use std::fs::{self, OpenOptions};
#[cfg(feature = "native")]
use std::io::Write;
#[cfg(feature = "native")]
use std::path::Path;
use std::path::PathBuf;
#[cfg(feature = "native")]
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::tools::DnsRecord;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessTier {
    Read,
    Write,
    Destructive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CostTier {
    Free,
    Paid,
}

#[derive(Debug, Clone, Copy)]
pub struct ActionSpec {
    pub tool: &'static str,
    pub action: &'static str,
    pub feature: &'static str,
    pub access: AccessTier,
    pub cost: CostTier,
}

pub const ACTION_SPECS: &[ActionSpec] = &[
    // domains (free read/write; register/renew/reactivate kept as gated aliases + in billing)
    ActionSpec {
        tool: "domains",
        action: "list",
        feature: "domains",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "get",
        feature: "domains",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "check",
        feature: "domains",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "tld_list",
        feature: "domains",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "get_nameservers",
        feature: "domains",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "set_nameservers",
        feature: "domains",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "set_lock",
        feature: "domains",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "set_contacts",
        feature: "domains",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "ns_get",
        feature: "glue_ns",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "ns_create",
        feature: "glue_ns",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "ns_update",
        feature: "glue_ns",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "ns_delete",
        feature: "glue_ns",
        access: AccessTier::Destructive,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "register",
        feature: "domains",
        access: AccessTier::Write,
        cost: CostTier::Paid,
    },
    ActionSpec {
        tool: "domains",
        action: "renew",
        feature: "domains",
        access: AccessTier::Write,
        cost: CostTier::Paid,
    },
    ActionSpec {
        tool: "domains",
        action: "reactivate",
        feature: "domains",
        access: AccessTier::Write,
        cost: CostTier::Paid,
    },
    // dns (all free)
    ActionSpec {
        tool: "dns",
        action: "get",
        feature: "dns",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "dns",
        action: "set",
        feature: "dns",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "dns",
        action: "delete",
        feature: "dns",
        access: AccessTier::Destructive,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "dns",
        action: "replace",
        feature: "dns",
        access: AccessTier::Destructive,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "dns",
        action: "get_email_forwarding",
        feature: "email_forwarding",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "dns",
        action: "set_email_forwarding",
        feature: "email_forwarding",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "dns",
        action: "security_audit",
        feature: "dns_audit",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "dns",
        action: "apply_security_preset",
        feature: "dns_audit",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "dns",
        action: "list_backups",
        feature: "backups",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "dns",
        action: "restore_backup",
        feature: "backups",
        access: AccessTier::Destructive,
        cost: CostTier::Free,
    },
    // security (WhoisGuard + SSL free management; paid actions live in `billing`)
    ActionSpec {
        tool: "security",
        action: "whoisguard_list",
        feature: "whoisguard",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "security",
        action: "whoisguard_enable",
        feature: "whoisguard",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "security",
        action: "whoisguard_disable",
        feature: "whoisguard",
        access: AccessTier::Destructive,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "security",
        action: "whoisguard_allot",
        feature: "whoisguard",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "security",
        action: "whoisguard_unallot",
        feature: "whoisguard",
        access: AccessTier::Destructive,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "security",
        action: "whoisguard_change_email",
        feature: "whoisguard",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "security",
        action: "ssl_list",
        feature: "ssl",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "security",
        action: "ssl_get",
        feature: "ssl",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "security",
        action: "ssl_activate",
        feature: "ssl",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "security",
        action: "ssl_reissue",
        feature: "ssl",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "security",
        action: "ssl_revoke",
        feature: "ssl",
        access: AccessTier::Destructive,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "security",
        action: "ssl_parse_csr",
        feature: "ssl",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "security",
        action: "ssl_approver_emails",
        feature: "ssl",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "security",
        action: "ssl_resend_approver_email",
        feature: "ssl",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    // transfers (read/status updates free; inbound transfer creation costs money -> also in `billing`)
    ActionSpec {
        tool: "transfers",
        action: "list",
        feature: "transfers",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "transfers",
        action: "get_status",
        feature: "transfers",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "transfers",
        action: "update_status",
        feature: "transfers",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "transfers",
        action: "create",
        feature: "transfers",
        access: AccessTier::Write,
        cost: CostTier::Paid,
    },
    // account (all free)
    ActionSpec {
        tool: "account",
        action: "balances",
        feature: "account",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "account",
        action: "pricing",
        feature: "account",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "account",
        action: "ssl_list",
        feature: "ssl",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "account",
        action: "security_policy",
        feature: "account",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "account",
        action: "address_list",
        feature: "addresses",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "account",
        action: "address_get",
        feature: "addresses",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "account",
        action: "address_create",
        feature: "addresses",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "account",
        action: "address_update",
        feature: "addresses",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "account",
        action: "address_delete",
        feature: "addresses",
        access: AccessTier::Destructive,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "account",
        action: "address_set_default",
        feature: "addresses",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    // billing (dedicated tool for ALL actions that cost money!)
    ActionSpec {
        tool: "billing",
        action: "domain_register",
        feature: "billing",
        access: AccessTier::Write,
        cost: CostTier::Paid,
    },
    ActionSpec {
        tool: "billing",
        action: "domain_renew",
        feature: "billing",
        access: AccessTier::Write,
        cost: CostTier::Paid,
    },
    ActionSpec {
        tool: "billing",
        action: "domain_reactivate",
        feature: "billing",
        access: AccessTier::Write,
        cost: CostTier::Paid,
    },
    ActionSpec {
        tool: "billing",
        action: "domain_transfer",
        feature: "billing",
        access: AccessTier::Write,
        cost: CostTier::Paid,
    },
    ActionSpec {
        tool: "billing",
        action: "ssl_create",
        feature: "billing",
        access: AccessTier::Write,
        cost: CostTier::Paid,
    },
    ActionSpec {
        tool: "billing",
        action: "ssl_renew",
        feature: "billing",
        access: AccessTier::Write,
        cost: CostTier::Paid,
    },
    ActionSpec {
        tool: "billing",
        action: "whoisguard_renew",
        feature: "billing",
        access: AccessTier::Write,
        cost: CostTier::Paid,
    },
];

pub fn find_action_spec(tool: &str, action: &str) -> Option<&'static ActionSpec> {
    ACTION_SPECS
        .iter()
        .find(|s| s.tool == tool && s.action == action)
}

#[derive(Debug, Clone)]
pub struct SecurityPolicy {
    pub mode: String,
    pub read_only: bool,
    pub allow_write: bool,
    pub allow_destructive: bool,
    pub allow_purchase: bool,
    pub allow_transfer: bool,
    pub allow_unlock: bool,
    pub allow_dns_write: bool,
    pub allow_dns_replace: bool,
    pub allow_ssl_revoke: bool,
    pub enabled_features: Vec<String>,
    pub disabled_features: Vec<String>,
    pub enabled_actions: Vec<String>,
    pub disabled_actions: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub protected_domains: Vec<String>,
    pub max_purchase_usd: Option<f64>,
    pub backup_dir: Option<PathBuf>,
    pub audit_log_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsZoneBackup {
    pub id: String,
    pub timestamp_unix: u64,
    pub domain: String,
    pub email_type: Option<String>,
    pub records: Vec<DnsRecord>,
}

fn parse_env_bool(env: &HashMap<String, String>, key: &str, default: bool) -> bool {
    match env.get(key).map(|s| s.trim()) {
        Some(v) if !v.is_empty() => {
            if v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes") {
                true
            } else if v == "0" || v.eq_ignore_ascii_case("false") || v.eq_ignore_ascii_case("no") {
                false
            } else {
                default
            }
        }
        _ => default,
    }
}

fn parse_csv_list(env: &HashMap<String, String>, key: &str) -> Vec<String> {
    env.get(key)
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

pub fn unix_timestamp() -> u64 {
    #[cfg(feature = "native")]
    {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
    #[cfg(not(feature = "native"))]
    {
        0
    }
}

pub fn matches_domain_pattern(domain: &str, pattern: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if p.is_empty() {
        return false;
    }
    if p == "*" {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        d == suffix || d.ends_with(&format!(".{suffix}"))
    } else {
        d == p
    }
}

fn matches_action_pattern(tool: &str, action: &str, pattern: &str) -> bool {
    let full = format!("{tool}.{action}");
    if pattern == "*" || pattern == full || pattern == tool {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return full.starts_with(prefix);
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return action == suffix;
    }
    false
}

impl SecurityPolicy {
    pub fn from_env_map(env: &HashMap<String, String>) -> Self {
        let mode_raw = env
            .get("NAMECHEAP_MODE")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "free-write".to_string());

        let read_only = mode_raw == "read-only"
            || mode_raw == "readonly"
            || parse_env_bool(env, "NAMECHEAP_READ_ONLY", false);

        let allow_write = !read_only && parse_env_bool(env, "NAMECHEAP_ALLOW_WRITE", true);
        let allow_destructive =
            !read_only && allow_write && parse_env_bool(env, "NAMECHEAP_ALLOW_DESTRUCTIVE", true);

        let mode_allows_paid = mode_raw == "full-paid" || mode_raw == "paid";
        let allow_purchase_flag = parse_env_bool(
            env,
            "NAMECHEAP_ALLOW_PURCHASE",
            parse_env_bool(env, "NAMECHEAP_ALLOW_PAID", mode_allows_paid),
        );
        let allow_purchase = !read_only && allow_write && allow_purchase_flag;

        let mode_allows_risky = mode_raw == "full" || mode_allows_paid;
        let allow_transfer = !read_only
            && allow_write
            && parse_env_bool(env, "NAMECHEAP_ALLOW_TRANSFER", mode_allows_paid);
        let allow_unlock = !read_only
            && allow_write
            && parse_env_bool(env, "NAMECHEAP_ALLOW_UNLOCK", mode_allows_risky);
        let allow_dns_write =
            !read_only && allow_write && parse_env_bool(env, "NAMECHEAP_ALLOW_DNS_WRITE", true);
        let allow_dns_replace = !read_only
            && allow_destructive
            && allow_dns_write
            && parse_env_bool(env, "NAMECHEAP_ALLOW_DNS_REPLACE", mode_allows_risky);
        let allow_ssl_revoke = !read_only
            && allow_destructive
            && parse_env_bool(env, "NAMECHEAP_ALLOW_SSL_REVOKE", mode_allows_risky);

        let disable_backups = parse_env_bool(env, "NAMECHEAP_DISABLE_BACKUPS", false);
        let backup_dir = if disable_backups {
            None
        } else if let Some(dir) = env
            .get("NAMECHEAP_BACKUP_DIR")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            Some(PathBuf::from(dir))
        } else {
            env.get("HOME")
                .map(|h| PathBuf::from(h).join(".local/share/namecheap-mcp/backups"))
        };

        let audit_log_path = env
            .get("NAMECHEAP_AUDIT_LOG")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        let max_purchase_usd = env
            .get("NAMECHEAP_MAX_PURCHASE_USD")
            .and_then(|s| s.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0);

        let mut enabled_features = parse_csv_list(env, "NAMECHEAP_ENABLED_FEATURES");
        enabled_features.extend(parse_csv_list(env, "NAMECHEAP_ENABLED_TOOLS"));
        let mut disabled_features = parse_csv_list(env, "NAMECHEAP_DISABLED_FEATURES");
        disabled_features.extend(parse_csv_list(env, "NAMECHEAP_DISABLED_TOOLS"));

        Self {
            mode: if read_only {
                "read-only".into()
            } else {
                mode_raw
            },
            read_only,
            allow_write,
            allow_destructive,
            allow_purchase,
            allow_transfer,
            allow_unlock,
            allow_dns_write,
            allow_dns_replace,
            allow_ssl_revoke,
            enabled_features,
            disabled_features,
            enabled_actions: parse_csv_list(env, "NAMECHEAP_ENABLED_ACTIONS"),
            disabled_actions: parse_csv_list(env, "NAMECHEAP_DISABLED_ACTIONS"),
            allowed_domains: parse_csv_list(env, "NAMECHEAP_ALLOWED_DOMAINS"),
            protected_domains: parse_csv_list(env, "NAMECHEAP_PROTECTED_DOMAINS"),
            max_purchase_usd,
            backup_dir,
            audit_log_path,
        }
    }

    pub fn is_action_exposed(&self, tool: &str, action: &str) -> bool {
        let Some(spec) = find_action_spec(tool, action) else {
            return false;
        };

        // Feature/tool allowlist & denylist
        if !self.enabled_features.is_empty()
            && !self
                .enabled_features
                .iter()
                .any(|f| f == spec.tool || f == spec.feature || f == "*")
        {
            return false;
        }
        if self
            .disabled_features
            .iter()
            .any(|f| f == spec.tool || f == spec.feature)
        {
            return false;
        }

        // Action allowlist & denylist
        if !self.enabled_actions.is_empty()
            && !self
                .enabled_actions
                .iter()
                .any(|p| matches_action_pattern(tool, action, p))
        {
            return false;
        }
        if self
            .disabled_actions
            .iter()
            .any(|p| matches_action_pattern(tool, action, p))
        {
            return false;
        }

        // Read-only / write / destructive gating
        match spec.access {
            AccessTier::Read => {}
            AccessTier::Write => {
                if self.read_only || !self.allow_write {
                    return false;
                }
            }
            AccessTier::Destructive => {
                if self.read_only || !self.allow_write || !self.allow_destructive {
                    return false;
                }
            }
        }

        // Paid vs Free separation
        if spec.cost == CostTier::Paid {
            let is_transfer = (tool == "transfers" && action == "create")
                || (tool == "billing" && action == "domain_transfer");
            if is_transfer {
                if !self.allow_transfer {
                    return false;
                }
            } else if !self.allow_purchase {
                return false;
            }
        }

        // Specific granular gates
        if tool == "dns" && spec.access != AccessTier::Read && !self.allow_dns_write {
            return false;
        }
        if tool == "dns" && action == "replace" && !self.allow_dns_replace {
            return false;
        }
        if tool == "security" && action == "ssl_revoke" && !self.allow_ssl_revoke {
            return false;
        }

        true
    }

    pub fn exposed_actions_for_tool(&self, tool: &str) -> Vec<&'static str> {
        ACTION_SPECS
            .iter()
            .filter(|s| s.tool == tool && self.is_action_exposed(s.tool, s.action))
            .map(|s| s.action)
            .collect()
    }

    pub fn tool_is_read_only(&self, tool: &str) -> bool {
        ACTION_SPECS
            .iter()
            .filter(|s| s.tool == tool && self.is_action_exposed(s.tool, s.action))
            .all(|s| s.access == AccessTier::Read)
    }

    pub fn tool_has_destructive(&self, tool: &str) -> bool {
        ACTION_SPECS
            .iter()
            .filter(|s| s.tool == tool && self.is_action_exposed(s.tool, s.action))
            .any(|s| s.access == AccessTier::Destructive || s.cost == CostTier::Paid)
    }

    pub fn check_action_allowed(&self, tool: &str, action: &str) -> Result<(), String> {
        let Some(spec) = find_action_spec(tool, action) else {
            return Ok(());
        };

        if !self.enabled_features.is_empty()
            && !self
                .enabled_features
                .iter()
                .any(|f| f == spec.tool || f == spec.feature || f == "*")
        {
            return Err(format!(
                "Action \"{tool}.{action}\" is disabled: feature \"{}\" is not in NAMECHEAP_ENABLED_FEATURES / NAMECHEAP_ENABLED_TOOLS.",
                spec.feature
            ));
        }
        if self
            .disabled_features
            .iter()
            .any(|f| f == spec.tool || f == spec.feature)
        {
            return Err(format!(
                "Action \"{tool}.{action}\" is disabled by NAMECHEAP_DISABLED_FEATURES / NAMECHEAP_DISABLED_TOOLS."
            ));
        }
        if !self.enabled_actions.is_empty()
            && !self
                .enabled_actions
                .iter()
                .any(|p| matches_action_pattern(tool, action, p))
        {
            return Err(format!(
                "Action \"{tool}.{action}\" is not in NAMECHEAP_ENABLED_ACTIONS."
            ));
        }
        if self
            .disabled_actions
            .iter()
            .any(|p| matches_action_pattern(tool, action, p))
        {
            return Err(format!(
                "Action \"{tool}.{action}\" is blocked by NAMECHEAP_DISABLED_ACTIONS."
            ));
        }
        if spec.access != AccessTier::Read && (self.read_only || !self.allow_write) {
            return Err(format!(
                "Action \"{tool}.{action}\" is blocked because server is in read-only mode (NAMECHEAP_READ_ONLY=1 or NAMECHEAP_MODE=read-only)."
            ));
        }
        if spec.access == AccessTier::Destructive && !self.allow_destructive {
            return Err(format!(
                "Action \"{tool}.{action}\" is blocked because NAMECHEAP_ALLOW_DESTRUCTIVE=0."
            ));
        }
        Ok(())
    }

    pub fn summary(&self) -> Value {
        json!({
            "mode": self.mode,
            "readOnly": self.read_only,
            "allowWrite": self.allow_write,
            "allowDestructive": self.allow_destructive,
            "allowPurchase": self.allow_purchase,
            "allowTransfer": self.allow_transfer,
            "allowUnlock": self.allow_unlock,
            "allowDnsWrite": self.allow_dns_write,
            "allowDnsReplace": self.allow_dns_replace,
            "allowSslRevoke": self.allow_ssl_revoke,
            "enabledFeatures": self.enabled_features,
            "disabledFeatures": self.disabled_features,
            "enabledActions": self.enabled_actions,
            "disabledActions": self.disabled_actions,
            "allowedDomains": self.allowed_domains,
            "protectedDomains": self.protected_domains,
            "maxPurchaseUsd": self.max_purchase_usd,
            "backupsEnabled": self.backup_dir.is_some(),
            "backupDir": self.backup_dir.as_ref().map(|p| p.display().to_string()),
            "auditLogEnabled": self.audit_log_path.is_some(),
            "auditLogPath": self.audit_log_path.as_ref().map(|p| p.display().to_string()),
            "exposedTools": {
                "domains": self.exposed_actions_for_tool("domains"),
                "dns": self.exposed_actions_for_tool("dns"),
                "security": self.exposed_actions_for_tool("security"),
                "transfers": self.exposed_actions_for_tool("transfers"),
                "account": self.exposed_actions_for_tool("account"),
                "billing": self.exposed_actions_for_tool("billing"),
            }
        })
    }

    pub fn check_domain_scope(&self, action: &str, domain: &str) -> Result<(), String> {
        if !self.allowed_domains.is_empty()
            && !self
                .allowed_domains
                .iter()
                .any(|p| matches_domain_pattern(domain, p))
        {
            return Err(format!(
                "Action \"{action}\" blocked for \"{domain}\": domain is not in NAMECHEAP_ALLOWED_DOMAINS."
            ));
        }
        if self
            .protected_domains
            .iter()
            .any(|p| matches_domain_pattern(domain, p))
        {
            return Err(format!(
                "Action \"{action}\" blocked for \"{domain}\": domain is protected by NAMECHEAP_PROTECTED_DOMAINS."
            ));
        }
        Ok(())
    }

    pub fn check_mutation(&self, action: &str, domain: Option<&str>) -> Result<(), String> {
        if self.read_only || !self.allow_write {
            return Err(format!(
                "Action \"{action}\" is blocked because read-only mode is enabled."
            ));
        }
        if let Some(d) = domain {
            self.check_domain_scope(action, d)?;
        }
        Ok(())
    }

    pub fn check_purchase(
        &self,
        action: &str,
        domain: Option<&str>,
        estimated_usd: Option<f64>,
    ) -> Result<(), String> {
        self.check_mutation(action, domain)?;
        if !self.allow_purchase {
            return Err(format!(
                "Action \"{action}\" is disabled for safety (costs money). Set NAMECHEAP_ALLOW_PURCHASE=1 (or NAMECHEAP_ALLOW_PAID=1) to enable paid actions."
            ));
        }
        if let (Some(cap), Some(cost)) = (self.max_purchase_usd, estimated_usd)
            && cost > cap
        {
            return Err(format!(
                "Action \"{action}\" blocked: estimated cost ${cost:.2} exceeds NAMECHEAP_MAX_PURCHASE_USD (${cap:.2})."
            ));
        }
        Ok(())
    }

    pub fn check_transfer(&self, domain: &str, estimated_usd: Option<f64>) -> Result<(), String> {
        self.check_mutation("transfers.create", Some(domain))?;
        if !self.allow_transfer {
            return Err(
                "Action \"transfers.create\" is disabled for safety (costs money). Set NAMECHEAP_ALLOW_TRANSFER=1 to enable domain transfers."
                    .to_string(),
            );
        }
        if let (Some(cap), Some(cost)) = (self.max_purchase_usd, estimated_usd)
            && cost > cap
        {
            return Err(format!(
                "Action \"transfers.create\" blocked: estimated cost ${cost:.2} exceeds NAMECHEAP_MAX_PURCHASE_USD (${cap:.2})."
            ));
        }
        Ok(())
    }

    pub fn check_unlock(&self, domain: &str) -> Result<(), String> {
        self.check_mutation("domains.set_lock(unlock)", Some(domain))?;
        if !self.allow_unlock {
            return Err(
                "Unlocking registrar lock is disabled for safety. Set NAMECHEAP_ALLOW_UNLOCK=1 to allow unlocking domains."
                    .to_string(),
            );
        }
        Ok(())
    }

    pub fn check_dns_write(
        &self,
        action: &str,
        domain: &str,
        is_replace: bool,
    ) -> Result<(), String> {
        self.check_mutation(action, Some(domain))?;
        if !self.allow_dns_write {
            return Err(format!(
                "Action \"{action}\" is disabled because NAMECHEAP_ALLOW_DNS_WRITE=0."
            ));
        }
        if is_replace && !self.allow_dns_replace {
            return Err(format!(
                "Action \"{action}\" is disabled for safety (full-zone replacement can wipe records). Use `dns.set`/`dns.delete` for safe merge-writes, or set NAMECHEAP_ALLOW_DNS_REPLACE=1."
            ));
        }
        Ok(())
    }

    pub fn check_ssl_revoke(&self) -> Result<(), String> {
        self.check_mutation("security.ssl_revoke", None)?;
        if !self.allow_ssl_revoke {
            return Err(
                "Action \"security.ssl_revoke\" is disabled for safety. Set NAMECHEAP_ALLOW_SSL_REVOKE=1 to allow revoking SSL certificates."
                    .to_string(),
            );
        }
        Ok(())
    }

    pub fn write_audit(
        &self,
        tool: &str,
        action: &str,
        domain: Option<&str>,
        dry_run: bool,
        ok: bool,
        error: Option<&str>,
    ) {
        #[cfg(not(feature = "native"))]
        {
            let _ = (tool, action, domain, dry_run, ok, error);
            return;
        }
        #[cfg(feature = "native")]
        {
            let Some(ref path) = self.audit_log_path else {
                return;
            };
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let entry = json!({
                "timestampUnix": unix_timestamp(),
                "tool": tool,
                "action": action,
                "domain": domain,
                "dryRun": dry_run,
                "ok": ok,
                "error": error,
            });
            if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
                let _ = writeln!(file, "{entry}");
            }
        }
    }

    pub fn backup_dns_zone(
        &self,
        domain: &str,
        email_type: Option<&str>,
        records: &[DnsRecord],
    ) -> Result<Option<String>, String> {
        #[cfg(not(feature = "native"))]
        {
            let _ = (domain, email_type, records);
            return Ok(None);
        }
        #[cfg(feature = "native")]
        {
            let Some(ref dir) = self.backup_dir else {
                return Ok(None);
            };
            fs::create_dir_all(dir)
                .map_err(|e| format!("Failed to create DNS backup dir {}: {e}", dir.display()))?;
            let ts = unix_timestamp();
            let safe_domain: String = domain
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
                .collect();
            let id = format!("{safe_domain}-{ts}");
            let mut path = dir.join(format!("{id}.json"));
            let mut suffix = 1u32;
            while path.exists() {
                path = dir.join(format!("{id}-{suffix}.json"));
                suffix += 1;
            }
            let final_id = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(&id)
                .to_string();
            let backup = DnsZoneBackup {
                id: final_id,
                timestamp_unix: ts,
                domain: domain.to_string(),
                email_type: email_type.map(|s| s.to_string()),
                records: records.to_vec(),
            };
            let content = serde_json::to_string_pretty(&backup)
                .map_err(|e| format!("Failed to serialize DNS backup: {e}"))?;
            fs::write(&path, content)
                .map_err(|e| format!("Failed to write DNS backup {}: {e}", path.display()))?;
            Ok(Some(path.display().to_string()))
        }
    }

    pub fn list_dns_backups(&self, domain_filter: Option<&str>) -> Result<Vec<Value>, String> {
        #[cfg(not(feature = "native"))]
        {
            let _ = domain_filter;
            return Ok(Vec::new());
        }
        #[cfg(feature = "native")]
        {
            let Some(ref dir) = self.backup_dir else {
                return Ok(Vec::new());
            };
            if !dir.exists() {
                return Ok(Vec::new());
            }
            let mut entries: Vec<(u64, Value)> = Vec::new();
            let read_dir = fs::read_dir(dir)
                .map_err(|e| format!("Failed to read backup dir {}: {e}", dir.display()))?;
            for entry in read_dir.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let Ok(raw) = fs::read_to_string(&path) else {
                    continue;
                };
                let Ok(b) = serde_json::from_str::<DnsZoneBackup>(&raw) else {
                    continue;
                };
                if let Some(filter) = domain_filter
                    && !b.domain.eq_ignore_ascii_case(filter)
                {
                    continue;
                }
                entries.push((
                    b.timestamp_unix,
                    json!({
                        "id": b.id,
                        "timestampUnix": b.timestamp_unix,
                        "domain": b.domain,
                        "emailType": b.email_type,
                        "recordCount": b.records.len(),
                        "path": path.display().to_string(),
                    }),
                ));
            }
            entries.sort_by_key(|b| std::cmp::Reverse(b.0));
            Ok(entries.into_iter().map(|(_, v)| v).collect())
        }
    }

    pub fn load_dns_backup(&self, backup_ref: &str) -> Result<DnsZoneBackup, String> {
        #[cfg(not(feature = "native"))]
        {
            let _ = backup_ref;
            return Err(
                "Local DNS backups are not supported in stateless Cloudflare Workers.".to_string(),
            );
        }
        #[cfg(feature = "native")]
        {
            let Some(ref dir) = self.backup_dir else {
                return Err("DNS backups are disabled; cannot load backup.".to_string());
            };
            let trimmed = backup_ref.trim();
            if trimmed.is_empty() || trimmed.contains('\0') {
                return Err("Invalid DNS backup reference.".to_string());
            }
            let ref_path = Path::new(trimmed);
            if ref_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(format!(
                    "Invalid DNS backup reference \"{backup_ref}\": path traversal is not allowed."
                ));
            }

            let canonical_dir = fs::canonicalize(dir)
                .map_err(|_| format!("DNS backup \"{backup_ref}\" not found."))?;

            let candidate = if ref_path.is_absolute() {
                ref_path.to_path_buf()
            } else {
                if trimmed.contains('\\') {
                    return Err(format!(
                        "Invalid DNS backup reference \"{backup_ref}\": path separators are not allowed."
                    ));
                }
                let mut comps = ref_path.components();
                match (comps.next(), comps.next()) {
                    (Some(std::path::Component::Normal(_)), None) => {}
                    _ => {
                        return Err(format!(
                            "Invalid DNS backup reference \"{backup_ref}\": must be a backup ID inside the backup directory."
                        ));
                    }
                }
                if trimmed.ends_with(".json") {
                    canonical_dir.join(trimmed)
                } else {
                    canonical_dir.join(format!("{trimmed}.json"))
                }
            };

            let canonical_path = match fs::canonicalize(&candidate) {
                Ok(p) => p,
                Err(_) => {
                    if ref_path.is_absolute()
                        && !ref_path.starts_with(dir)
                        && !ref_path.starts_with(&canonical_dir)
                    {
                        return Err(format!(
                            "DNS backup path \"{backup_ref}\" is outside the configured backup directory."
                        ));
                    }
                    return Err(format!("DNS backup \"{backup_ref}\" not found."));
                }
            };

            if !canonical_path.starts_with(&canonical_dir) {
                return Err(format!(
                    "DNS backup \"{backup_ref}\" resolves outside the configured backup directory."
                ));
            }
            if canonical_path.extension().and_then(|e| e.to_str()) != Some("json")
                || !canonical_path.is_file()
            {
                return Err(format!(
                    "Invalid DNS backup \"{backup_ref}\": must reference a JSON backup file inside the backup directory."
                ));
            }

            let raw = fs::read_to_string(&canonical_path).map_err(|e| {
                format!(
                    "Failed to read DNS backup {}: {e}",
                    canonical_path.display()
                )
            })?;
            serde_json::from_str::<DnsZoneBackup>(&raw).map_err(|e| {
                format!(
                    "Failed to parse DNS backup {}: {e}",
                    canonical_path.display()
                )
            })
        }
    }
}

pub fn is_protected_dns_record(rec: &DnsRecord) -> Option<&'static str> {
    let name = rec.name.trim().to_ascii_lowercase();
    let rtype = rec.record_type.trim().to_ascii_uppercase();
    let addr = rec.address.trim().to_ascii_lowercase();

    if name == "@" && rtype == "MX" {
        return Some("root MX mail routing record");
    }
    if name == "@" && rtype == "NS" {
        return Some("root NS delegation record");
    }
    if name == "@" && rtype == "TXT" && addr.starts_with("v=spf1") {
        return Some("root SPF email authentication record");
    }
    if (name == "_dmarc" || name.starts_with("_dmarc.")) && rtype == "TXT" {
        return Some("DMARC email authentication record");
    }
    if name.contains("_domainkey") && (rtype == "TXT" || rtype == "CNAME") {
        return Some("DKIM email signing record");
    }
    if name == "@" && rtype == "CAA" {
        return Some("CAA certificate issuance policy record");
    }
    None
}

fn record_key(rec: &DnsRecord) -> (String, String, String, Option<u32>) {
    (
        rec.name.to_ascii_lowercase(),
        rec.record_type.to_ascii_uppercase(),
        rec.address.clone(),
        rec.mx_pref,
    )
}

pub fn find_protected_record_impacts(existing: &[DnsRecord], next: &[DnsRecord]) -> Vec<Value> {
    let mut impacts = Vec::new();
    for old in existing {
        let Some(reason) = is_protected_dns_record(old) else {
            continue;
        };
        let still_present = next.iter().any(|n| record_key(n) == record_key(old));
        if !still_present {
            impacts.push(json!({
                "reason": reason,
                "record": old,
            }));
        }
    }
    impacts
}

pub fn diff_dns_records(existing: &[DnsRecord], next: &[DnsRecord]) -> Value {
    let added: Vec<&DnsRecord> = next
        .iter()
        .filter(|n| {
            !existing
                .iter()
                .any(|e| record_key(e) == record_key(n) && e.ttl == n.ttl)
        })
        .collect();
    let removed: Vec<&DnsRecord> = existing
        .iter()
        .filter(|e| {
            !next
                .iter()
                .any(|n| record_key(n) == record_key(e) && n.ttl == e.ttl)
        })
        .collect();
    json!({
        "beforeCount": existing.len(),
        "afterCount": next.len(),
        "addedOrModified": added,
        "removedOrReplaced": removed,
    })
}

pub fn audit_dns_security(domain: &str, records: &[DnsRecord]) -> Value {
    let mut checks: Vec<Value> = Vec::new();
    let mut recommendations: Vec<String> = Vec::new();
    let mut score: i32 = 100;

    // 1. SPF check
    let spf_records: Vec<&DnsRecord> = records
        .iter()
        .filter(|r| {
            r.name.trim() == "@"
                && r.record_type.eq_ignore_ascii_case("TXT")
                && r.address.trim().to_ascii_lowercase().starts_with("v=spf1")
        })
        .collect();

    if spf_records.is_empty() {
        score -= 20;
        checks.push(json!({
            "check": "SPF",
            "status": "missing",
            "severity": "medium",
            "detail": "No root TXT record starting with `v=spf1` found."
        }));
        recommendations.push(
            "Add an SPF record (`dns.apply_security_preset` with preset `spf` or `parked_email`)."
                .into(),
        );
    } else if spf_records.len() > 1 {
        score -= 25;
        checks.push(json!({
            "check": "SPF",
            "status": "fail",
            "severity": "high",
            "detail": format!("Found {} SPF records at `@`; RFC 7208 forbids multiple SPF records (causes PermError).", spf_records.len()),
            "records": spf_records,
        }));
        recommendations
            .push("Consolidate multiple SPF TXT records into a single `v=spf1 ...` record.".into());
    } else {
        let spf = spf_records[0].address.trim();
        let lower = spf.to_ascii_lowercase();
        if lower.contains("+all") {
            score -= 30;
            checks.push(json!({
                "check": "SPF",
                "status": "fail",
                "severity": "critical",
                "detail": "SPF uses `+all`, allowing any server on the internet to spoof email from this domain.",
                "record": spf,
            }));
            recommendations.push(
                "Replace `+all` with `~all` or `-all` in your SPF record immediately.".into(),
            );
        } else if lower.contains("?all") {
            score -= 10;
            checks.push(json!({
                "check": "SPF",
                "status": "warn",
                "severity": "low",
                "detail": "SPF uses neutral `?all`; prefer `~all` (softfail) or `-all` (hardfail).",
                "record": spf,
            }));
        } else {
            checks.push(json!({
                "check": "SPF",
                "status": "pass",
                "severity": "ok",
                "detail": "Valid single SPF record configured.",
                "record": spf,
            }));
        }
    }

    // 2. DMARC check
    let dmarc_records: Vec<&DnsRecord> = records
        .iter()
        .filter(|r| {
            r.name.trim().eq_ignore_ascii_case("_dmarc")
                && r.record_type.eq_ignore_ascii_case("TXT")
                && r.address
                    .trim()
                    .to_ascii_lowercase()
                    .starts_with("v=dmarc1")
        })
        .collect();

    if dmarc_records.is_empty() {
        score -= 20;
        checks.push(json!({
            "check": "DMARC",
            "status": "missing",
            "severity": "medium",
            "detail": "No `_dmarc` TXT record found."
        }));
        recommendations
            .push("Add a DMARC record (`dns.apply_security_preset` with preset `dmarc`).".into());
    } else if dmarc_records.len() > 1 {
        score -= 15;
        checks.push(json!({
            "check": "DMARC",
            "status": "fail",
            "severity": "high",
            "detail": format!("Found {} `_dmarc` TXT records; only one should exist.", dmarc_records.len()),
        }));
    } else {
        let dmarc = dmarc_records[0].address.trim();
        let lower = dmarc.to_ascii_lowercase();
        let has_rua = lower.contains("rua=");
        if lower.contains("p=none") {
            score -= 10;
            checks.push(json!({
                "check": "DMARC",
                "status": "warn",
                "severity": "low",
                "detail": "DMARC is in monitor-only mode (`p=none`); consider upgrading to `p=quarantine` or `p=reject`.",
                "hasRua": has_rua,
                "record": dmarc,
            }));
        } else if lower.contains("p=quarantine") || lower.contains("p=reject") {
            checks.push(json!({
                "check": "DMARC",
                "status": "pass",
                "severity": "ok",
                "detail": "Enforcing DMARC policy configured.",
                "hasRua": has_rua,
                "record": dmarc,
            }));
        } else {
            score -= 10;
            checks.push(json!({
                "check": "DMARC",
                "status": "warn",
                "severity": "medium",
                "detail": "DMARC record missing clear `p=` policy tag.",
                "record": dmarc,
            }));
        }
    }

    // 3. DKIM check
    let dkim_records: Vec<&DnsRecord> = records
        .iter()
        .filter(|r| {
            r.name.to_ascii_lowercase().contains("_domainkey")
                && (r.record_type.eq_ignore_ascii_case("TXT")
                    || r.record_type.eq_ignore_ascii_case("CNAME"))
        })
        .collect();

    if dkim_records.is_empty() {
        checks.push(json!({
            "check": "DKIM",
            "status": "info",
            "severity": "info",
            "detail": "No `*_domainkey` DKIM records found in zone (ignore if domain does not send email)."
        }));
    } else {
        checks.push(json!({
            "check": "DKIM",
            "status": "pass",
            "severity": "ok",
            "detail": format!("Found {} DKIM selector record(s).", dkim_records.len()),
        }));
    }

    // 4. CAA check
    let caa_records: Vec<&DnsRecord> = records
        .iter()
        .filter(|r| r.record_type.eq_ignore_ascii_case("CAA"))
        .collect();

    if caa_records.is_empty() {
        score -= 10;
        checks.push(json!({
            "check": "CAA",
            "status": "missing",
            "severity": "low",
            "detail": "No CAA records found; any Certificate Authority can issue TLS certificates for this domain."
        }));
        recommendations.push("Add a CAA record (`dns.apply_security_preset` with preset `caa`, e.g. `letsencrypt.org`).".into());
    } else {
        checks.push(json!({
            "check": "CAA",
            "status": "pass",
            "severity": "ok",
            "detail": format!("Found {} CAA record(s) restricting certificate issuance.", caa_records.len()),
            "records": caa_records,
        }));
    }

    // 5. MTA-STS check
    let mta_sts = records.iter().any(|r| {
        r.name.trim().eq_ignore_ascii_case("_mta-sts")
            && r.record_type.eq_ignore_ascii_case("TXT")
            && r.address.trim().to_ascii_lowercase().starts_with("v=stsv1")
    });
    checks.push(json!({
        "check": "MTA-STS",
        "status": if mta_sts { "pass" } else { "info" },
        "severity": if mta_sts { "ok" } else { "info" },
        "detail": if mta_sts { "MTA-STS TXT record present." } else { "No `_mta-sts` TXT record present (optional TLS enforcement for inbound SMTP)." }
    }));

    // 6. Apex CNAME warning
    if records
        .iter()
        .any(|r| r.name.trim() == "@" && r.record_type.eq_ignore_ascii_case("CNAME"))
    {
        score -= 10;
        checks.push(json!({
            "check": "ApexCNAME",
            "status": "warn",
            "severity": "medium",
            "detail": "CNAME record found at zone apex (`@`), which conflicts with NS/MX/TXT records; Namecheap ALIAS is safer."
        }));
    }

    let score = score.clamp(0, 100);
    let grade = match score {
        90..=100 => "A",
        80..=89 => "B",
        70..=79 => "C",
        60..=69 => "D",
        _ => "F",
    };

    json!({
        "domain": domain,
        "score": score,
        "grade": grade,
        "recordCount": records.len(),
        "checks": checks,
        "recommendations": recommendations,
    })
}

pub fn build_security_preset_records(
    domain: &str,
    preset: &str,
    args: &Value,
) -> Result<Vec<Value>, String> {
    match preset {
        "caa" => {
            let ca = args
                .get("ca")
                .and_then(|v| v.as_str())
                .unwrap_or("letsencrypt.org");
            let mut recs = vec![json!({
                "name": "@",
                "type": "CAA",
                "address": format!("0 issue \"{ca}\""),
                "ttl": 1800,
                "append": true
            })];
            if let Some(wild) = args.get("issuewild").and_then(|v| v.as_str()) {
                recs.push(json!({
                    "name": "@",
                    "type": "CAA",
                    "address": format!("0 issuewild \"{wild}\""),
                    "ttl": 1800,
                    "append": true
                }));
            }
            if let Some(iodef) = args.get("iodef").and_then(|v| v.as_str()) {
                recs.push(json!({
                    "name": "@",
                    "type": "CAA",
                    "address": format!("0 iodef \"{iodef}\""),
                    "ttl": 1800,
                    "append": true
                }));
            }
            Ok(recs)
        }
        "spf" => {
            let includes: Vec<String> = args
                .get("includes")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| format!("include:{s}")))
                        .collect()
                })
                .unwrap_or_default();
            let qualifier = args
                .get("qualifier")
                .and_then(|v| v.as_str())
                .unwrap_or("~all");
            let value = if includes.is_empty() {
                format!("v=spf1 {qualifier}")
            } else {
                format!("v=spf1 {} {qualifier}", includes.join(" "))
            };
            Ok(vec![json!({
                "name": "@",
                "type": "TXT",
                "address": value,
                "ttl": 1800,
                "append": true
            })])
        }
        "dmarc" => {
            let policy = args
                .get("policy")
                .and_then(|v| v.as_str())
                .unwrap_or("quarantine");
            let pct = args.get("pct").and_then(|v| v.as_u64()).unwrap_or(100);
            let mut parts = vec![
                "v=DMARC1".to_string(),
                format!("p={policy}"),
                format!("pct={pct}"),
            ];
            if let Some(rua) = args.get("rua").and_then(|v| v.as_str()) {
                let rua_val = if rua.starts_with("mailto:") {
                    rua.to_string()
                } else {
                    format!("mailto:{rua}")
                };
                parts.push(format!("rua={rua_val}"));
            } else {
                parts.push(format!("rua=mailto:dmarc@{domain}"));
            }
            if let Some(ruf) = args.get("ruf").and_then(|v| v.as_str()) {
                let ruf_val = if ruf.starts_with("mailto:") {
                    ruf.to_string()
                } else {
                    format!("mailto:{ruf}")
                };
                parts.push(format!("ruf={ruf_val}"));
            }
            Ok(vec![json!({
                "name": "_dmarc",
                "type": "TXT",
                "address": format!("{};", parts.join("; ")),
                "ttl": 1800
            })])
        }
        "parked_email" => Ok(vec![
            json!({
                "name": "@",
                "type": "TXT",
                "address": "v=spf1 -all",
                "ttl": 1800,
                "append": true
            }),
            json!({
                "name": "_dmarc",
                "type": "TXT",
                "address": "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s;",
                "ttl": 1800
            }),
        ]),
        other => Err(format!(
            "Unknown security preset \"{other}\". Valid presets: caa, spf, dmarc, parked_email."
        )),
    }
}

#[cfg(all(test, feature = "native"))]
mod tests {
    use super::*;

    fn temp_test_dir(label: &str) -> PathBuf {
        let unique = format!(
            "namecheap-mcp-sec-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let dir = std::env::temp_dir().join(unique);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn load_dns_backup_allows_valid_id_and_path_inside_backup_dir_and_rejects_traversal() {
        let root = temp_test_dir("backup-confinement");
        let backup_dir = root.join("backups");
        fs::create_dir_all(&backup_dir).unwrap();

        let outside_file = root.join("outside.json");
        let sample = DnsZoneBackup {
            id: "outside".to_string(),
            timestamp_unix: 1,
            domain: "evil.example".to_string(),
            email_type: None,
            records: vec![],
        };
        fs::write(&outside_file, serde_json::to_string(&sample).unwrap()).unwrap();

        let mut env = HashMap::new();
        env.insert(
            "NAMECHEAP_BACKUP_DIR".into(),
            backup_dir.display().to_string(),
        );
        let policy = SecurityPolicy::from_env_map(&env);

        let saved_path = policy
            .backup_dns_zone("example.com", Some("NONE"), &[])
            .unwrap()
            .expect("backup path");
        let saved_id = Path::new(&saved_path)
            .file_stem()
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        // Valid loads: by ID, by filename, and by absolute path inside backup_dir
        assert_eq!(
            policy.load_dns_backup(&saved_id).unwrap().domain,
            "example.com"
        );
        assert_eq!(
            policy
                .load_dns_backup(&format!("{saved_id}.json"))
                .unwrap()
                .domain,
            "example.com"
        );
        assert_eq!(
            policy.load_dns_backup(&saved_path).unwrap().domain,
            "example.com"
        );

        // Reject path traversal
        assert!(policy.load_dns_backup("../outside.json").is_err());
        assert!(policy.load_dns_backup("../outside").is_err());
        assert!(policy.load_dns_backup("sub/../../outside.json").is_err());

        // Reject absolute path outside backup_dir
        assert!(
            policy
                .load_dns_backup(&outside_file.display().to_string())
                .is_err()
        );

        // Reject symlink escaping backup_dir
        #[cfg(unix)]
        {
            let link_path = backup_dir.join("escape.json");
            std::os::unix::fs::symlink(&outside_file, &link_path).unwrap();
            assert!(policy.load_dns_backup("escape").is_err());
            assert!(policy.load_dns_backup("escape.json").is_err());
            assert!(
                policy
                    .load_dns_backup(&link_path.display().to_string())
                    .is_err()
            );
        }

        // Reject loading when backups are disabled
        let mut disabled_env = HashMap::new();
        disabled_env.insert("NAMECHEAP_DISABLE_BACKUPS".into(), "1".into());
        let disabled_policy = SecurityPolicy::from_env_map(&disabled_env);
        assert!(disabled_policy.load_dns_backup(&saved_path).is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
