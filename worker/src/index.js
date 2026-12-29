const SERVER_NAME = "namecheap-domain-tools-mcp";
const SERVER_VERSION = "0.1.0";
const PROTOCOL_VERSIONS = ["2024-11-05", "2025-03-26", "2025-06-18"];
const DEFAULT_PROTOCOL_VERSION = "2025-06-18";
const MAX_BODY_BYTES = 1024 * 1024;
const SANDBOX_ENDPOINT = "https://api.sandbox.namecheap.com/xml.response";
const PRODUCTION_ENDPOINT = "https://api.namecheap.com/xml.response";

const MULTI_PART_TLDS = new Set([
  "co.uk", "org.uk", "me.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk",
  "com.au", "net.au", "org.au", "id.au", "asn.au",
  "co.nz", "net.nz", "org.nz",
  "co.jp", "ne.jp", "or.jp", "ac.jp",
  "co.kr", "ne.kr", "or.kr",
  "com.br", "net.br", "org.br",
  "com.mx", "org.mx",
  "com.cn", "net.cn", "org.cn",
  "co.in", "net.in", "org.in",
  "co.za", "co.il", "com.sg", "com.tw", "com.hk", "co.id", "com.tr", "com.ar", "com.co",
]);

const CONTACT_ROLES = ["Registrant", "Tech", "Admin", "AuxBilling"];
const CONTACT_FIELDS = [
  "OrganizationName", "JobTitle", "FirstName", "LastName",
  "Address1", "Address2", "City", "StateProvince", "StateProvinceChoice",
  "PostalCode", "Country", "Phone", "PhoneExt", "Fax", "EmailAddress",
];

// ---------------------------------------------------------------------------
// Utility & Security Helpers
// ---------------------------------------------------------------------------

function constantTimeEq(a, b) {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) {
    diff |= ab[i] ^ bb[i];
  }
  return diff === 0;
}

function isAuthorized(request, env) {
  const expected = typeof env?.MCP_TOKEN === "string" ? env.MCP_TOKEN.trim() : "";
  if (!expected) return true;
  const auth = request.headers.get("authorization") || "";
  const match = auth.match(/^\s*Bearer\s+(.+?)\s*$/i);
  if (!match) return false;
  return constantTimeEq(match[1], expected);
}

function jsonResponse(status, body, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}

function parseEnvBool(env, key, defaultVal) {
  const raw = env?.[key];
  if (typeof raw !== "string") return defaultVal;
  const v = raw.trim().toLowerCase();
  if (v === "1" || v === "true" || v === "yes") return true;
  if (v === "0" || v === "false" || v === "no") return false;
  return defaultVal;
}

function parseCsvList(env, key) {
  const raw = env?.[key];
  if (typeof raw !== "string" || !raw.trim()) return [];
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function matchesDomainPattern(domain, pattern) {
  const d = String(domain || "").trim().replace(/\.$/, "").toLowerCase();
  const p = String(pattern || "").trim().replace(/\.$/, "").toLowerCase();
  if (!p) return false;
  if (p === "*") return true;
  if (p.startsWith("*.")) {
    const suffix = p.slice(2);
    return d === suffix || d.endsWith(`.${suffix}`);
  }
  return d === p;
}

function matchesActionPattern(tool, action, pattern) {
  const p = String(pattern || "").trim();
  if (!p) return false;
  if (p === "*") return true;
  const full = `${tool}.${action}`;
  if (p.endsWith(".*")) {
    return tool === p.slice(0, -2);
  }
  return p === full || p === action;
}

function isValidIpv4(ip) {
  const parts = String(ip || "").trim().split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

export function splitDomain(domain) {
  const clean = String(domain || "").trim().toLowerCase().replace(/\.$/, "");
  const parts = clean.split(".").filter(Boolean);
  if (parts.length < 2) {
    throw new Error(`Invalid domain "${domain}": expected at least SLD and TLD`);
  }
  if (parts.length >= 3) {
    const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
    if (MULTI_PART_TLDS.has(lastTwo)) {
      return {
        domain: parts.join("."),
        sld: parts.slice(0, -2).join("."),
        tld: lastTwo,
      };
    }
  }
  return {
    domain: parts.join("."),
    sld: parts.slice(0, -1).join("."),
    tld: parts[parts.length - 1],
  };
}

// ---------------------------------------------------------------------------
// Lightweight Pure-JS XML Parser (no dependencies, CF Worker compatible)
// ---------------------------------------------------------------------------

function unescapeXml(str) {
  return String(str).replace(/&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos);/g, (_, ent) => {
    if (ent === "amp") return "&";
    if (ent === "lt") return "<";
    if (ent === "gt") return ">";
    if (ent === "quot") return '"';
    if (ent === "apos") return "'";
    if (ent.startsWith("#x")) return String.fromCodePoint(parseInt(ent.slice(2), 16));
    if (ent.startsWith("#")) return String.fromCodePoint(parseInt(ent.slice(1), 10));
    return `&${ent};`;
  });
}

function parseAttributes(raw) {
  const attrs = {};
  const re = /([A-Za-z_][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m;
  while ((m = re.exec(raw)) !== null) {
    attrs[m[1]] = unescapeXml(m[2] ?? m[3] ?? "");
  }
  return attrs;
}

export function parseXml(xmlText) {
  if (typeof xmlText !== "string" || !xmlText.trim()) {
    throw new Error("Empty XML response");
  }
  const root = { tag: "#root", attrs: {}, children: [], text: "" };
  const stack = [root];
  const tokenRe = /<!\[CDATA\[([\s\S]*?)\]\]>|<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<(\/?)([A-Za-z_][\w:.-]*)((?:\s+[A-Za-z_][\w:.-]*\s*=\s*(?:"[^"]*"|'[^']*'))*\s*)(\/?)>|([^<]+)/g;

  let m;
  while ((m = tokenRe.exec(xmlText)) !== null) {
    const top = stack[stack.length - 1];
    if (m[1] !== undefined) {
      top.text += m[1];
    } else if (m[7] !== undefined) {
      top.text += unescapeXml(m[7]);
    } else if (m[3] !== undefined) {
      const isClose = m[2] === "/";
      const tagName = m[3].includes(":") ? m[3].split(":").pop() : m[3];
      const attrStr = m[4] || "";
      const selfClosing = m[5] === "/";
      if (isClose) {
        if (stack.length > 1 && stack[stack.length - 1].tag.toLowerCase() === tagName.toLowerCase()) {
          stack.pop();
        } else {
          // Search up stack for matching tag
          for (let i = stack.length - 1; i >= 1; i--) {
            if (stack[i].tag.toLowerCase() === tagName.toLowerCase()) {
              stack.length = i;
              break;
            }
          }
        }
      } else {
        const node = {
          tag: tagName,
          attrs: parseAttributes(attrStr),
          children: [],
          text: "",
        };
        top.children.push(node);
        if (!selfClosing) {
          stack.push(node);
        }
      }
    }
  }

  if (root.children.length === 0) {
    throw new Error("XML response contained no root element");
  }
  return root.children[0];
}

function getAttr(node, name) {
  if (!node?.attrs) return undefined;
  if (Object.prototype.hasOwnProperty.call(node.attrs, name)) {
    return node.attrs[name];
  }
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(node.attrs)) {
    if (k.toLowerCase() === lower) return v;
  }
  return undefined;
}

function parseBool(val) {
  if (val === undefined || val === null) return false;
  const s = String(val).trim().toLowerCase();
  return s === "true" || s === "1" || s === "yes";
}

function findChild(node, name) {
  if (!node?.children) return null;
  const lower = name.toLowerCase();
  return node.children.find((c) => c.tag.toLowerCase() === lower) || null;
}

function findChildren(node, name) {
  if (!node?.children) return [];
  const lower = name.toLowerCase();
  return node.children.filter((c) => c.tag.toLowerCase() === lower);
}

function findDescendants(node, name) {
  const out = [];
  const lower = name.toLowerCase();
  function walk(n) {
    for (const c of n.children || []) {
      if (c.tag.toLowerCase() === lower) out.push(c);
      walk(c);
    }
  }
  walk(node);
  return out;
}

function nodeToJson(node) {
  const attrs = node.attrs || {};
  const children = node.children || [];
  const trimmedText = (node.text || "").trim();

  if (Object.keys(attrs).length === 0 && children.length === 0) {
    return trimmedText;
  }

  const obj = { ...attrs };
  if (trimmedText) {
    obj._text = trimmedText;
  }

  const grouped = new Map();
  for (const c of children) {
    const val = nodeToJson(c);
    if (!grouped.has(c.tag)) {
      grouped.set(c.tag, []);
    }
    grouped.get(c.tag).push(val);
  }
  for (const [tag, list] of grouped.entries()) {
    obj[tag] = list.length === 1 ? list[0] : list;
  }
  return obj;
}

// ---------------------------------------------------------------------------
// Security Policy
// ---------------------------------------------------------------------------

const ACTION_SPECS = [
  // domains
  { tool: "domains", action: "list", feature: "domains", access: "read", cost: "free" },
  { tool: "domains", action: "check", feature: "domains", access: "read", cost: "free" },
  { tool: "domains", action: "get_info", feature: "domains", access: "read", cost: "free" },
  { tool: "domains", action: "get_tld_list", feature: "domains", access: "read", cost: "free" },
  { tool: "domains", action: "get_nameservers", feature: "domains", access: "read", cost: "free" },
  { tool: "domains", action: "get_registrar_lock", feature: "domains", access: "read", cost: "free" },
  { tool: "domains", action: "get_contacts", feature: "domains", access: "read", cost: "free" },
  { tool: "domains", action: "set_nameservers", feature: "domains", access: "write", cost: "free" },
  { tool: "domains", action: "set_lock", feature: "domains", access: "write", cost: "free" },
  { tool: "domains", action: "set_contacts", feature: "domains", access: "write", cost: "free" },
  { tool: "domains", action: "ns_get", feature: "glue_ns", access: "read", cost: "free" },
  { tool: "domains", action: "ns_create", feature: "glue_ns", access: "write", cost: "free" },
  { tool: "domains", action: "ns_update", feature: "glue_ns", access: "write", cost: "free" },
  { tool: "domains", action: "ns_delete", feature: "glue_ns", access: "destructive", cost: "free" },
  { tool: "domains", action: "register", feature: "domains", access: "write", cost: "paid" },
  { tool: "domains", action: "renew", feature: "domains", access: "write", cost: "paid" },
  { tool: "domains", action: "reactivate", feature: "domains", access: "write", cost: "paid" },
  // dns
  { tool: "dns", action: "get", feature: "dns", access: "read", cost: "free" },
  { tool: "dns", action: "set", feature: "dns", access: "write", cost: "free" },
  { tool: "dns", action: "replace", feature: "dns", access: "destructive", cost: "free" },
  { tool: "dns", action: "delete", feature: "dns", access: "destructive", cost: "free" },
  { tool: "dns", action: "get_email_forwarding", feature: "email_forwarding", access: "read", cost: "free" },
  { tool: "dns", action: "set_email_forwarding", feature: "email_forwarding", access: "write", cost: "free" },
  { tool: "dns", action: "security_audit", feature: "security_audit", access: "read", cost: "free" },
  { tool: "dns", action: "apply_security_preset", feature: "security_preset", access: "write", cost: "free" },
  // security
  { tool: "security", action: "whoisguard_list", feature: "whoisguard", access: "read", cost: "free" },
  { tool: "security", action: "whoisguard_enable", feature: "whoisguard", access: "write", cost: "free" },
  { tool: "security", action: "whoisguard_disable", feature: "whoisguard", access: "destructive", cost: "free" },
  { tool: "security", action: "whoisguard_allot", feature: "whoisguard", access: "write", cost: "free" },
  { tool: "security", action: "whoisguard_unallot", feature: "whoisguard", access: "destructive", cost: "free" },
  { tool: "security", action: "whoisguard_change_email", feature: "whoisguard", access: "write", cost: "free" },
  { tool: "security", action: "ssl_list", feature: "ssl", access: "read", cost: "free" },
  { tool: "security", action: "ssl_get_info", feature: "ssl", access: "read", cost: "free" },
  { tool: "security", action: "ssl_parse_csr", feature: "ssl", access: "read", cost: "free" },
  { tool: "security", action: "ssl_approver_emails", feature: "ssl", access: "read", cost: "free" },
  { tool: "security", action: "ssl_resend_approver_email", feature: "ssl", access: "write", cost: "free" },
  { tool: "security", action: "ssl_activate", feature: "ssl", access: "write", cost: "free" },
  { tool: "security", action: "ssl_reissue", feature: "ssl", access: "write", cost: "free" },
  { tool: "security", action: "ssl_revoke", feature: "ssl", access: "destructive", cost: "free" },
  // transfers
  { tool: "transfers", action: "list", feature: "transfers", access: "read", cost: "free" },
  { tool: "transfers", action: "get_status", feature: "transfers", access: "read", cost: "free" },
  { tool: "transfers", action: "update_status", feature: "transfers", access: "write", cost: "free" },
  { tool: "transfers", action: "create", feature: "transfers", access: "write", cost: "paid" },
  // account
  { tool: "account", action: "balances", feature: "account", access: "read", cost: "free" },
  { tool: "account", action: "pricing", feature: "account", access: "read", cost: "free" },
  { tool: "account", action: "address_list", feature: "addresses", access: "read", cost: "free" },
  { tool: "account", action: "address_get", feature: "addresses", access: "read", cost: "free" },
  { tool: "account", action: "address_create", feature: "addresses", access: "write", cost: "free" },
  { tool: "account", action: "address_update", feature: "addresses", access: "write", cost: "free" },
  { tool: "account", action: "address_delete", feature: "addresses", access: "destructive", cost: "free" },
  // billing
  { tool: "billing", action: "domain_register", feature: "billing", access: "write", cost: "paid" },
  { tool: "billing", action: "domain_renew", feature: "billing", access: "write", cost: "paid" },
  { tool: "billing", action: "domain_reactivate", feature: "billing", access: "write", cost: "paid" },
  { tool: "billing", action: "domain_transfer", feature: "billing", access: "write", cost: "paid" },
  { tool: "billing", action: "ssl_create", feature: "billing", access: "write", cost: "paid" },
  { tool: "billing", action: "ssl_renew", feature: "billing", access: "write", cost: "paid" },
  { tool: "billing", action: "whoisguard_renew", feature: "billing", access: "write", cost: "paid" },
];

export class SecurityPolicy {
  constructor(env = {}) {
    const rawMode = String(env.NAMECHEAP_MODE || "safe").trim().toLowerCase() || "safe";
    const readOnly = rawMode === "read-only" || parseEnvBool(env, "NAMECHEAP_READ_ONLY", false);
    const allowWrite = !readOnly && parseEnvBool(env, "NAMECHEAP_ALLOW_WRITE", true);
    const allowDestructive = !readOnly && parseEnvBool(env, "NAMECHEAP_ALLOW_DESTRUCTIVE", true);
    const modeAllowsPaid = rawMode === "paid" || rawMode === "full";
    const modeAllowsRisky = rawMode === "full";
    const allowPurchaseFlag =
      parseEnvBool(env, "NAMECHEAP_ALLOW_PURCHASE", false) ||
      parseEnvBool(env, "NAMECHEAP_ALLOW_PAID", false);
    const allowPurchase = !readOnly && allowWrite && (allowPurchaseFlag || modeAllowsPaid);
    const allowTransfer =
      !readOnly && allowWrite && parseEnvBool(env, "NAMECHEAP_ALLOW_TRANSFER", modeAllowsPaid);
    const allowUnlock =
      !readOnly && allowWrite && parseEnvBool(env, "NAMECHEAP_ALLOW_UNLOCK", modeAllowsRisky);
    const allowDnsWrite = !readOnly && allowWrite && parseEnvBool(env, "NAMECHEAP_ALLOW_DNS_WRITE", true);
    const allowDnsReplace =
      !readOnly &&
      allowWrite &&
      allowDestructive &&
      parseEnvBool(env, "NAMECHEAP_ALLOW_DNS_REPLACE", modeAllowsRisky);
    const allowSslRevoke =
      !readOnly &&
      allowWrite &&
      allowDestructive &&
      parseEnvBool(env, "NAMECHEAP_ALLOW_SSL_REVOKE", modeAllowsRisky);

    const maxPurchaseRaw = Number(env.NAMECHEAP_MAX_PURCHASE_USD);
    this.maxPurchaseUsd = Number.isFinite(maxPurchaseRaw) ? maxPurchaseRaw : null;

    this.mode = readOnly ? "read-only" : rawMode;
    this.readOnly = readOnly;
    this.allowWrite = allowWrite;
    this.allowDestructive = allowDestructive;
    this.allowPurchase = allowPurchase;
    this.allowTransfer = allowTransfer;
    this.allowUnlock = allowUnlock;
    this.allowDnsWrite = allowDnsWrite;
    this.allowDnsReplace = allowDnsReplace;
    this.allowSslRevoke = allowSslRevoke;

    this.enabledTools = parseCsvList(env, "NAMECHEAP_ENABLED_TOOLS");
    this.disabledTools = parseCsvList(env, "NAMECHEAP_DISABLED_TOOLS");
    this.enabledFeatures = parseCsvList(env, "NAMECHEAP_ENABLED_FEATURES");
    this.disabledFeatures = parseCsvList(env, "NAMECHEAP_DISABLED_FEATURES");
    this.enabledActions = parseCsvList(env, "NAMECHEAP_ENABLED_ACTIONS");
    this.disabledActions = parseCsvList(env, "NAMECHEAP_DISABLED_ACTIONS");
    this.allowedDomains = parseCsvList(env, "NAMECHEAP_ALLOWED_DOMAINS");
    this.protectedDomains = parseCsvList(env, "NAMECHEAP_PROTECTED_DOMAINS");
  }

  isActionExposed(tool, action) {
    const spec = ACTION_SPECS.find((s) => s.tool === tool && s.action === action);
    if (!spec) return false;
    if (this.enabledTools.length && !this.enabledTools.includes(tool)) return false;
    if (this.disabledTools.includes(tool)) return false;
    if (this.enabledFeatures.length && !this.enabledFeatures.includes(spec.feature) && !this.enabledFeatures.includes("*")) {
      return false;
    }
    if (this.disabledFeatures.includes(spec.feature) || this.disabledFeatures.includes("*")) return false;
    if (this.enabledActions.length && !this.enabledActions.some((p) => matchesActionPattern(tool, action, p))) {
      return false;
    }
    if (this.disabledActions.some((p) => matchesActionPattern(tool, action, p))) return false;

    if (spec.access === "read") return true;
    if (this.readOnly || !this.allowWrite) return false;
    if (spec.access === "destructive" && !this.allowDestructive) return false;

    if (spec.cost === "paid") {
      const isTransfer = (tool === "transfers" && action === "create") || (tool === "billing" && action === "domain_transfer");
      if (isTransfer && !this.allowTransfer) return false;
      if (!isTransfer && !this.allowPurchase) return false;
    }
    if (tool === "dns" && !this.allowDnsWrite) return false;
    if (tool === "dns" && action === "replace" && !this.allowDnsReplace) return false;
    if (tool === "security" && action === "ssl_revoke" && !this.allowSslRevoke) return false;
    return true;
  }

  exposedActionsForTool(tool) {
    return ACTION_SPECS.filter((s) => s.tool === tool && this.isActionExposed(s.tool, s.action)).map((s) => s.action);
  }

  toolIsReadOnly(tool) {
    const specs = ACTION_SPECS.filter((s) => s.tool === tool && this.isActionExposed(s.tool, s.action));
    return specs.every((s) => s.access === "read");
  }

  toolHasDestructive(tool) {
    return ACTION_SPECS.some((s) => s.tool === tool && s.access === "destructive" && this.isActionExposed(s.tool, s.action));
  }

  checkActionAllowed(tool, action) {
    const spec = ACTION_SPECS.find((s) => s.tool === tool && s.action === action);
    if (!spec) {
      throw new Error(`Unknown action "${tool}.${action}"`);
    }
    if (this.enabledTools.length && !this.enabledTools.includes(tool)) {
      throw new Error(`Tool "${tool}" is not in NAMECHEAP_ENABLED_TOOLS.`);
    }
    if (this.disabledTools.includes(tool)) {
      throw new Error(`Tool "${tool}" is disabled by NAMECHEAP_DISABLED_TOOLS.`);
    }
    if (this.enabledFeatures.length && !this.enabledFeatures.includes(spec.feature) && !this.enabledFeatures.includes("*")) {
      throw new Error(`Action "${tool}.${action}" is disabled: feature "${spec.feature}" is not in NAMECHEAP_ENABLED_FEATURES.`);
    }
    if (this.disabledFeatures.includes(spec.feature) || this.disabledFeatures.includes("*")) {
      throw new Error(`Action "${tool}.${action}" is disabled by NAMECHEAP_DISABLED_FEATURES.`);
    }
    if (this.enabledActions.length && !this.enabledActions.some((p) => matchesActionPattern(tool, action, p))) {
      throw new Error(`Action "${tool}.${action}" is not in NAMECHEAP_ENABLED_ACTIONS.`);
    }
    if (this.disabledActions.some((p) => matchesActionPattern(tool, action, p))) {
      throw new Error(`Action "${tool}.${action}" is disabled by NAMECHEAP_DISABLED_ACTIONS.`);
    }
    if (spec.access !== "read" && (this.readOnly || !this.allowWrite)) {
      throw new Error(`Action "${tool}.${action}" is blocked because server is in read-only mode (NAMECHEAP_READ_ONLY=1 or NAMECHEAP_MODE=read-only).`);
    }
    if (spec.access === "destructive" && !this.allowDestructive) {
      throw new Error(`Action "${tool}.${action}" is blocked because NAMECHEAP_ALLOW_DESTRUCTIVE=0.`);
    }
  }

  checkDomainScope(domain) {
    if (this.allowedDomains.length && !this.allowedDomains.some((p) => matchesDomainPattern(domain, p))) {
      throw new Error(`Action blocked for "${domain}": domain is not in NAMECHEAP_ALLOWED_DOMAINS.`);
    }
    if (this.protectedDomains.some((p) => matchesDomainPattern(domain, p))) {
      throw new Error(`Action blocked for "${domain}": domain is protected by NAMECHEAP_PROTECTED_DOMAINS.`);
    }
  }

  checkMutation(actionName, domain) {
    const parts = actionName.split(".");
    if (parts.length === 2) {
      this.checkActionAllowed(parts[0], parts[1]);
    }
    if (domain) {
      this.checkDomainScope(domain);
    }
    if (this.readOnly || !this.allowWrite) {
      throw new Error(`Action "${actionName}" is blocked because read-only mode is enabled.`);
    }
  }

  checkPurchase(actionName, domain, estimatedUsd) {
    this.checkMutation(actionName, domain);
    if (!this.allowPurchase) {
      throw new Error(`Action "${actionName}" is disabled for safety (costs money). Set NAMECHEAP_ALLOW_PURCHASE=1 (or NAMECHEAP_ALLOW_PAID=1) to enable paid actions.`);
    }
    if (this.maxPurchaseUsd !== null && estimatedUsd !== null && estimatedUsd !== undefined && estimatedUsd > this.maxPurchaseUsd) {
      throw new Error(`Action "${actionName}" blocked: estimated cost ($${estimatedUsd.toFixed(2)}) exceeds NAMECHEAP_MAX_PURCHASE_USD ($${this.maxPurchaseUsd.toFixed(2)}).`);
    }
  }

  checkTransfer(domain, estimatedUsd) {
    this.checkMutation("transfers.create", domain);
    if (!this.allowTransfer) {
      throw new Error("Action \"transfers.create\" is disabled for safety. Set NAMECHEAP_ALLOW_TRANSFER=1 to enable domain transfers.");
    }
    if (this.maxPurchaseUsd !== null && estimatedUsd !== null && estimatedUsd !== undefined && estimatedUsd > this.maxPurchaseUsd) {
      throw new Error(`Action "transfers.create" blocked: estimated cost ($${estimatedUsd.toFixed(2)}) exceeds NAMECHEAP_MAX_PURCHASE_USD ($${this.maxPurchaseUsd.toFixed(2)}).`);
    }
  }

  checkUnlock(domain) {
    this.checkMutation("domains.set_lock", domain);
    if (!this.allowUnlock) {
      throw new Error("Unlocking registrar lock is disabled for safety. Set NAMECHEAP_ALLOW_UNLOCK=1 to allow unlocking domains.");
    }
  }

  checkDnsWrite(actionName, domain, isReplace) {
    this.checkMutation(actionName, domain);
    if (!this.allowDnsWrite) {
      throw new Error(`Action "${actionName}" is disabled because NAMECHEAP_ALLOW_DNS_WRITE=0.`);
    }
    if (isReplace && !this.allowDnsReplace) {
      throw new Error(`Action "${actionName}" is disabled for safety (full-zone replacement can wipe records). Use dns.set/dns.delete for safe merge-writes, or set NAMECHEAP_ALLOW_DNS_REPLACE=1.`);
    }
  }

  checkSslRevoke() {
    this.checkMutation("security.ssl_revoke", null);
    if (!this.allowSslRevoke) {
      throw new Error("Action \"security.ssl_revoke\" is disabled for safety. Set NAMECHEAP_ALLOW_SSL_REVOKE=1 to allow revoking SSL certificates.");
    }
  }
}

// ---------------------------------------------------------------------------
// Namecheap API Client (native fetch + optional NAMECHEAP_PROXY_URL)
// ---------------------------------------------------------------------------

export class NamecheapClient {
  constructor(env = {}, fetchImpl = globalThis.fetch) {
    this.env = env;
    this.fetch = fetchImpl;
    this.policy = new SecurityPolicy(env);
    this.cachedIp = null;
  }

  endpoint() {
    const proxy = typeof this.env.NAMECHEAP_PROXY_URL === "string" ? this.env.NAMECHEAP_PROXY_URL.trim() : "";
    if (proxy) return proxy.replace(/\/+$/, "");
    return parseEnvBool(this.env, "NAMECHEAP_SANDBOX", false) ? SANDBOX_ENDPOINT : PRODUCTION_ENDPOINT;
  }

  credentials() {
    const apiUser = typeof this.env.NAMECHEAP_API_USER === "string" ? this.env.NAMECHEAP_API_USER.trim() : "";
    const apiKey = typeof this.env.NAMECHEAP_API_KEY === "string" ? this.env.NAMECHEAP_API_KEY.trim() : "";
    const userName = (typeof this.env.NAMECHEAP_USERNAME === "string" ? this.env.NAMECHEAP_USERNAME.trim() : "") || apiUser;
    if (!apiUser || !apiKey) {
      throw new Error("Missing Namecheap credentials. Set NAMECHEAP_API_USER and NAMECHEAP_API_KEY (and optionally NAMECHEAP_CLIENT_IP).");
    }
    return { apiUser, apiKey, userName };
  }

  async resolveClientIp() {
    const explicit = typeof this.env.NAMECHEAP_CLIENT_IP === "string" ? this.env.NAMECHEAP_CLIENT_IP.trim() : "";
    if (explicit) return explicit;
    if (this.cachedIp) return this.cachedIp;
    let text;
    try {
      const resp = await this.fetch("https://api.ipify.org?format=text");
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      text = (await resp.text()).trim();
    } catch (err) {
      throw new Error(`NAMECHEAP_CLIENT_IP is not set and auto-detect failed (${err.message}). Set NAMECHEAP_CLIENT_IP to your allowlisted IPv4 address.`);
    }
    if (!isValidIpv4(text)) {
      throw new Error(`Auto-detected IP "${text}" is not a valid IPv4 address. Set NAMECHEAP_CLIENT_IP explicitly.`);
    }
    this.cachedIp = text;
    return text;
  }

  async call(command, extraParams = {}, usePost = false) {
    const { apiUser, apiKey, userName } = this.credentials();
    const clientIp = await this.resolveClientIp();

    const searchParams = new URLSearchParams();
    searchParams.set("ApiUser", apiUser);
    searchParams.set("ApiKey", apiKey);
    searchParams.set("UserName", userName);
    searchParams.set("ClientIp", clientIp);
    searchParams.set("Command", command);
    for (const [k, v] of Object.entries(extraParams)) {
      if (v !== undefined && v !== null) {
        searchParams.set(k, String(v));
      }
    }

    const url = this.endpoint();
    const headers = { Accept: "application/xml, text/xml, */*" };
    const proxyToken = typeof this.env.NAMECHEAP_PROXY_TOKEN === "string" ? this.env.NAMECHEAP_PROXY_TOKEN.trim() : "";
    if (proxyToken) {
      headers.Authorization = `Bearer ${proxyToken}`;
    }

    let resp;
    if (usePost) {
      headers["Content-Type"] = "application/x-www-form-urlencoded";
      resp = await this.fetch(url, {
        method: "POST",
        headers,
        body: searchParams.toString(),
      });
    } else {
      const sep = url.includes("?") ? "&" : "?";
      resp = await this.fetch(`${url}${sep}${searchParams.toString()}`, {
        method: "GET",
        headers,
      });
    }

    const bodyText = await resp.text();
    if (resp.status < 200 || resp.status >= 300) {
      const snippet = bodyText.slice(0, 300);
      throw new Error(`Namecheap API HTTP ${resp.status}: ${snippet}`);
    }

    const root = parseXml(bodyText);
    if (root.tag.toLowerCase() !== "apiresponse") {
      throw new Error(`Unexpected Namecheap response root <${root.tag}>`);
    }

    const status = getAttr(root, "Status") || "";
    const errorsNode = findChild(root, "Errors");
    const errors = errorsNode
      ? findChildren(errorsNode, "Error").map((e) => {
          const num = getAttr(e, "Number") || "";
          const msg = (e.text || "").trim();
          return num ? `[${num}] ${msg}` : msg;
        })
      : [];

    const warningsNode = findChild(root, "Warnings");
    const warnings = warningsNode
      ? findChildren(warningsNode, "Warning").map((w) => ({
          number: getAttr(w, "Number") || "",
          message: (w.text || "").trim(),
        }))
      : [];

    if (status.toUpperCase() !== "OK" || errors.length > 0) {
      const detail = errors.length > 0 ? errors.join("; ") : "Unknown API error";
      throw new Error(`Namecheap API error (${command}): ${detail}`);
    }

    return {
      root,
      commandResponse: findChild(root, "CommandResponse"),
      warnings,
      rawXml: bodyText,
    };
  }
}

// ---------------------------------------------------------------------------
// DNS Helpers (Protected Records, Merge, Delete, Security Audit, Presets)
// ---------------------------------------------------------------------------

function normalizeRecordType(t) {
  return String(t || "").trim().toUpperCase();
}

function isProtectedDnsRecord(rec) {
  const name = String(rec.name || "").trim().toLowerCase();
  const type = normalizeRecordType(rec.type);
  const addr = String(rec.address || "").trim().toLowerCase();
  if (type === "MX") return "MX email routing record";
  if (type === "NS" && name !== "@") return "delegated NS record";
  if (type === "TXT" && name === "@" && addr.startsWith("v=spf1")) return "root SPF email authentication record";
  if (type === "TXT" && name.startsWith("_dmarc")) return "DMARC email authentication record";
  if ((type === "TXT" || type === "CNAME") && name.includes("._domainkey")) return "DKIM email signing record";
  if (type === "CAA" && name === "@") return "CAA certificate issuance policy record";
  return null;
}

function recordKey(rec) {
  return `${String(rec.name || "").trim().toLowerCase()}|${normalizeRecordType(rec.type)}|${rec.mxPref ?? ""}`;
}

function findProtectedImpacts(existing, next) {
  const nextKeys = new Set(next.map(recordKey));
  const impacts = [];
  for (const old of existing) {
    const reason = isProtectedDnsRecord(old);
    if (!reason) continue;
    const stillPresent = next.some(
      (n) =>
        n.name.toLowerCase() === old.name.toLowerCase() &&
        normalizeRecordType(n.type) === normalizeRecordType(old.type) &&
        n.address === old.address &&
        n.ttl === old.ttl
    );
    if (!stillPresent) {
      const action = nextKeys.has(recordKey(old)) ? "modified" : "removed";
      impacts.push({
        reason,
        action,
        record: {
          hostId: old.hostId,
          name: old.name,
          type: old.type,
          address: old.address,
          ttl: old.ttl,
        },
      });
    }
  }
  return impacts;
}

function diffDnsRecords(existing, next) {
  const same = (a, b) =>
    a.name.toLowerCase() === b.name.toLowerCase() &&
    normalizeRecordType(a.type) === normalizeRecordType(b.type) &&
    a.address === b.address &&
    a.ttl === b.ttl &&
    (a.mxPref ?? null) === (b.mxPref ?? null);

  const added = next.filter((n) => !existing.some((e) => same(e, n)));
  const removed = existing.filter((e) => !next.some((n) => same(e, n)));
  return { added, removed };
}

function mergeDnsRecords(existing, incoming) {
  const next = existing.map((r) => ({ ...r }));
  for (const inc of incoming) {
    const rtype = normalizeRecordType(inc.type);
    const name = String(inc.name || "").trim();
    const address = String(inc.address || "").trim();
    if (!name || !address || !rtype) {
      throw new Error("Each DNS record requires 'name', 'type', and 'address'");
    }
    const ttl = inc.ttl ?? 1800;
    const mxPref = inc.mxPref ?? (rtype === "MX" ? 10 : undefined);
    const append = Boolean(inc.append);
    const hostId = inc.hostId ? String(inc.hostId) : undefined;

    let matchIdx = -1;
    if (hostId) {
      matchIdx = next.findIndex((r) => r.hostId === hostId);
    } else if (!append) {
      matchIdx = next.findIndex(
        (r) =>
          normalizeRecordType(r.type) === rtype &&
          r.name.toLowerCase() === name.toLowerCase() &&
          (rtype !== "MX" || r.mxPref === mxPref)
      );
    }

    if (matchIdx >= 0) {
      const prev = next[matchIdx];
      next[matchIdx] = {
        hostId: prev.hostId,
        name,
        type: rtype,
        address,
        ttl: inc.ttl ?? prev.ttl ?? 1800,
        mxPref: mxPref ?? prev.mxPref,
        isActive: prev.isActive ?? true,
      };
    } else {
      next.push({
        hostId: undefined,
        name,
        type: rtype,
        address,
        ttl,
        mxPref,
        isActive: true,
      });
    }
  }
  return next;
}

function filterDeletedDnsRecords(existing, targets) {
  const kept = [];
  const removed = [];
  for (const rec of existing) {
    const shouldDelete = targets.some((t) => {
      if (t.hostId && rec.hostId === String(t.hostId)) return true;
      const hasCriteria = Boolean(t.name || t.type || t.address);
      if (!hasCriteria) return false;
      const nameOk = !t.name || rec.name.toLowerCase() === String(t.name).toLowerCase();
      const typeOk = !t.type || normalizeRecordType(rec.type) === normalizeRecordType(t.type);
      const addrOk = !t.address || rec.address === String(t.address);
      return nameOk && typeOk && addrOk;
    });
    if (shouldDelete) removed.push(rec);
    else kept.push(rec);
  }
  return { kept, removed };
}

async function fetchDnsHosts(client, domain) {
  const parts = splitDomain(domain);
  const res = await client.call("namecheap.domains.dns.getHosts", {
    SLD: parts.sld,
    TLD: parts.tld,
  });
  const hostsNode = res.commandResponse && findChild(res.commandResponse, "DomainDNSGetHostsResult");
  if (!hostsNode) {
    throw new Error("Missing DomainDNSGetHostsResult");
  }
  const records = findChildren(hostsNode, "host").map((h) => ({
    hostId: getAttr(h, "HostId"),
    name: getAttr(h, "Name") || "",
    type: normalizeRecordType(getAttr(h, "Type")),
    address: getAttr(h, "Address") || "",
    mxPref: getAttr(h, "MXPref") ? Number(getAttr(h, "MXPref")) : undefined,
    ttl: getAttr(h, "TTL") ? Number(getAttr(h, "TTL")) : 1800,
    isActive: parseBool(getAttr(h, "IsActive") ?? "true"),
  }));
  return {
    domain: parts.domain,
    sld: parts.sld,
    tld: parts.tld,
    isUsingOurDns: parseBool(getAttr(hostsNode, "IsUsingOurDNS")),
    emailType: getAttr(hostsNode, "EmailType") || null,
    records,
    warnings: res.warnings,
  };
}

async function writeDnsHosts(client, sld, tld, emailType, records) {
  const params = { SLD: sld, TLD: tld };
  if (emailType) params.EmailType = emailType;
  records.forEach((rec, idx) => {
    const n = idx + 1;
    const rtype = normalizeRecordType(rec.type);
    params[`HostName${n}`] = rec.name;
    params[`RecordType${n}`] = rtype;
    params[`Address${n}`] = rec.address;
    params[`TTL${n}`] = String(rec.ttl ?? 1800);
    if (rtype === "MX" || rtype === "MXE") {
      params[`MXPref${n}`] = String(rec.mxPref ?? 10);
    }
  });
  const res = await client.call("namecheap.domains.dns.setHosts", params, true);
  const setNode = res.commandResponse && findChild(res.commandResponse, "DomainDNSSetHostsResult");
  return {
    ok: parseBool(getAttr(setNode, "IsSuccess")),
    warnings: res.warnings,
  };
}

function auditDnsSecurity(domain, records) {
  const checks = [];
  const recommendations = [];
  let score = 100;

  // 1. SPF
  const spfRecords = records.filter(
    (r) => r.name.trim() === "@" && normalizeRecordType(r.type) === "TXT" && r.address.trim().toLowerCase().startsWith("v=spf1")
  );
  if (spfRecords.length === 0) {
    score -= 20;
    checks.push({ check: "SPF", status: "missing", severity: "medium", detail: "No root TXT record starting with v=spf1 found." });
    recommendations.push("Add an SPF record (dns.apply_security_preset with preset 'spf' or 'packed_email').");
  } else if (spfRecords.length > 1) {
    score -= 25;
    checks.push({ check: "SPF", status: "fail", severity: "high", detail: `Found ${spfRecords.length} SPF TXT records (causes PermError under RFC 7208).`, records: spfRecords });
    recommendations.push("Consolidate multiple SPF TXT records into a single v=spf1 ... record.");
  } else {
    const lower = spfRecords[0].address.trim().toLowerCase();
    if (lower.includes("+all")) {
      score -= 30;
      checks.push({ check: "SPF", status: "fail", severity: "critical", detail: "SPF uses +all, allowing any server on the internet to spoof email from this domain.", record: spfRecords[0].address });
      recommendations.push("Replace +all with ~all or -all in your SPF record immediately.");
    } else if (!lower.includes("?all") && !lower.includes("~all") && !lower.includes("-all")) {
      score -= 10;
      checks.push({ check: "SPF", status: "warn", severity: "low", detail: "SPF record lacks an explicit all mechanism (~all or -all).", record: spfRecords[0].address });
    } else {
      checks.push({ check: "SPF", status: "ok", severity: "ok", detail: "Valid single SPF record configured.", record: spfRecords[0].address });
    }
  }

  // 2. DMARC
  const dmarcRecords = records.filter(
    (r) => r.name.trim().toLowerCase() === "_dmarc" && normalizeRecordType(r.type) === "TXT" && r.address.trim().toLowerCase().startsWith("v=dmarc1")
  );
  if (dmarcRecords.length === 0) {
    score -= 20;
    checks.push({ check: "DMARC", status: "missing", severity: "medium", detail: "No _dmarc TXT record found." });
    recommendations.push("Add a DMARC record (dns.apply_security_preset with preset 'dmarc').");
  } else if (dmarcRecords.length > 1) {
    score -= 20;
    checks.push({ check: "DMARC", status: "fail", severity: "high", detail: `Found ${dmarcRecords.length} _dmarc TXT records.` });
  } else {
    const lower = dmarcRecords[0].address.trim().toLowerCase();
    const hasRua = lower.includes("rua=");
    if (lower.includes("p=none")) {
      score -= 10;
      checks.push({ check: "DMARC", status: "warn", severity: "low", detail: "DMARC is in monitor-only mode (p=none); consider upgrading to p=quarantine or p=reject.", hasRua, record: dmarcRecords[0].address });
    } else if (lower.includes("p=quarantine") || lower.includes("p=reject")) {
      checks.push({ check: "DMARC", status: "pass", severity: "ok", detail: "Enforcing DMARC policy configured.", hasRua, record: dmarcRecords[0].address });
    } else {
      score -= 15;
      checks.push({ check: "DMARC", status: "fail", severity: "medium", detail: "DMARC record missing valid p= policy tag.", record: dmarcRecords[0].address });
    }
  }

  // 3. DKIM
  const dkimRecords = records.filter(
    (r) => r.name.toLowerCase().includes("._domainkey") && (normalizeRecordType(r.type) === "TXT" || normalizeRecordType(r.type) === "CNAME")
  );
  if (dkimRecords.length === 0) {
    checks.push({ check: "DKIM", status: "info", severity: "info", detail: "No *_domainkey DKIM records found in zone (ignore if domain does not send email)." });
  } else {
    checks.push({ check: "DKIM", status: "pass", severity: "ok", detail: `Found ${dkimRecords.length} DKIM selector record(s).` });
  }

  // 4. CAA
  const caaRecords = records.filter((r) => normalizeRecordType(r.type) === "CAA");
  if (caaRecords.length === 0) {
    score -= 10;
    checks.push({ check: "CAA", status: "missing", severity: "low", detail: "No CAA records found; any Certificate Authority can issue TLS certificates for this domain." });
    recommendations.push("Add a CAA record (dns.apply_security_preset with preset 'caa', e.g. 'letsencrypt.org').");
  } else {
    checks.push({ check: "CAA", status: "pass", severity: "ok", detail: `Found ${caaRecords.length} CAA record(s) restricting certificate issuance.` });
  }

  // 5. MTA-STS
  const mtaSts = records.some(
    (r) => r.name.trim().toLowerCase() === "_mta-sts" && normalizeRecordType(r.type) === "TXT" && r.address.trim().toLowerCase().startsWith("v=stsv1")
  );
  checks.push({
    check: "MTA-STS",
    status: mtaSts ? "pass" : "info",
    severity: "info",
    detail: mtaSts ? "MTA-STS TXT record present." : "No _mta-sts TXT record (optional TLS enforcement for inbound SMTP).",
  });

  // 6. Apex CNAME
  if (records.some((r) => r.name.trim() === "@" && normalizeRecordType(r.type) === "CNAME")) {
    score -= 10;
    checks.push({ check: "ApexCNAME", status: "warn", severity: "medium", detail: "CNAME record found at zone apex (@), which conflicts with NS/MX/TXT records; Namecheap ALIAS is safer." });
  }

  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? "A" : score >= 80 ? "B" : score >= 70 ? "C" : score >= 60 ? "D" : "F";
  return { domain, score, grade, recordCount: records.length, checks, recommendations };
}

function buildSecurityPresetRecords(preset, args) {
  switch (preset) {
    case "caa": {
      const ca = String(args.ca || "letsencrypt.org");
      const out = [{ name: "@", type: "CAA", address: `0 issue "${ca}"`, ttl: 1800, append: true }];
      if (args.issuewild) {
        out.push({ name: "@", type: "CAA", address: `0 issuewild "${args.issuewild}"`, ttl: 1800, append: true });
      }
      if (args.iodef) {
        out.push({ name: "@", type: "CAA", address: `0 iodef "${args.iodef}"`, ttl: 1800, append: true });
      }
      return out;
    }
    case "spf": {
      const includes = Array.isArray(args.includes) ? args.includes.map((s) => `include:${s}`) : [];
      const qualifier = String(args.qualifier || "~all");
      const value = includes.length ? `v=spf1 ${includes.join(" ")} ${qualifier}` : `v=spf1 ${qualifier}`;
      return [{ name: "@", type: "TXT", address: value, ttl: 1800 }];
    }
    case "dmarc": {
      const policy = String(args.policy || "quarantine");
      const pct = args.pct ?? 100;
      const parts = ["v=DMARC1", `p=${policy}`, `pct=${pct}`];
      if (args.rua) {
        const v = String(args.rua);
        parts.push(`rua=${v.startsWith("mailto:") ? v : `mailto:${v}`}`);
      }
      if (args.ruf) {
        const v = String(args.ruf);
        parts.push(`ruf=${v.startsWith("mailto:") ? v : `mailto:${v}`}`);
      }
      return [{ name: "_dmarc", type: "TXT", address: parts.join("; "), ttl: 1800 }];
    }
    case "packed_email": {
      return [
        { name: "@", type: "TXT", address: "v=spf1 -all", ttl: 1800 },
        { name: "_dmarc", type: "TXT", address: "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s;", ttl: 1800 },
      ];
    }
    default:
      throw new Error(`Unknown security preset "${preset}". Valid presets: caa, spf, dmarc, packed_email`);
  }
}

// ---------------------------------------------------------------------------
// Tool Handlers
// ---------------------------------------------------------------------------

async function handleDomains(client, args) {
  const action = String(args.action || "").trim();
  if (!action) throw new Error("'action' is required");

  switch (action) {
    case "list": {
      client.policy.checkActionAllowed("domains", "list");
      const params = {
        ListType: String(args.listType || "ALL"),
        Page: String(args.page ?? 1),
        PageSize: String(args.pageSize ?? 50),
      };
      if (args.search) params.SearchTerm = String(args.search);
      if (args.sortBy) params.SortBy = String(args.sortBy);
      const res = await client.call("namecheap.domains.getList", params);
      const listNode = res.commandResponse && findChild(res.commandResponse, "DomainGetListResult");
      const domains = listNode
        ? findChildren(listNode, "Domain").map((d) => ({
            id: getAttr(d, "ID"),
            name: getAttr(d, "Name"),
            user: getAttr(d, "User"),
            created: getAttr(d, "Created"),
            expires: getAttr(d, "Expires"),
            isExpired: parseBool(getAttr(d, "IsExpired")),
            isLocked: parseBool(getAttr(d, "IsLocked")),
            autoRenew: parseBool(getAttr(d, "AutoRenew")),
            whoisGuard: getAttr(d, "WhoisGuard"),
            isOurDns: parseBool(getAttr(d, "IsOurDNS")),
          }))
        : [];
      const pagingNode = res.commandResponse && findChild(res.commandResponse, "Paging");
      const totalItemsText = pagingNode && findChild(pagingNode, "TotalItems")?.text;
      const currentPageText = pagingNode && findChild(pagingNode, "CurrentPage")?.text;
      const pageSizeText = pagingNode && findChild(pagingNode, "PageSize")?.text;
      return {
        domains,
        paging: {
          totalItems: totalItemsText ? Number(totalItemsText) : domains.length,
          currentPage: currentPageText ? Number(currentPageText) : 1,
          pageSize: pageSizeText ? Number(pageSizeText) : 50,
        },
        warnings: res.warnings,
      };
    }

    case "check": {
      client.policy.checkActionAllowed("domains", "check");
      const list = Array.isArray(args.domains) ? args.domains.map(String) : [];
      if (args.domain) list.push(String(args.domain));
      if (list.length === 0) throw new Error("Provide 'domain' or 'domains' array for action 'check'");
      const res = await client.call("namecheap.domains.check", { DomainList: list.join(",") });
      const results = res.commandResponse
        ? findChildren(res.commandResponse, "DomainCheckResult").map((d) => ({
            domain: getAttr(d, "Domain"),
            available: parseBool(getAttr(d, "Available")),
            isPremiumName: parseBool(getAttr(d, "IsPremiumName")),
            premiumRegistrationPrice: getAttr(d, "PremiumRegistrationPrice") || null,
            premiumRenewalPrice: getAttr(d, "PremiumRenewalPrice") || null,
            icannFee: getAttr(d, "IcannFee") || null,
            errorNo: getAttr(d, "ErrorNo") && getAttr(d, "ErrorNo") !== "0" ? getAttr(d, "ErrorNo") : null,
            description: getAttr(d, "Description")?.trim() || null,
          }))
        : [];
      return { results, warnings: res.warnings };
    }

    case "get_info": {
      client.policy.checkActionAllowed("domains", "get_info");
      if (!args.domain) throw new Error("'domain' is required for action 'get_info'");
      const res = await client.call("namecheap.domains.getInfo", { DomainName: String(args.domain) });
      const info = res.commandResponse && findChild(res.commandResponse, "DomainGetInfoResult");
      if (!info) throw new Error("Missing DomainGetInfoResult");
      const domainDetails = findChild(info, "DomainDetails");
      const dnsDetails = findChild(info, "DnsDetails");
      const whois = findChild(info, "Whoisguard");
      const nameservers = dnsDetails ? findChildren(dnsDetails, "Nameserver").map((n) => n.text.trim()) : [];
      return {
        id: getAttr(info, "ID"),
        domain: getAttr(info, "DomainName"),
        status: getAttr(info, "Status"),
        owner: getAttr(info, "OwnerName"),
        isOwner: parseBool(getAttr(info, "IsOwner")),
        isPremium: parseBool(getAttr(info, "IsPremium")),
        createdDate: domainDetails && findChild(domainDetails, "CreatedDate")?.text?.trim(),
        expiredDate: domainDetails && findChild(domainDetails, "ExpiredDate")?.text?.trim(),
        dnsProvider: dnsDetails ? getAttr(dnsDetails, "ProviderType") : null,
        isUsingOurDns: dnsDetails ? parseBool(getAttr(dnsDetails, "IsUsingOurDNS")) : null,
        nameservers,
        whoisGuard: whois
          ? {
              enabled: parseBool(getAttr(whois, "Enabled")),
              id: findChild(whois, "ID")?.text?.trim() || null,
              expiredDate: findChild(whois, "ExpiredDate")?.text?.trim() || null,
            }
          : null,
        warnings: res.warnings,
      };
    }

    case "get_tld_list": {
      client.policy.checkActionAllowed("domains", "get_tld_list");
      const res = await client.call("namecheap.domains.getTldList", {});
      const listNode = res.commandResponse && findChild(res.commandResponse, "Tlds");
      const filter = args.filter ? String(args.filter).toLowerCase() : null;
      const limit = Number(args.pageSize ?? 100);
      let tlds = listNode
        ? findChildren(listNode, "Tld")
            .filter((t) => !filter || (getAttr(t, "Name") || "").toLowerCase().includes(filter))
            .map((t) => ({
              name: getAttr(t, "Name"),
              type: getAttr(t, "Type"),
              minRegisterYears: getAttr(t, "MinRegisterYears"),
              maxRegisterYears: getAttr(t, "MaxRegisterYears"),
              minRenewYears: getAttr(t, "MinRenewYears"),
              maxRenewYears: getAttr(t, "MaxRenewYears"),
              isApiRegisterable: parseBool(getAttr(t, "IsApiRegisterable")),
              isApiRenewable: parseBool(getAttr(t, "IsApiRenewable")),
              isApiTransferable: parseBool(getAttr(t, "IsApiTransferable")),
              supportsIdn: parseBool(getAttr(t, "SupportsIDN")),
            }))
        : [];
      const total = tlds.length;
      tlds = tlds.slice(0, limit);
      return { total, tlds, warnings: res.warnings };
    }

    case "get_nameservers": {
      client.policy.checkActionAllowed("domains", "get_nameservers");
      if (!args.domain) throw new Error("'domain' is required for action 'get_nameservers'");
      const parts = splitDomain(args.domain);
      const res = await client.call("namecheap.domains.dns.getList", { SLD: parts.sld, TLD: parts.tld });
      const node = res.commandResponse && findChild(res.commandResponse, "DomainDNSGetListResult");
      const nameservers = node ? findChildren(node, "Nameserver").map((n) => n.text.trim()) : [];
      return {
        domain: parts.domain,
        isUsingOurDns: node ? parseBool(getAttr(node, "IsUsingOurDNS")) : false,
        isPremiumDns: node ? parseBool(getAttr(node, "IsPremiumDNS")) : false,
        nameservers,
        warnings: res.warnings,
      };
    }

    case "set_nameservers": {
      if (!args.domain) throw new Error("'domain' is required for action 'set_nameservers'");
      client.policy.checkMutation("domains.set_nameservers", args.domain);
      const parts = splitDomain(args.domain);
      const dryRun = Boolean(args.dryRun);
      if (args.default) {
        if (dryRun) return { dryRun: true, domain: parts.domain, mode: "BasicDNS" };
        const res = await client.call("namecheap.domains.dns.setDefault", { SLD: parts.sld, TLD: parts.tld }, true);
        const node = res.commandResponse && findChild(res.commandResponse, "DomainDNSSetDefaultResult");
        return { domain: parts.domain, mode: "BasicDNS", updated: parseBool(getAttr(node, "Updated")), warnings: res.warnings };
      }
      const ns = Array.isArray(args.nameservers) ? args.nameservers.map(String) : [];
      if (ns.length === 0) throw new Error("Provide 'nameservers' array or set 'default: true' for BasicDNS");
      if (dryRun) return { dryRun: true, domain: parts.domain, mode: "Custom", nameservers: ns };
      const res = await client.call(
        "namecheap.domains.dns.setCustom",
        { SLD: parts.sld, TLD: parts.tld, Nameservers: ns.join(",") },
        true
      );
      const node = res.commandResponse && findChild(res.commandResponse, "DomainDNSSetCustomResult");
      return { domain: parts.domain, mode: "Custom", nameservers: ns, updated: parseBool(getAttr(node, "Updated")), warnings: res.warnings };
    }

    case "get_registrar_lock": {
      client.policy.checkActionAllowed("domains", "get_registrar_lock");
      if (!args.domain) throw new Error("'domain' is required for action 'get_registrar_lock'");
      const res = await client.call("namecheap.domains.getRegistrarLock", { DomainName: String(args.domain) });
      const node = res.commandResponse && findChild(res.commandResponse, "DomainGetRegistrarLockResult");
      return {
        domain: args.domain,
        registrarLockStatus: node ? parseBool(getAttr(node, "RegistrarLockStatus")) : false,
        warnings: res.warnings,
      };
    }

    case "set_lock": {
      if (!args.domain || typeof args.locked !== "boolean") {
        throw new Error("'domain' and boolean 'locked' are required for action 'set_lock'");
      }
      if (args.locked) client.policy.checkMutation("domains.set_lock", args.domain);
      else client.policy.checkUnlock(args.domain);
      if (args.dryRun) return { dryRun: true, domain: args.domain, locked: args.locked };
      const res = await client.call(
        "namecheap.domains.setRegistrarLock",
        { DomainName: String(args.domain), LockAction: args.locked ? "LOCK" : "UNLOCK" },
        true
      );
      const node = res.commandResponse && findChild(res.commandResponse, "DomainSetRegistrarLockResult");
      return {
        domain: args.domain,
        locked: args.locked,
        isSuccess: parseBool(getAttr(node, "IsSuccess")),
        warnings: res.warnings,
      };
    }

    case "get_contacts": {
      client.policy.checkActionAllowed("domains", "get_contacts");
      if (!args.domain) throw new Error("'domain' is required for action 'get_contacts'");
      const res = await client.call("namecheap.domains.getContacts", { DomainName: String(args.domain) });
      const root = res.commandResponse && findChild(res.commandResponse, "DomainContactsResult");
      const contacts = {};
      if (root) {
        for (const role of CONTACT_ROLES) {
          const roleNode = findChild(root, role);
          if (!roleNode) continue;
          const entry = {};
          for (const field of CONTACT_FIELDS) {
            const c = findChild(roleNode, field);
            if (c && c.text.trim()) entry[field] = c.text.trim();
          }
          contacts[role] = entry;
        }
      }
      return { domain: args.domain, contacts, warnings: res.warnings };
    }

    case "set_contacts": {
      if (!args.domain || !args.contacts || typeof args.contacts !== "object") {
        throw new Error("'domain' and 'contacts' are required for action 'set_contacts'");
      }
      client.policy.checkMutation("domains.set_contacts", args.domain);
      if (args.dryRun) return { dryRun: true, domain: args.domain, action: "set_contacts" };
      const params = { DomainName: String(args.domain) };
      const isFlat = !CONTACT_ROLES.some((r) => args.contacts[r] || args.contacts[r.toLowerCase()]);
      for (const role of CONTACT_ROLES) {
        const src = isFlat ? args.contacts : (args.contacts[role] || args.contacts[role.toLowerCase()]);
        if (!src || typeof src !== "object") continue;
        for (const field of CONTACT_FIELDS) {
          const camel = field[0].toLowerCase() + field.slice(1);
          const val = src[field] ?? src[camel];
          if (val !== undefined && val !== null && String(val) !== "") {
            params[`${role}${field}`] = String(val);
          }
        }
      }
      const res = await client.call("namecheap.domains.setContacts", params, true);
      const node = res.commandResponse && findChild(res.commandResponse, "DomainSetContactResult");
      return { domain: args.domain, isSuccess: parseBool(getAttr(node, "IsSuccess")), warnings: res.warnings };
    }

    case "ns_create":
    case "ns_get":
    case "ns_update":
    case "ns_delete": {
      client.policy.checkActionAllowed("domains", action);
      if (!args.domain) throw new Error(`'domain' is required for '${action}'`);
      if (!args.nameserver) throw new Error(`'nameserver' (e.g. ns1.example.com) is required for '${action}'`);
      const parts = splitDomain(args.domain);
      const dryRun = Boolean(args.dryRun);
      if (action === "ns_get") {
        const res = await client.call("namecheap.domains.ns.getInfo", {
          SLD: parts.sld,
          TLD: parts.tld,
          Nameserver: String(args.nameserver),
        });
        const node = res.commandResponse && findChild(res.commandResponse, "DomainNSInfoResult");
        return { result: node ? nodeToJson(node) : null, warnings: res.warnings };
      }
      client.policy.checkMutation(`domains.${action}`, args.domain);
      if (action === "ns_create") {
        if (!args.ip) throw new Error("'ip' is required for 'ns_create'");
        if (dryRun) return { dryRun: true, action, domain: parts.domain, nameserver: args.nameserver, ip: args.ip };
        const res = await client.call("namecheap.domains.ns.create", {
          SLD: parts.sld,
          TLD: parts.tld,
          Nameserver: String(args.nameserver),
          IP: String(args.ip),
        }, true);
        const node = res.commandResponse && findChild(res.commandResponse, "DomainNSCreateResult");
        return { result: node ? nodeToJson(node) : null, warnings: res.warnings };
      }
      if (action === "ns_update") {
        if (!args.ip || !args.oldIp) throw new Error("'ip' and 'oldIp' are required for 'ns_update'");
        if (dryRun) return { dryRun: true, action, domain: parts.domain, nameserver: args.nameserver, oldIp: args.oldIp, ip: args.ip };
        const res = await client.call("namecheap.domains.ns.update", {
          SLD: parts.sld,
          TLD: parts.tld,
          Nameserver: String(args.nameserver),
          OldIP: String(args.oldIp),
          IP: String(args.ip),
        }, true);
        const node = res.commandResponse && findChild(res.commandResponse, "DomainNSUpdateResult");
        return { result: node ? nodeToJson(node) : null, warnings: res.warnings };
      }
      if (dryRun) return { dryRun: true, action, domain: parts.domain, nameserver: args.nameserver };
      const res = await client.call("namecheap.domains.ns.delete", {
        SLD: parts.sld,
        TLD: parts.tld,
        Nameserver: String(args.nameserver),
      }, true);
      const node = res.commandResponse && findChild(res.commandResponse, "DomainNSDeleteResult");
      return { result: node ? nodeToJson(node) : null, warnings: res.warnings };
    }

    case "register":
    case "renew":
    case "reactivate": {
      const forwardedAction = action === "register" ? "domain_register" : action === "renew" ? "domain_renew" : "domain_reactivate";
      return handleBilling(client, { ...args, action: forwardedAction });
    }

    default:
      throw new Error(`Unknown domains action "${action}"`);
  }
}

async function handleDns(client, args) {
  const action = String(args.action || "").trim();
  if (!action) throw new Error("'action' is required");

  if (!args.domain) throw new Error("'domain' is required for dns actions");

  switch (action) {
    case "get": {
      client.policy.checkActionAllowed("dns", "get");
      const current = await fetchDnsHosts(client, args.domain);
      return {
        domain: current.domain,
        isUsingOurDns: current.isUsingOurDns,
        emailType: current.emailType,
        recordCount: current.records.length,
        records: current.records,
        warnings: current.warnings,
      };
    }

    case "security_audit": {
      client.policy.checkActionAllowed("dns", "security_audit");
      const current = await fetchDnsHosts(client, args.domain);
      const audit = auditDnsSecurity(current.domain, current.records);
      return {
        ...audit,
        isUsingOurDns: current.isUsingOurDns,
        emailType: current.emailType,
        warnings: current.warnings,
      };
    }

    case "apply_security_preset": {
      if (!args.preset) throw new Error("'preset' (caa | spf | dmarc | packed_email) is required");
      client.policy.checkDnsWrite("dns.apply_security_preset", args.domain, false);
      const dryRun = Boolean(args.dryRun);
      const force = Boolean(args.force);
      const incoming = buildSecurityPresetRecords(String(args.preset), args);
      const current = await fetchDnsHosts(client, args.domain);
      const merged = mergeDnsRecords(current.records, incoming);
      const diff = diffDnsRecords(current.records, merged);
      const protectedImpacts = findProtectedImpacts(current.records, merged);
      if (dryRun) {
        return {
          dryRun: true,
          domain: current.domain,
          preset: args.preset,
          plannedRecords: incoming,
          diff,
          protectedImpacts,
        };
      }
      if (protectedImpacts.length > 0 && !force) {
        throw new Error(`Action 'dns.apply_security_preset' would modify/remove ${protectedImpacts.length} protected DNS record(s). Re-run with 'force: true' to confirm, or 'dryRun: true' to inspect.`);
      }
      const emailType = args.emailType ? String(args.emailType) : current.emailType;
      const writeRes = await writeDnsHosts(client, current.sld, current.tld, emailType, merged);
      return {
        domain: current.domain,
        preset: args.preset,
        isSuccess: writeRes.ok,
        recordCount: merged.length,
        diff,
        warnings: writeRes.warnings,
      };
    }

    case "set": {
      client.policy.checkDnsWrite("dns.set", args.domain, false);
      const dryRun = Boolean(args.dryRun);
      const force = Boolean(args.force);
      const incoming = Array.isArray(args.records) ? args.records : args.record ? [args.record] : [];
      if (incoming.length === 0) throw new Error("Provide 'record' or 'records' array for dns action 'set'");
      const current = await fetchDnsHosts(client, args.domain);
      const merged = mergeDnsRecords(current.records, incoming);
      const diff = diffDnsRecords(current.records, merged);
      const protectedImpacts = findProtectedImpacts(current.records, merged);
      if (dryRun) {
        return { dryRun: true, domain: current.domain, diff, protectedImpacts, records: merged };
      }
      if (protectedImpacts.length > 0 && !force) {
        throw new Error(`Action 'dns.set' would modify/remove ${protectedImpacts.length} protected DNS record(s) (MX/NS/SPF/DMARC/DKIM/CAA). Re-run with 'force: true' to confirm, or 'dryRun: true' to inspect.`);
      }
      const emailType = args.emailType ? String(args.emailType) : current.emailType;
      const writeRes = await writeDnsHosts(client, current.sld, current.tld, emailType, merged);
      return {
        domain: current.domain,
        isSuccess: writeRes.ok,
        recordCount: merged.length,
        diff,
        records: merged,
        warnings: writeRes.warnings,
      };
    }

    case "delete": {
      client.policy.checkDnsWrite("dns.delete", args.domain, false);
      const dryRun = Boolean(args.dryRun);
      const force = Boolean(args.force);
      const targets = Array.isArray(args.records)
        ? args.records
        : args.record
        ? [args.record]
        : args.hostId || args.name || args.type || args.address
        ? [{ hostId: args.hostId, name: args.name, type: args.type, address: args.address }]
        : [];
      if (targets.length === 0) throw new Error("Provide 'hostId', 'name'/'type', 'record', or 'records' to delete");

      const current = await fetchDnsHosts(client, args.domain);
      const { kept, removed } = filterDeletedDnsRecords(current.records, targets);
      if (removed.length === 0) {
        return { domain: current.domain, isSuccess: true, removedCount: 0, message: "No matching DNS records found; zone unchanged." };
      }
      const protectedImpacts = findProtectedImpacts(current.records, kept);
      if (dryRun) {
        return { dryRun: true, domain: current.domain, removedCount: removed.length, removed, protectedImpacts };
      }
      if (protectedImpacts.length > 0 && !force) {
        throw new Error(`Action 'dns.delete' would remove ${protectedImpacts.length} protected DNS record(s) (MX/NS/SPF/DMARC/DKIM/CAA). Re-run with 'force: true' to confirm, or 'dryRun: true' to inspect.`);
      }
      const emailType = args.emailType ? String(args.emailType) : current.emailType;
      const writeRes = await writeDnsHosts(client, current.sld, current.tld, emailType, kept);
      return {
        domain: current.domain,
        isSuccess: writeRes.ok,
        removedCount: removed.length,
        removed,
        remainingCount: kept.length,
        warnings: writeRes.warnings,
      };
    }

    case "replace": {
      client.policy.checkDnsWrite("dns.replace", args.domain, true);
      const dryRun = Boolean(args.dryRun);
      const force = Boolean(args.force);
      if (!Array.isArray(args.records)) throw new Error("'records' array is required for dns action 'replace'");
      const current = await fetchDnsHosts(client, args.domain);
      const next = args.records.map((r) => ({
        hostId: r.hostId ? String(r.hostId) : undefined,
        name: String(r.name || "").trim(),
        type: normalizeRecordType(r.type),
        address: String(r.address || "").trim(),
        ttl: r.ttl ?? 1800,
        mxPref: r.mxPref ?? (normalizeRecordType(r.type) === "MX" ? 10 : undefined),
        isActive: true,
      }));
      const diff = diffDnsRecords(current.records, next);
      const protectedImpacts = findProtectedImpacts(current.records, next);
      if (dryRun) {
        return { dryRun: true, domain: current.domain, diff, protectedImpacts, records: next };
      }
      if (protectedImpacts.length > 0 && !force) {
        throw new Error(`Action 'dns.replace' would modify/remove ${protectedImpacts.length} protected DNS record(s). Re-run with 'force: true' to confirm, or 'dryRun: true' to inspect.`);
      }
      const emailType = args.emailType ? String(args.emailType) : current.emailType;
      const writeRes = await writeDnsHosts(client, current.sld, current.tld, emailType, next);
      return {
        domain: current.domain,
        isSuccess: writeRes.ok,
        recordCount: next.length,
        diff,
        warnings: writeRes.warnings,
      };
    }

    case "get_email_forwarding": {
      client.policy.checkActionAllowed("dns", "get_email_forwarding");
      const res = await client.call("namecheap.domains.dns.getEmailForwarding", { DomainName: String(args.domain) });
      const node = res.commandResponse && findChild(res.commandResponse, "DomainDNSGetEmailForwardingResult");
      const rules = node
        ? findChildren(node, "Forward").map((f) => ({
            mailbox: getAttr(f, "mailbox") || "",
            forwardTo: (f.text || "").trim(),
          }))
        : [];
      return { domain: args.domain, rules, warnings: res.warnings };
    }

    case "set_email_forwarding": {
      client.policy.checkMutation("dns.set_email_forwarding", args.domain);
      const rules = Array.isArray(args.rules) ? args.rules : null;
      if (!rules) throw new Error("'rules' array of { mailbox, forwardTo } is required for 'set_email_forwarding'");
      if (args.dryRun) return { dryRun: true, domain: args.domain, ruleCount: rules.length, rules };
      const params = { DomainName: String(args.domain) };
      rules.forEach((rule, idx) => {
        if (!rule.mailbox || !rule.forwardTo) {
          throw new Error("Each rule requires 'mailbox' and 'forwardTo'");
        }
        params[`MailBox${idx + 1}`] = String(rule.mailbox);
        params[`ForwardTo${idx + 1}`] = String(rule.forwardTo);
      });
      const res = await client.call("namecheap.domains.dns.setEmailForwarding", params, true);
      const node = res.commandResponse && findChild(res.commandResponse, "DomainDNSSetEmailForwardingResult");
      return { domain: args.domain, isSuccess: parseBool(getAttr(node, "IsSuccess")), ruleCount: rules.length, warnings: res.warnings };
    }

    default:
      throw new Error(`Unknown dns action "${action}"`);
  }
}

async function handleSecurity(client, args) {
  const action = String(args.action || "").trim();
  if (!action) throw new Error("'action' is required");
  const dryRun = Boolean(args.dryRun);

  switch (action) {
    case "whoisguard_list": {
      client.policy.checkActionAllowed("security", action);
      const params = {
        ListType: String(args.listType || "ALL"),
        Page: String(args.page ?? 1),
        PageSize: String(args.pageSize ?? 20),
      };
      const res = await client.call("namecheap.whoisguard.getList", params);
      const node = res.commandResponse && findChild(res.commandResponse, "WhoisguardGetListResult");
      const list = node ? findChildren(node, "Whoisguard").map(nodeToJson) : [];
      return { whoisguards: list, warnings: res.warnings };
    }
    case "whoisguard_enable": {
      if (!args.whoisguardId || !args.forwardedToEmail) throw new Error("'whoisguardId' and 'forwardedToEmail' are required");
      client.policy.checkMutation("security.whoisguard_enable", args.domain);
      if (dryRun) return { dryRun: true, action, whoisguardId: args.whoisguardId };
      const res = await client.call("namecheap.whoisguard.enable", {
        WhoisguardID: String(args.whoisguardId),
        ForwardedToEmail: String(args.forwardedToEmail),
      }, true);
      const node = res.commandResponse && findChild(res.commandResponse, "WhoisguardEnableResult");
      return { isSuccess: parseBool(getAttr(node, "IsSuccess")), warnings: res.warnings };
    }
    case "whoisguard_disable": {
      if (!args.whoisguardId) throw new Error("'whoisguardId' is required");
      client.policy.checkMutation("security.whoisguard_disable", args.domain);
      if (dryRun) return { dryRun: true, action, whoisguardId: args.whoisguardId };
      const res = await client.call("namecheap.whoisguard.disable", { WhoisguardID: String(args.whoisguardId) }, true);
      const node = res.commandResponse && findChild(res.commandResponse, "WhoisguardDisableResult");
      return { isSuccess: parseBool(getAttr(node, "IsSuccess")), warnings: res.warnings };
    }
    case "whoisguard_allot": {
      if (!args.whoisguardId || !args.domain) throw new Error("'whoisguardId' and 'domain' are required");
      client.policy.checkMutation("security.whoisguard_allot", args.domain);
      const params = { WhoisguardID: String(args.whoisguardId), DomainName: String(args.domain) };
      if (args.forwardedToEmail) params.ForwardedToEmail = String(args.forwardedToEmail);
      if (typeof args.enableWg === "boolean") params.EnableWG = args.enableWg ? "True" : "False";
      if (dryRun) return { dryRun: true, action, whoisguardId: args.whoisguardId, domain: args.domain };
      const res = await client.call("namecheap.whoisguard.allot", params, true);
      const node = res.commandResponse && findChild(res.commandResponse, "WhoisguardAllotResult");
      return { result: node ? nodeToJson(node) : null, warnings: res.warnings };
    }
    case "whoisguard_unallot": {
      if (!args.whoisguardId) throw new Error("'whoisguardId' is required");
      client.policy.checkMutation("security.whoisguard_unallot", args.domain);
      if (dryRun) return { dryRun: true, action, whoisguardId: args.whoisguardId };
      const res = await client.call("namecheap.whoisguard.unallot", { WhoisguardID: String(args.whoisguardId) }, true);
      const node = res.commandResponse && findChild(res.commandResponse, "WhoisguardUnallotResult");
      return { isSuccess: parseBool(getAttr(node, "IsSuccess")), warnings: res.warnings };
    }
    case "whoisguard_change_email": {
      if (!args.whoisguardId) throw new Error("'whoisguardId' is required");
      client.policy.checkMutation("security.whoisguard_change_email", args.domain);
      if (dryRun) return { dryRun: true, action, whoisguardId: args.whoisguardId };
      const res = await client.call("namecheap.whoisguard.changeEmailAddress", { WhoisguardID: String(args.whoisguardId) }, true);
      const node = res.commandResponse && findChild(res.commandResponse, "WhoisguardChangeEmailAddressResult");
      return { result: node ? nodeToJson(node) : null, warnings: res.warnings };
    }
    case "ssl_list": {
      client.policy.checkActionAllowed("security", action);
      const params = { ListType: String(args.listType || "ALL"), Page: String(args.page ?? 1), PageSize: String(args.pageSize ?? 20) };
      if (args.search) params.SearchTerm = String(args.search);
      const res = await client.call("namecheap.ssl.getList", params);
      const node = res.commandResponse && findChild(res.commandResponse, "SSLListResult");
      const certs = node ? findChildren(node, "SSL").map(nodeToJson) : [];
      return { certificates: certs, warnings: res.warnings };
    }
    case "ssl_get_info": {
      client.policy.checkActionAllowed("security", action);
      if (!args.certificateId) throw new Error("'certificateId' is required");
      const params = { CertificateID: String(args.certificateId) };
      if (args.returnType) params.ReturnType = String(args.returnType);
      if (typeof args.returnCertificate === "boolean") params.ReturnCertificate = args.returnCertificate ? "true" : "false";
      const res = await client.call("namecheap.ssl.getInfo", params);
      const node = res.commandResponse && findChild(res.commandResponse, "SSLGetInfoResult");
      return { info: node ? nodeToJson(node) : null, warnings: res.warnings };
    }
    case "ssl_parse_csr": {
      client.policy.checkActionAllowed("security", action);
      if (!args.csr) throw new Error("'csr' is required");
      const params = { csr: String(args.csr) };
      if (args.certificateType) params.CertificateType = String(args.certificateType);
      const res = await client.call("namecheap.ssl.parseCSR", params, true);
      const node = res.commandResponse && findChild(res.commandResponse, "SSLParseCSRResult");
      return { parsed: node ? nodeToJson(node) : null, warnings: res.warnings };
    }
    case "ssl_approver_emails": {
      client.policy.checkActionAllowed("security", action);
      if (!args.domain) throw new Error("'domain' is required");
      const res = await client.call("namecheap.ssl.getApproverEmailList", {
        DomainName: String(args.domain),
        CertificateType: String(args.certificateType || "PositiveSSL"),
      });
      const node = res.commandResponse && findChild(res.commandResponse, "GetApproverEmailListResult");
      return { domain: args.domain, approverEmails: node ? nodeToJson(node) : null, warnings: res.warnings };
    }
    case "ssl_resend_approver_email": {
      if (!args.certificateId) throw new Error("'certificateId' is required");
      client.policy.checkMutation("security.ssl_resend_approver_email", args.domain);
      if (dryRun) return { dryRun: true, action, certificateId: args.certificateId };
      const res = await client.call("namecheap.ssl.resendApproverEmail", { CertificateID: String(args.certificateId) }, true);
      const node = res.commandResponse && findChild(res.commandResponse, "SSLResendApproverEmailResult");
      return { certificateId: args.certificateId, isSuccess: parseBool(getAttr(node, "IsSuccess")), warnings: res.warnings };
    }
    case "ssl_activate":
    case "ssl_reissue": {
      if (!args.certificateId || !args.csr) throw new Error("'certificateId' and 'csr' are required");
      client.policy.checkMutation(`security.${action}`, args.domain);
      if (dryRun) return { dryRun: true, action, certificateId: args.certificateId };
      const params = {
        CertificateID: String(args.certificateId),
        CSR: String(args.csr),
        AdminEmailAddress: String(args.adminEmailAddress || ""),
        WebServerType: String(args.webServerType || "other"),
      };
      if (args.approverEmail) params.ApproverEmail = String(args.approverEmail);
      if (args.httpDcValidation) params.HTTPDCValidation = "true";
      if (args.dnsDcValidation) params.DNSDCValidation = "true";
      const cmd = action === "ssl_activate" ? "namecheap.ssl.activate" : "namecheap.ssl.reissue";
      const tag = action === "ssl_activate" ? "SSLActivateResult" : "SSLReissueResult";
      const res = await client.call(cmd, params, true);
      const node = res.commandResponse && findChild(res.commandResponse, tag);
      return { result: node ? nodeToJson(node) : null, warnings: res.warnings };
    }
    case "ssl_revoke": {
      if (!args.certificateId) throw new Error("'certificateId' is required");
      client.policy.checkSslRevoke();
      if (dryRun) return { dryRun: true, action, certificateId: args.certificateId };
      const res = await client.call("namecheap.ssl.revokeCertificate", {
        CertificateID: String(args.certificateId),
        CertificateType: String(args.certificateType || "PositiveSSL"),
      }, true);
      const node = res.commandResponse && findChild(res.commandResponse, "RevokeCertificateResult");
      return { isSuccess: parseBool(getAttr(node, "IsSuccess")), warnings: res.warnings };
    }
    default:
      throw new Error(`Unknown security action "${action}"`);
  }
}

async function handleTransfers(client, args) {
  const action = String(args.action || "").trim();
  if (!action) throw new Error("'action' is required");
  const dryRun = Boolean(args.dryRun);

  switch (action) {
    case "list": {
      client.policy.checkActionAllowed("transfers", "list");
      const params = {
        ListType: String(args.listType || "ALL"),
        Page: String(args.page ?? 1),
        PageSize: String(args.pageSize ?? 20),
      };
      if (args.search) params.SearchTerm = String(args.search);
      if (args.sortBy) params.SortBy = String(args.sortBy);
      const res = await client.call("namecheap.domains.transfer.getList", params);
      const node = res.commandResponse && findChild(res.commandResponse, "TransferGetListResult");
      const transfers = node ? findChildren(node, "Transfer").map(nodeToJson) : [];
      return { transfers, warnings: res.warnings };
    }
    case "get_status": {
      client.policy.checkActionAllowed("transfers", "get_status");
      if (!args.transferId) throw new Error("'transferId' is required");
      const res = await client.call("namecheap.domains.transfer.getStatus", { TransferID: String(args.transferId) });
      const node = res.commandResponse && findChild(res.commandResponse, "DomainTransferGetStatusResult");
      return { status: node ? nodeToJson(node) : null, warnings: res.warnings };
    }
    case "update_status": {
      if (!args.transferId) throw new Error("'transferId' is required");
      client.policy.checkMutation("transfers.update_status", null);
      const resubmit = Boolean(args.resubmit);
      if (dryRun) return { dryRun: true, action, transferId: args.transferId, resubmit };
      const res = await client.call("namecheap.domains.transfer.updateStatus", {
        TransferID: String(args.transferId),
        Resubmit: resubmit ? "true" : "false",
      }, true);
      const node = res.commandResponse && findChild(res.commandResponse, "DomainTransferUpdateStatusResult");
      return { transferId: args.transferId, isSuccess: parseBool(getAttr(node, "IsSuccess")), warnings: res.warnings };
    }
    case "create": {
      if (!args.domain || !args.eppCode) throw new Error("'domain' and 'eppCode' are required for transfers.create");
      const est = typeof args.premiumPrice === "number" ? args.premiumPrice : null;
      client.policy.checkTransfer(args.domain, est);
      const years = args.years ?? 1;
      if (dryRun) return { dryRun: true, action: "transfers.create", domain: args.domain, years, estimatedUsd: est };
      const params = {
        DomainName: String(args.domain),
        Years: String(years),
        EPPCode: String(args.eppCode),
        AddFreeWhoisguard: args.whoisGuard === false ? "no" : "yes",
        WGEnable: args.whoisGuard === false ? "no" : "yes",
      };
      if (args.promotionCode) params.PromotionCode = String(args.promotionCode);
      if (args.isPremium) params.IsPremiumDomain = "true";
      if (args.premiumPrice !== undefined) params.PremiumPrice = String(args.premiumPrice);
      const res = await client.call("namecheap.domains.transfer.create", params, true);
      const node = res.commandResponse && findChild(res.commandResponse, "DomainTransferCreateResult");
      return { result: node ? nodeToJson(node) : null, warnings: res.warnings };
    }
    default:
      throw new Error(`Unknown transfers action "${action}"`);
  }
}

async function handleAccount(client, args) {
  const action = String(args.action || "").trim();
  if (!action) throw new Error("'action' is required");
  const dryRun = Boolean(args.dryRun);

  switch (action) {
    case "balances": {
      client.policy.checkActionAllowed("account", "balances");
      const res = await client.call("namecheap.users.getBalances", {});
      const b = res.commandResponse && findChild(res.commandResponse, "UserGetBalancesResult");
      return {
        currency: b ? getAttr(b, "Currency") : null,
        availableBalance: b ? getAttr(b, "AvailableBalance") : null,
        accountBalance: b ? getAttr(b, "AccountBalance") : null,
        earnedAmount: b ? getAttr(b, "EarnedAmount") : null,
        withheldAmount: b ? getAttr(b, "WithheldAmount") : null,
        fundsRequiredForAutoRenew: b ? getAttr(b, "FundsRequiredForAutoRenew") : null,
        warnings: res.warnings,
      };
    }
    case "pricing": {
      client.policy.checkActionAllowed("account", "pricing");
      const params = { ProductType: String(args.productType || args.productCategory || "DOMAINS").toUpperCase() };
      if (args.actionName) params.ActionName = String(args.actionName);
      if (args.tld || args.productName) params.ProductName = String(args.tld || args.productName);
      const res = await client.call("namecheap.users.getPricing", params);
      const node = res.commandResponse && findChild(res.commandResponse, "UserGetPricingResult");
      return { pricing: node ? nodeToJson(node) : null, warnings: res.warnings };
    }
    case "address_list": {
      client.policy.checkActionAllowed("account", action);
      const res = await client.call("namecheap.users.address.getList", {});
      const node = res.commandResponse && findChild(res.commandResponse, "AddressGetListResult");
      const addresses = node ? findChildren(node, "List").map(nodeToJson) : [];
      return { addresses, warnings: res.warnings };
    }
    case "address_get": {
      client.policy.checkActionAllowed("account", action);
      if (!args.addressId) throw new Error("'addressId' is required");
      const res = await client.call("namecheap.users.address.getInfo", { AddressId: String(args.addressId) });
      const node = res.commandResponse && findChild(res.commandResponse, "GetAddressInfoResult");
      return { address: node ? nodeToJson(node) : null, warnings: res.warnings };
    }
    case "address_create":
    case "address_update": {
      client.policy.checkMutation(`account.${action}`, null);
      if (action === "address_update" && !args.addressId) throw new Error("'addressId' is required for address_update");
      const addr = args.address && typeof args.address === "object" ? args.address : args;
      const params = {};
      if (args.addressId) params.AddressId = String(args.addressId);
      const fields = [
        "AddressName", "EmailAddress", "FirstName", "LastName", "JobTitle", "Organization",
        "Address1", "Address2", "City", "StateProvince", "StateProvinceChoice",
        "Zip", "Country", "Phone", "PhoneExt", "Fax",
      ];
      for (const f of fields) {
        const camel = f[0].toLowerCase() + f.slice(1);
        const val = addr[f] ?? addr[camel];
        if (val !== undefined && val !== null) params[f] = String(val);
      }
      if (typeof (addr.defaultYn ?? args.defaultYn) === "boolean") {
        params.DefaultYN = (addr.defaultYn ?? args.defaultYn) ? "1" : "0";
      }
      if (dryRun) return { dryRun: true, action, paramCount: Object.keys(params).length };
      const cmd = action === "address_create" ? "namecheap.users.address.create" : "namecheap.users.address.update";
      const tag = action === "address_create" ? "AddressCreateResult" : "AddressUpdateResult";
      const res = await client.call(cmd, params, true);
      const node = res.commandResponse && findChild(res.commandResponse, tag);
      return { result: node ? nodeToJson(node) : null, warnings: res.warnings };
    }
    case "address_delete": {
      if (!args.addressId) throw new Error("'addressId' is required");
      client.policy.checkMutation("account.address_delete", null);
      if (dryRun) return { dryRun: true, action, addressId: args.addressId };
      const res = await client.call("namecheap.users.address.delete", { AddressId: String(args.addressId) }, true);
      const node = res.commandResponse && findChild(res.commandResponse, "AddressDeleteResult");
      return { isSuccess: parseBool(getAttr(node, "Success")), warnings: res.warnings };
    }
    default:
      throw new Error(`Unknown account action "${action}"`);
  }
}

async function handleBilling(client, args) {
  const action = String(args.action || "").trim();
  if (!action) throw new Error("'action' is required");
  const dryRun = Boolean(args.dryRun);
  const est = typeof args.estimatedPriceUsd === "number" ? args.estimatedPriceUsd : typeof args.premiumPrice === "number" ? args.premiumPrice : null;

  switch (action) {
    case "domain_register": {
      if (!args.domain) throw new Error("'domain' is required");
      client.policy.checkPurchase("billing.domain_register", args.domain, est);
      const years = args.years ?? 1;
      if (dryRun) return { dryRun: true, action: "register", domain: args.domain, years, estimatedUsd: est };
      const params = {
        DomainName: String(args.domain),
        Years: String(years),
        AddFreeWhoisguard: args.whoisGuard === false ? "no" : "yes",
        WGEnabled: args.whoisGuard === false ? "no" : "yes",
      };
      if (args.promotionCode) params.PromotionCode = String(args.promotionCode);
      if (args.isPremium) params.IsPremiumDomain = "true";
      if (args.premiumPrice !== undefined) params.PremiumPrice = String(args.premiumPrice);
      const contacts = args.contacts;
      if (contacts && typeof contacts === "object") {
        const isFlat = !CONTACT_ROLES.some((r) => contacts[r] || contacts[r.toLowerCase()]);
        for (const role of CONTACT_ROLES) {
          const src = isFlat ? contacts : (contacts[role] || contacts[role.toLowerCase()]);
          if (!src || typeof src !== "object") continue;
          for (const field of CONTACT_FIELDS) {
            const camel = field[0].toLowerCase() + field.slice(1);
            const val = src[field] ?? src[camel];
            if (val !== undefined && val !== null && String(val) !== "") params[`${role}${field}`] = String(val);
          }
        }
      }
      const res = await client.call("namecheap.domains.create", params, true);
      const node = res.commandResponse && findChild(res.commandResponse, "DomainCreateResult");
      return {
        domain: getAttr(node, "Domain"),
        registered: parseBool(getAttr(node, "Registered")),
        chargedAmount: getAttr(node, "ChargedAmount") || null,
        domainId: getAttr(node, "DomainID") || null,
        orderId: getAttr(node, "OrderID") || null,
        transactionId: getAttr(node, "TransactionID") || null,
        warnings: res.warnings,
      };
    }
    case "domain_renew": {
      if (!args.domain) throw new Error("'domain' is required");
      client.policy.checkPurchase("billing.domain_renew", args.domain, est);
      const years = args.years ?? 1;
      if (dryRun) return { dryRun: true, action: "renew", domain: args.domain, years, estimatedUsd: est };
      const params = { DomainName: String(args.domain), Years: String(years) };
      if (args.promotionCode) params.PromotionCode = String(args.promotionCode);
      if (args.isPremium) params.IsPremiumDomain = "true";
      if (args.premiumPrice !== undefined) params.PremiumPrice = String(args.premiumPrice);
      const res = await client.call("namecheap.domains.renew", params, true);
      const node = res.commandResponse && findChild(res.commandResponse, "DomainRenewResult");
      return {
        domain: getAttr(node, "DomainName"),
        renewed: parseBool(getAttr(node, "Renew")),
        chargedAmount: getAttr(node, "ChargedAmount") || null,
        orderId: getAttr(node, "OrderID") || null,
        transactionId: getAttr(node, "TransactionID") || null,
        warnings: res.warnings,
      };
    }
    case "domain_reactivate": {
      if (!args.domain) throw new Error("'domain' is required");
      client.policy.checkPurchase("billing.domain_reactivate", args.domain, est);
      const years = args.years ?? 1;
      if (dryRun) return { dryRun: true, action: "reactivate", domain: args.domain, years, estimatedUsd: est };
      const params = { DomainName: String(args.domain), YearsToAdd: String(years) };
      if (args.promotionCode) params.PromotionCode = String(args.promotionCode);
      if (args.isPremium) params.IsPremiumDomain = "true";
      if (args.premiumPrice !== undefined) params.PremiumPrice = String(args.premiumPrice);
      const res = await client.call("namecheap.domains.reactivate", params, true);
      const node = res.commandResponse && findChild(res.commandResponse, "DomainReactivateResult");
      return {
        domain: getAttr(node, "Domain"),
        isSuccess: parseBool(getAttr(node, "IsSuccess")),
        chargedAmount: getAttr(node, "ChargedAmount") || null,
        orderId: getAttr(node, "OrderID") || null,
        transactionId: getAttr(node, "TransactionID") || null,
        warnings: res.warnings,
      };
    }
    case "domain_transfer":
      return handleTransfers(client, { ...args, action: "create" });
    case "ssl_create": {
      client.policy.checkPurchase("billing.ssl_create", null, est);
      const years = args.years ?? 1;
      const sslType = String(args.sslType || "PositiveSSL");
      if (dryRun) return { dryRun: true, action: "ssl_create", sslType, years, estimatedUsd: est };
      const params = { Years: String(years), Type: sslType };
      if (args.promotionCode) params.PromotionCode = String(args.promotionCode);
      if (args.sansToAdd !== undefined) params.SANStoADD = String(args.sansToAdd);
      const res = await client.call("namecheap.ssl.create", params, true);
      const node = res.commandResponse && findChild(res.commandResponse, "SSLCreateResult");
      return { result: node ? nodeToJson(node) : null, warnings: res.warnings };
    }
    case "ssl_renew": {
      if (!args.certificateId) throw new Error("'certificateId' is required");
      client.policy.checkPurchase("billing.ssl_renew", null, est);
      const years = args.years ?? 1;
      const sslType = String(args.sslType || "PositiveSSL");
      if (dryRun) return { dryRun: true, action: "ssl_renew", certificateId: args.certificateId, years, estimatedUsd: est };
      const params = { CertificateID: String(args.certificateId), Years: String(years), SSLType: sslType };
      if (args.promotionCode) params.PromotionCode = String(args.promotionCode);
      const res = await client.call("namecheap.ssl.renew", params, true);
      const node = res.commandResponse && findChild(res.commandResponse, "SSLRenewResult");
      return { result: node ? nodeToJson(node) : null, warnings: res.warnings };
    }
    case "whoisguard_renew": {
      if (!args.whoisguardId) throw new Error("'whoisguardId' is required");
      client.policy.checkPurchase("billing.whoisguard_renew", null, est);
      const years = args.years ?? 1;
      if (dryRun) return { dryRun: true, action: "whoisguard_renew", whoisguardId: args.whoisguardId, years, estimatedUsd: est };
      const params = { WhoisguardID: String(args.whoisguardId), Years: String(years) };
      if (args.promotionCode) params.PromotionCode = String(args.promotionCode);
      const res = await client.call("namecheap.whoisguard.renew", params, true);
      const node = res.commandResponse && findChild(res.commandResponse, "WhoisguardRenewResult");
      return { result: node ? nodeToJson(node) : null, warnings: res.warnings };
    }
    default:
      throw new Error(`Unknown billing action "${action}"`);
  }
}

// ---------------------------------------------------------------------------
// Tool Definitions & MCP JSON-RPC Dispatch
// ---------------------------------------------------------------------------

function toolDefinitions(policy) {
  const tools = [];

  const domainActions = policy.exposedActionsForTool("domains");
  if (domainActions.length > 0) {
    tools.push({
      name: "domains",
      description:
        "Manage Namecheap domains: list, get info/contacts, check availability & premium pricing, TLD list, get/set nameservers, registrar lock, contacts, glue NS, and (when paid mode is enabled) register, renew, reactivate. Supports dryRun: true on mutations.",
      annotations: {
        readOnlyHint: policy.toolIsReadOnly("domains"),
        destructiveHint: policy.toolHasDestructive("domains"),
        idempotentHint: false,
        openWorldHint: true,
      },
      inputSchema: {
        type: "object",
        required: ["action"],
        properties: {
          action: { type: "string", enum: domainActions },
          domain: { type: "string", description: "Domain name (e.g. example.com)." },
          domains: { type: "array", items: { type: "string" }, description: "List of domains for check." },
          listType: { type: "string", enum: ["ALL", "EXPIRING", "EXPIRED"] },
          search: { type: "string", description: "Search term for list or filter for get_tld_list." },
          page: { type: "integer", minimum: 1 },
          pageSize: { type: "integer", minimum: 10, maximum: 100 },
          sortBy: { type: "string" },
          default: { type: "boolean", description: "Use Namecheap BasicDNS in set_nameservers." },
          nameservers: { type: "array", items: { type: "string" }, description: "Custom nameservers for set_nameservers." },
          nameserver: { type: "string", description: "Glue nameserver hostname for ns_* actions." },
          ip: { type: "string" },
          oldIp: { type: "string" },
          locked: { type: "boolean", description: "Lock state for set_lock." },
          contacts: { type: "object" },
          years: { type: "integer", minimum: 1, maximum: 10 },
          whoisGuard: { type: "boolean" },
          promotionCode: { type: "string" },
          isPremium: { type: "boolean" },
          premiumPrice: { type: "number" },
          dryRun: { type: "boolean" },
        },
      },
    });
  }

  const dnsActions = policy.exposedActionsForTool("dns");
  if (dnsActions.length > 0) {
    tools.push({
      name: "dns",
      description:
        "Manage Namecheap DNS host records, email forwarding, security audits (SPF/DMARC/DKIM/CAA/MTA-STS), and security presets. Safe merge-writes protect root MX/NS/SPF/DMARC/DKIM/CAA records unless force: true; supports dryRun: true.",
      annotations: {
        readOnlyHint: policy.toolIsReadOnly("dns"),
        destructiveHint: policy.toolHasDestructive("dns"),
        idempotentHint: false,
        openWorldHint: true,
      },
      inputSchema: {
        type: "object",
        required: ["action", "domain"],
        properties: {
          action: { type: "string", enum: dnsActions },
          domain: { type: "string" },
          record: { type: "object" },
          records: { type: "array", items: { type: "object" } },
          emailType: { type: "string", enum: ["NONE", "MXE", "MX", "FWD"] },
          hostId: { type: "string" },
          name: { type: "string" },
          type: { type: "string" },
          address: { type: "string" },
          rules: { type: "array", items: { type: "object" } },
          preset: { type: "string", enum: ["caa", "spf", "dmarc", "packed_email"] },
          ca: { type: "string" },
          issuewild: { type: "string" },
          iodef: { type: "string" },
          includes: { type: "array", items: { type: "string" } },
          qualifier: { type: "string", enum: ["-all", "~all", "?all"] },
          policy: { type: "string", enum: ["none", "quarantine", "reject"] },
          pct: { type: "integer", minimum: 1, maximum: 100 },
          rua: { type: "string" },
          ruf: { type: "string" },
          dryRun: { type: "boolean" },
          force: { type: "boolean" },
        },
      },
    });
  }

  const secActions = policy.exposedActionsForTool("security");
  if (secActions.length > 0) {
    tools.push({
      name: "security",
      description:
        "Free Namecheap domain security management: WhoisGuard privacy and SSL certificate lifecycle.",
      annotations: {
        readOnlyHint: policy.toolIsReadOnly("security"),
        destructiveHint: policy.toolHasDestructive("security"),
        idempotentHint: false,
        openWorldHint: true,
      },
      inputSchema: {
        type: "object",
        required: ["action"],
        properties: {
          action: { type: "string", enum: secActions },
          domain: { type: "string" },
          whoisguardId: { type: "string" },
          forwardedToEmail: { type: "string" },
          enableWg: { type: "boolean" },
          certificateId: { type: "string" },
          certificateType: { type: "string" },
          csr: { type: "string" },
          adminEmailAddress: { type: "string" },
          approverEmail: { type: "string" },
          webServerType: { type: "string" },
          httpDcValidation: { type: "boolean" },
          dnsDcValidation: { type: "boolean" },
          returnType: { type: "string", enum: ["individual", "bundle"] },
          returnCertificate: { type: "boolean" },
          listType: { type: "string" },
          search: { type: "string" },
          page: { type: "integer", minimum: 1 },
          pageSize: { type: "integer", minimum: 1, maximum: 100 },
          dryRun: { type: "boolean" },
        },
      },
    });
  }

  const trActions = policy.exposedActionsForTool("transfers");
  if (trActions.length > 0) {
    tools.push({
      name: "transfers",
      description: "Manage Namecheap inbound domain transfers: list, get_status, update_status, and create (when paid/transfer enabled).",
      annotations: {
        readOnlyHint: policy.toolIsReadOnly("transfers"),
        destructiveHint: policy.toolHasDestructive("transfers"),
        idempotentHint: false,
        openWorldHint: true,
      },
      inputSchema: {
        type: "object",
        required: ["action"],
        properties: {
          action: { type: "string", enum: trActions },
          domain: { type: "string" },
          transferId: { type: "string" },
          eppCode: { type: "string" },
          years: { type: "integer", minimum: 1, maximum: 10 },
          resubmit: { type: "boolean" },
          whoisGuard: { type: "boolean" },
          promotionCode: { type: "string" },
          isPremium: { type: "boolean" },
          premiumPrice: { type: "number" },
          listType: { type: "string", enum: ["ALL", "INPROGRESS", "CANCELLED", "COMPLETED"] },
          search: { type: "string" },
          sortBy: { type: "string" },
          page: { type: "integer", minimum: 1 },
          pageSize: { type: "integer", minimum: 1, maximum: 100 },
          dryRun: { type: "boolean" },
        },
      },
    });
  }

  const accActions = policy.exposedActionsForTool("account");
  if (accActions.length > 0) {
    tools.push({
      name: "account",
      description: "Namecheap account utilities: check balances, query TLD/SSL pricing, and manage saved address book entries.",
      annotations: {
        readOnlyHint: policy.toolIsReadOnly("account"),
        destructiveHint: policy.toolHasDestructive("account"),
        idempotentHint: false,
        openWorldHint: true,
      },
      inputSchema: {
        type: "object",
        required: ["action"],
        properties: {
          action: { type: "string", enum: accActions },
          productType: { type: "string" },
          productCategory: { type: "string" },
          actionName: { type: "string" },
          tld: { type: "string" },
          productName: { type: "string" },
          addressId: { type: "string" },
          address: { type: "object" },
          defaultYn: { type: "boolean" },
          listType: { type: "string" },
          page: { type: "integer", minimum: 1 },
          pageSize: { type: "integer" },
          dryRun: { type: "boolean" },
        },
      },
    });
  }

  const billActions = policy.exposedActionsForTool("billing");
  if (billActions.length > 0) {
    tools.push({
      name: "billing",
      description: "Dedicated paid Namecheap actions (charges money). Hidden by default; enabled when NAMECHEAP_ALLOW_PURCHASE=1 or NAMECHEAP_MODE=paid/full.",
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
      inputSchema: {
        type: "object",
        required: ["action"],
        properties: {
          action: { type: "string", enum: billActions },
          domain: { type: "string" },
          years: { type: "integer", minimum: 1, maximum: 10 },
          eppCode: { type: "string" },
          whoisGuard: { type: "boolean" },
          whoisguardId: { type: "string" },
          sslType: { type: "string" },
          certificateId: { type: "string" },
          sansToAdd: { type: "integer" },
          contacts: { type: "object" },
          promotionCode: { type: "string" },
          isPremium: { type: "boolean" },
          premiumPrice: { type: "number" },
          estimatedPriceUsd: { type: "number" },
          dryRun: { type: "boolean" },
        },
      },
    });
  }

  return tools;
}

async function dispatchTool(client, name, args) {
  switch (name) {
    case "domains":
      return handleDomains(client, args);
    case "dns":
      return handleDns(client, args);
    case "security":
      return handleSecurity(client, args);
    case "transfers":
      return handleTransfers(client, args);
    case "account":
      return handleAccount(client, args);
    case "billing":
      return handleBilling(client, args);
    default:
      throw new Error(`Unknown tool "${name}"`);
  }
}

async function dispatchRpc(client, msg) {
  if (!msg || typeof msg !== "object" || Array.isArray(msg) || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return { status: 400, body: { jsonrpc: "2.0", id: msg?.id ?? null, error: { code: -32600, message: "Invalid Request" } } };
  }

  const hasId = Object.prototype.hasOwnProperty.call(msg, "id") && msg.id !== undefined;
  const isNotification = !hasId || msg.method.startsWith("notifications/");
  if (isNotification) {
    return { status: 202, body: null };
  }

  const id = msg.id;
  const params = msg.params && typeof msg.params === "object" ? msg.params : {};

  switch (msg.method) {
    case "initialize": {
      const reqVer = typeof params.protocolVersion === "string" ? params.protocolVersion : "";
      const protocolVersion = PROTOCOL_VERSIONS.includes(reqVer) ? reqVer : DEFAULT_PROTOCOL_VERSION;
      return {
        status: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion,
            capabilities: { tools: { listChanged: false } },
            serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
          },
        },
      };
    }

    case "ping":
      return { status: 200, body: { jsonrpc: "2.0", id, result: {} } };

    case "tools/list":
      return { status: 200, body: { jsonrpc: "2.0", id, result: { tools: toolDefinitions(client.policy) } } };

    case "tools/call": {
      const toolName = typeof params.name === "string" ? params.name : "";
      if (!toolName) {
        return {
          status: 200,
          body: { jsonrpc: "2.0", id, error: { code: -32602, message: "Tool name is required" } },
        };
      }
      const toolArgs = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
      try {
        const result = await dispatchTool(client, toolName, toolArgs);
        return {
          status: 200,
          body: {
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text: JSON.stringify(result) }],
              isError: false,
            },
          },
        };
      } catch (err) {
        return {
          status: 200,
          body: {
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text: `Error: ${err.message}` }],
              isError: true,
            },
          },
        };
      }
    }

    default:
      return {
        status: 200,
        body: { jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found" } },
      };
  }
}

// ---------------------------------------------------------------------------
// Cloudflare Worker Entrypoint
// ---------------------------------------------------------------------------

export function createWorker(fetchImpl = globalThis.fetch) {
  return {
    async fetch(request, env = {}) {
      const url = new URL(request.url);

      if (url.pathname === "/health") {
        if (request.method !== "GET") {
          return jsonResponse(405, { error: "Method Not Allowed" }, { Allow: "GET" });
        }
        const hasAuth = typeof env?.MCP_TOKEN === "string" && env.MCP_TOKEN.trim().length > 0;
        return jsonResponse(200, {
          status: "ok",
          serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
          auth: hasAuth ? "enabled" : "disabled",
        });
      }

      if (url.pathname !== "/mcp") {
        return jsonResponse(404, { error: "Not Found" });
      }

      if (request.method !== "POST") {
        return jsonResponse(405, { error: "Method Not Allowed" }, { Allow: "POST" });
      }

      if (!isAuthorized(request, env)) {
        return jsonResponse(
          401,
          { jsonrpc: "2.0", id: null, error: { code: -32001, message: "Unauthorized" } },
          { "WWW-Authenticate": "Bearer" }
        );
      }

      const contentType = (request.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
      if (contentType !== "application/json") {
        return jsonResponse(415, { error: "Unsupported Media Type" });
      }

      const declaredLen = Number(request.headers.get("content-length") || 0);
      if (declaredLen > MAX_BODY_BYTES) {
        return jsonResponse(413, { error: "Payload Too Large" });
      }

      let rawBytes;
      try {
        rawBytes = new Uint8Array(await request.arrayBuffer());
      } catch (err) {
        return jsonResponse(400, {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: `Failed to read body: ${err.message}` },
        });
      }

      if (rawBytes.byteLength > MAX_BODY_BYTES) {
        return jsonResponse(413, { error: "Payload Too Large" });
      }

      let parsed;
      try {
        parsed = JSON.parse(new TextDecoder().decode(rawBytes));
      } catch {
        return jsonResponse(400, {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error" },
        });
      }

      const client = new NamecheapClient(env, fetchImpl);
      const { status, body } = await dispatchRpc(client, parsed);
      if (body === null) {
        return new Response(null, { status, headers: { "Cache-Control": "no-store" } });
      }
      return jsonResponse(status, body);
    },
  };
}

export default createWorker();
