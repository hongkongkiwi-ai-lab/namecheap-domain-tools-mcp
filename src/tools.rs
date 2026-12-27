use roxmltree::Document;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::namecheap::{
    NamecheapClient, child_text, find_child, find_children, node_to_json, split_domain,
};
use crate::security::{
    SecurityPolicy, audit_dns_security, build_security_preset_records, diff_dns_records,
    find_protected_record_impacts,
};
use crate::tools_extra::{
    check_domain_purchase_cap, handle_address_action, handle_billing, handle_security,
    handle_transfers,
};

const CONTACT_ROLES: &[&str] = &["Registrant", "Tech", "Admin", "AuxBilling"];
const CONTACT_FIELDS: &[&str] = &[
    "FirstName",
    "LastName",
    "OrganizationName",
    "JobTitle",
    "Address1",
    "Address2",
    "City",
    "StateProvince",
    "StateProvinceChoice",
    "PostalCode",
    "Country",
    "Phone",
    "PhoneExt",
    "Fax",
    "EmailAddress",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DnsRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    pub name: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mx_pref: Option<u32>,
    #[serde(default = "default_ttl")]
    pub ttl: u32,
    #[serde(default = "default_true")]
    pub is_active: bool,
}

fn default_ttl() -> u32 {
    1800
}

fn default_true() -> bool {
    true
}

pub fn parse_bool(s: Option<&str>) -> bool {
    s.map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false)
}

pub fn arg_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(|v| v.as_str())
}

pub fn arg_u64(args: &Value, key: &str) -> Option<u64> {
    args.get(key).and_then(|v| v.as_u64())
}

pub fn arg_bool(args: &Value, key: &str) -> Option<bool> {
    args.get(key).and_then(|v| v.as_bool())
}

fn flatten_contacts(contacts: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(obj) = contacts.as_object() else {
        return out;
    };

    let is_role_map = CONTACT_ROLES
        .iter()
        .any(|r| obj.contains_key(*r) || obj.contains_key(&r.to_ascii_lowercase()));

    for role in CONTACT_ROLES {
        let src = if is_role_map {
            obj.get(*role)
                .or_else(|| obj.get(&role.to_ascii_lowercase()))
                .or_else(|| obj.get("Registrant"))
                .or_else(|| obj.get("registrant"))
        } else {
            Some(contacts)
        };
        let Some(src_obj) = src.and_then(|v| v.as_object()) else {
            continue;
        };
        for field in CONTACT_FIELDS {
            let camel = format!("{}{}", &field[..1].to_ascii_lowercase(), &field[1..]);
            let val = src_obj.get(*field).or_else(|| src_obj.get(&camel));
            if let Some(v) = val {
                let s = match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                if !s.is_empty() {
                    out.push((format!("{role}{field}"), s));
                }
            }
        }
    }
    out
}

fn parse_contacts_xml(doc: &Document<'_>) -> Value {
    let mut out = Map::new();
    let Some(cmd) = find_child(doc.root_element(), "CommandResponse") else {
        return Value::Object(out);
    };
    let Some(res) = find_child(cmd, "DomainContactsResult") else {
        return Value::Object(out);
    };
    for role in CONTACT_ROLES {
        if let Some(node) = find_child(res, role) {
            let mut role_map = Map::new();
            for field in CONTACT_FIELDS {
                if let Some(val) = child_text(node, field) {
                    role_map.insert((*field).to_string(), Value::String(val));
                }
            }
            out.insert((*role).to_string(), Value::Object(role_map));
        }
    }
    Value::Object(out)
}

struct CurrentDns {
    domain: String,
    sld: String,
    tld: String,
    is_using_our_dns: bool,
    email_type: Option<String>,
    records: Vec<DnsRecord>,
    warnings: Vec<Value>,
}

async fn fetch_dns_hosts(client: &NamecheapClient, raw_domain: &str) -> Result<CurrentDns, String> {
    let parts = split_domain(raw_domain)?;
    let resp = client.call(
        "namecheap.domains.dns.getHosts",
        &[
            ("SLD".to_string(), parts.sld.clone()),
            ("TLD".to_string(), parts.tld.clone()),
        ],
        false,
    ).await?;
    let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
    let cmd = find_child(doc.root_element(), "CommandResponse")
        .ok_or_else(|| "Missing CommandResponse".to_string())?;
    let res = find_child(cmd, "DomainDNSGetHostsResult")
        .ok_or_else(|| "Missing DomainDNSGetHostsResult".to_string())?;

    let records = find_children(res, "host")
        .into_iter()
        .map(|h| DnsRecord {
            host_id: h.attribute("HostId").map(|s| s.to_string()),
            name: h.attribute("Name").unwrap_or("").to_string(),
            record_type: h.attribute("Type").unwrap_or("").to_ascii_uppercase(),
            address: h.attribute("Address").unwrap_or("").to_string(),
            mx_pref: h.attribute("MXPref").and_then(|s| s.parse::<u32>().ok()),
            ttl: h
                .attribute("TTL")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(1800),
            is_active: parse_bool(h.attribute("IsActive").or(Some("true"))),
        })
        .collect();

    Ok(CurrentDns {
        domain: parts.domain,
        sld: parts.sld,
        tld: parts.tld,
        is_using_our_dns: parse_bool(res.attribute("IsUsingOurDNS")),
        email_type: res
            .attribute("EmailType")
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty()),
        records,
        warnings: resp.warnings,
    })
}

async fn write_dns_hosts(
    client: &NamecheapClient,
    sld: &str,
    tld: &str,
    records: &[DnsRecord],
    email_type: Option<&str>,
) -> Result<(bool, Vec<Value>), String> {
    let mut params = vec![
        ("SLD".to_string(), sld.to_string()),
        ("TLD".to_string(), tld.to_string()),
    ];
    if let Some(et) = email_type.filter(|s| !s.is_empty()) {
        params.push(("EmailType".to_string(), et.to_string()));
    }
    for (idx, rec) in records.iter().enumerate() {
        let n = idx + 1;
        let rtype = rec.record_type.to_ascii_uppercase();
        params.push((format!("HostName{n}"), rec.name.clone()));
        params.push((format!("RecordType{n}"), rtype.clone()));
        params.push((format!("Address{n}"), rec.address.clone()));
        params.push((format!("TTL{n}"), rec.ttl.to_string()));
        if rtype == "MX" || rtype == "MXE" || rec.mx_pref.is_some() {
            params.push((
                format!("MXPref{n}"),
                rec.mx_pref.unwrap_or(10).to_string(),
            ));
        }
    }

    let resp = client.call("namecheap.domains.dns.setHosts", &params, true).await?;
    let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
    let is_success = find_child(doc.root_element(), "CommandResponse")
        .and_then(|c| find_child(c, "DomainDNSSetHostsResult"))
        .map(|r| parse_bool(r.attribute("IsSuccess")))
        .unwrap_or(false);
    Ok((is_success, resp.warnings))
}

pub fn merge_dns_records(existing: &[DnsRecord], incoming: &[Value]) -> Result<Vec<DnsRecord>, String> {
    let mut next = existing.to_vec();
    for raw in incoming {
        let rtype = raw
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_uppercase();
        let name = raw
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("@")
            .to_string();
        let Some(address) = raw.get("address").and_then(|v| v.as_str()) else {
            return Err("Each DNS record requires `type`, `name`, and `address`.".to_string());
        };
        if rtype.is_empty() {
            return Err("Each DNS record requires `type`, `name`, and `address`.".to_string());
        }

        let host_id = raw
            .get("hostId")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let append = raw.get("append").and_then(|v| v.as_bool()).unwrap_or(false);
        let ttl = raw.get("ttl").and_then(|v| v.as_u64()).map(|n| n as u32);
        let mx_pref = raw.get("mxPref").and_then(|v| v.as_u64()).map(|n| n as u32);

        let match_idx = if let Some(ref hid) = host_id {
            next.iter().position(|r| r.host_id.as_deref() == Some(hid.as_str()))
        } else if !append {
            next.iter().position(|r| {
                r.record_type.eq_ignore_ascii_case(&rtype) && r.name.eq_ignore_ascii_case(&name)
            })
        } else {
            None
        };

        if let Some(idx) = match_idx {
            let prev = &next[idx];
            let updated = DnsRecord {
                host_id: prev.host_id.clone(),
                name,
                record_type: rtype,
                address: address.to_string(),
                ttl: ttl.unwrap_or(prev.ttl),
                mx_pref: mx_pref.or(prev.mx_pref),
                is_active: prev.is_active,
            };
            next[idx] = updated;
        } else {
            next.push(DnsRecord {
                host_id: None,
                name,
                record_type: rtype,
                address: address.to_string(),
                ttl: ttl.unwrap_or(1800),
                mx_pref,
                is_active: true,
            });
        }
    }
    Ok(next)
}

pub fn filter_deleted_dns_records(
    existing: &[DnsRecord],
    targets: &[Value],
) -> (Vec<DnsRecord>, Vec<DnsRecord>) {
    let mut kept = Vec::new();
    let mut removed = Vec::new();
    for rec in existing {
        let should_delete = targets.iter().any(|t| {
            if let Some(hid) = t.get("hostId").and_then(|v| v.as_str())
                && rec.host_id.as_deref() == Some(hid)
            {
                return true;
            }
            let t_type = t.get("type").and_then(|v| v.as_str());
            let t_name = t.get("name").and_then(|v| v.as_str());
            let t_addr = t.get("address").and_then(|v| v.as_str());
            if t_type.is_none() && t_name.is_none() {
                return false;
            }
            let type_ok = t_type.map(|s| rec.record_type.eq_ignore_ascii_case(s)).unwrap_or(true);
            let name_ok = t_name.map(|s| rec.name.eq_ignore_ascii_case(s)).unwrap_or(true);
            let addr_ok = t_addr.map(|s| rec.address == s).unwrap_or(true);
            type_ok && name_ok && addr_ok
        });
        if should_delete {
            removed.push(rec.clone());
        } else {
            kept.push(rec.clone());
        }
    }
    (kept, removed)
}

pub async fn handle_domains(client: &NamecheapClient, args: &Value) -> Result<Value, String> {
    let action = arg_str(args, "action").ok_or_else(|| "`action` is required.".to_string())?;
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);

    match action {
        "list" => {
            let mut params = vec![
                ("ListType".to_string(), arg_str(args, "listType").unwrap_or("ALL").to_string()),
                ("Page".to_string(), arg_u64(args, "page").unwrap_or(1).to_string()),
                ("PageSize".to_string(), arg_u64(args, "pageSize").unwrap_or(50).to_string()),
            ];
            if let Some(s) = arg_str(args, "search") {
                params.push(("SearchTerm".to_string(), s.to_string()));
            }
            if let Some(s) = arg_str(args, "sortBy") {
                params.push(("SortBy".to_string(), s.to_string()));
            }
            let resp = client.call("namecheap.domains.getList", &params, false).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let cmd = find_child(doc.root_element(), "CommandResponse")
                .ok_or_else(|| "Missing CommandResponse".to_string())?;
            let domains: Vec<Value> = find_child(cmd, "DomainGetListResult")
                .map(|r| {
                    find_children(r, "Domain")
                        .into_iter()
                        .map(|d| {
                            json!({
                                "id": d.attribute("ID"),
                                "name": d.attribute("Name"),
                                "created": d.attribute("Created"),
                                "expires": d.attribute("Expires"),
                                "isExpired": parse_bool(d.attribute("IsExpired")),
                                "isLocked": parse_bool(d.attribute("IsLocked")),
                                "autoRenew": parse_bool(d.attribute("AutoRenew")),
                                "whoisGuard": d.attribute("WhoisGuard"),
                                "isOurDns": parse_bool(d.attribute("IsOurDNS")),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();

            let paging = find_child(cmd, "Paging").map(|p| {
                json!({
                    "totalItems": child_text(p, "TotalItems").and_then(|s| s.parse::<u64>().ok()).unwrap_or(domains.len() as u64),
                    "currentPage": child_text(p, "CurrentPage").and_then(|s| s.parse::<u64>().ok()).unwrap_or(1),
                    "pageSize": child_text(p, "PageSize").and_then(|s| s.parse::<u64>().ok()).unwrap_or(50),
                })
            });

            Ok(json!({ "domains": domains, "paging": paging, "warnings": resp.warnings }))
        }

        "get" => {
            let domain = arg_str(args, "domain").ok_or_else(|| "`domain` is required for action `get`.".to_string())?;
            let resp = client.call(
                "namecheap.domains.getInfo",
                &[("DomainName".to_string(), domain.to_string())],
                false,
            ).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let info = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "DomainGetInfoResult"));

            let mut out = Map::new();
            if let Some(info) = info {
                let dns_details = find_child(info, "DnsDetails");
                let whois = find_child(info, "Whoisguard");
                let domain_details = find_child(info, "DomainDetails");
                let nameservers: Vec<String> = dns_details
                    .map(|d| {
                        find_children(d, "Nameserver")
                            .into_iter()
                            .filter_map(|n| n.text().map(|t| t.trim().to_string()))
                            .collect()
                    })
                    .unwrap_or_default();

                out.insert("domain".into(), json!(info.attribute("DomainName").unwrap_or(domain)));
                out.insert("status".into(), json!(info.attribute("Status")));
                out.insert("owner".into(), json!(info.attribute("OwnerName")));
                out.insert("isOwner".into(), json!(parse_bool(info.attribute("IsOwner"))));
                out.insert("isPremium".into(), json!(parse_bool(info.attribute("IsPremium"))));
                out.insert("createdDate".into(), json!(domain_details.and_then(|d| child_text(d, "CreatedDate"))));
                out.insert("expiredDate".into(), json!(domain_details.and_then(|d| child_text(d, "ExpiredDate"))));
                out.insert("dnsProvider".into(), json!(dns_details.and_then(|d| d.attribute("ProviderType"))));
                out.insert("isUsingOurDns".into(), json!(dns_details.map(|d| parse_bool(d.attribute("IsUsingOurDNS"))).unwrap_or(false)));
                out.insert("nameservers".into(), json!(nameservers));
                if let Some(w) = whois {
                    out.insert(
                        "whoisGuard".into(),
                        json!({
                            "enabled": parse_bool(w.attribute("Enabled")),
                            "expiredDate": child_text(w, "ExpiredDate"),
                        }),
                    );
                }
            }
            out.insert("warnings".into(), json!(resp.warnings));

            if arg_bool(args, "includeLock").unwrap_or(true) {
                match client.call(
                    "namecheap.domains.getRegistrarLock",
                    &[("DomainName".to_string(), domain.to_string())],
                    false,
                ).await {
                    Ok(lock_resp) => {
                        if let Ok(ldoc) = Document::parse(&lock_resp.raw_xml) {
                            let locked = find_child(ldoc.root_element(), "CommandResponse")
                                .and_then(|c| find_child(c, "DomainGetRegistrarLockResult"))
                                .map(|r| parse_bool(r.attribute("RegistrarLockStatus")))
                                .unwrap_or(false);
                            out.insert("registrarLock".into(), json!(locked));
                        }
                    }
                    Err(e) => {
                        out.insert("registrarLockError".into(), json!(e));
                    }
                }
            }

            if arg_bool(args, "includeContacts").unwrap_or(false) {
                let c_resp = client.call(
                    "namecheap.domains.getContacts",
                    &[("DomainName".to_string(), domain.to_string())],
                    false,
                ).await?;
                let c_doc = Document::parse(&c_resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
                out.insert("contacts".into(), parse_contacts_xml(&c_doc));
            }

            Ok(Value::Object(out))
        }

        "check" => {
            let mut list: Vec<String> = Vec::new();
            if let Some(arr) = args.get("domains").and_then(|v| v.as_array()) {
                for v in arr {
                    if let Some(s) = v.as_str() {
                        list.push(s.to_string());
                    }
                }
            } else if let Some(d) = arg_str(args, "domain") {
                list.push(d.to_string());
            }
            if list.is_empty() {
                return Err("Provide `domain` or `domains` array for action `check`.".to_string());
            }
            let resp = client.call(
                "namecheap.domains.check",
                &[("DomainList".to_string(), list.join(","))],
                false,
            ).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let results: Vec<Value> = find_child(doc.root_element(), "CommandResponse")
                .map(|c| {
                    find_children(c, "DomainCheckResult")
                        .into_iter()
                        .map(|r| {
                            json!({
                                "domain": r.attribute("Domain"),
                                "available": parse_bool(r.attribute("Available")),
                                "isPremium": parse_bool(r.attribute("IsPremiumName")),
                                "premiumRegistrationPrice": r.attribute("PremiumRegistrationPrice"),
                                "premiumRenewalPrice": r.attribute("PremiumRenewalPrice"),
                                "icannFee": r.attribute("IcannFee"),
                                "errorNo": r.attribute("ErrorNo").filter(|s| *s != "0"),
                                "description": r.attribute("Description").filter(|s| !s.is_empty()),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            Ok(json!({ "results": results, "warnings": resp.warnings }))
        }

        "tld_list" => {
            let resp = client.call("namecheap.domains.getTldList", &[], false).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let filter = arg_str(args, "search").map(|s| s.to_ascii_lowercase());
            let mut tlds: Vec<Value> = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "Tlds"))
                .map(|r| {
                    find_children(r, "Tld")
                        .into_iter()
                        .filter(|t| {
                            if let Some(ref f) = filter {
                                t.attribute("Name")
                                    .map(|n| n.to_ascii_lowercase().contains(f))
                                    .unwrap_or(false)
                            } else {
                                true
                            }
                        })
                        .map(|t| {
                            json!({
                                "name": t.attribute("Name"),
                                "type": t.attribute("Type"),
                                "minRegisterYears": t.attribute("MinRegisterYears"),
                                "maxRegisterYears": t.attribute("MaxRegisterYears"),
                                "isApiRegisterable": parse_bool(t.attribute("IsApiRegisterable")),
                                "isApiRenewable": parse_bool(t.attribute("IsApiRenewable")),
                                "isApiTransferable": parse_bool(t.attribute("IsApiTransferable")),
                                "isSupportsIDN": parse_bool(t.attribute("IsSupportsIDN")),
                                "isDisableWGAllot": parse_bool(t.attribute("IsDisableWGAllot")),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let limit = arg_u64(args, "pageSize").unwrap_or(100) as usize;
            let total = tlds.len();
            tlds.truncate(limit);
            Ok(json!({ "total": total, "tlds": tlds, "warnings": resp.warnings }))
        }

        "get_nameservers" => {
            let domain = arg_str(args, "domain")
                .ok_or_else(|| "`domain` is required for action `get_nameservers`.".to_string())?;
            let parts = split_domain(domain)?;
            let resp = client.call(
                "namecheap.domains.dns.getList",
                &[("SLD".into(), parts.sld), ("TLD".into(), parts.tld)],
                false,
            ).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let r = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "DomainDNSGetListResult"));
            let nameservers: Vec<String> = r
                .map(|x| {
                    find_children(x, "Nameserver")
                        .into_iter()
                        .filter_map(|n| n.text().map(|t| t.trim().to_string()))
                        .collect()
                })
                .unwrap_or_default();
            Ok(json!({
                "domain": parts.domain,
                "isUsingOurDns": r.map(|x| parse_bool(x.attribute("IsUsingOurDNS"))).unwrap_or(false),
                "isPremiumDns": r.map(|x| parse_bool(x.attribute("IsPremiumDNS"))).unwrap_or(false),
                "nameservers": nameservers,
                "warnings": resp.warnings,
            }))
        }

        "set_nameservers" => {
            let domain = arg_str(args, "domain")
                .ok_or_else(|| "`domain` is required for action `set_nameservers`.".to_string())?;
            client.policy().check_mutation("domains.set_nameservers", Some(domain))?;
            let parts = split_domain(domain)?;
            if arg_bool(args, "default").unwrap_or(false) {
                if dry_run {
                    return Ok(json!({ "dryRun": true, "domain": parts.domain, "mode": "BasicDNS" }));
                }
                let resp = client.call(
                    "namecheap.domains.dns.setDefault",
                    &[("SLD".into(), parts.sld), ("TLD".into(), parts.tld)],
                    false,
                ).await?;
                let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
                let updated = find_child(doc.root_element(), "CommandResponse")
                    .and_then(|c| find_child(c, "DomainDNSSetDefaultResult"))
                    .map(|r| parse_bool(r.attribute("Updated")))
                    .unwrap_or(false);
                return Ok(json!({
                    "domain": parts.domain,
                    "mode": "BasicDNS",
                    "updated": updated,
                    "warnings": resp.warnings,
                }));
            }
            let ns: Vec<String> = args
                .get("nameservers")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            if ns.is_empty() {
                return Err("Provide `nameservers` array or set `default: true` for BasicDNS.".to_string());
            }
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": parts.domain, "mode": "Custom", "nameservers": ns }));
            }
            let resp = client.call(
                "namecheap.domains.dns.setCustom",
                &[
                    ("SLD".into(), parts.sld),
                    ("TLD".into(), parts.tld),
                    ("Nameservers".into(), ns.join(",")),
                ],
                false,
            ).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let updated = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "DomainDNSSetCustomResult"))
                .map(|r| parse_bool(r.attribute("Updated")))
                .unwrap_or(false);
            Ok(json!({
                "domain": parts.domain,
                "mode": "Custom",
                "nameservers": ns,
                "updated": updated,
                "warnings": resp.warnings,
            }))
        }

        "set_lock" => {
            let domain = arg_str(args, "domain")
                .ok_or_else(|| "`domain` and boolean `locked` are required for action `set_lock`.".to_string())?;
            let locked = arg_bool(args, "locked")
                .ok_or_else(|| "`domain` and boolean `locked` are required for action `set_lock`.".to_string())?;
            if locked {
                client.policy().check_mutation("domains.set_lock", Some(domain))?;
            } else {
                client.policy().check_unlock(domain)?;
            }
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "locked": locked }));
            }
            let resp = client.call(
                "namecheap.domains.setRegistrarLock",
                &[
                    ("DomainName".into(), domain.to_string()),
                    ("LockAction".into(), if locked { "LOCK" } else { "UNLOCK" }.to_string()),
                ],
                false,
            ).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let ok = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "DomainSetRegistrarLockResult"))
                .map(|r| parse_bool(r.attribute("IsSuccess")))
                .unwrap_or(false);
            Ok(json!({ "domain": domain, "locked": locked, "isSuccess": ok, "warnings": resp.warnings }))
        }

        "set_contacts" => {
            let domain = arg_str(args, "domain")
                .ok_or_else(|| "`domain` and `contacts` are required for action `set_contacts`.".to_string())?;
            let contacts = args
                .get("contacts")
                .ok_or_else(|| "`domain` and `contacts` are required for action `set_contacts`.".to_string())?;
            client.policy().check_mutation("domains.set_contacts", Some(domain))?;
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "action": "set_contacts" }));
            }
            let mut params = vec![("DomainName".to_string(), domain.to_string())];
            params.extend(flatten_contacts(contacts));
            let resp = client.call("namecheap.domains.setContacts", &params, true).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let ok = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "DomainSetContactResult"))
                .map(|r| parse_bool(r.attribute("IsSuccess")))
                .unwrap_or(false);
            Ok(json!({ "domain": domain, "isSuccess": ok, "warnings": resp.warnings }))
        }

        "ns_create" | "ns_get" | "ns_update" | "ns_delete" => {
            let domain = arg_str(args, "domain")
                .ok_or_else(|| format!("`domain` is required for `{action}`."))?;
            let nameserver = arg_str(args, "nameserver")
                .ok_or_else(|| format!("`nameserver` (e.g. ns1.example.com) is required for `{action}`."))?;
            let parts = split_domain(domain)?;
            let mut params = vec![
                ("SLD".into(), parts.sld),
                ("TLD".into(), parts.tld),
                ("Nameserver".into(), nameserver.to_string()),
            ];
            match action {
                "ns_get" => {
                    let resp = client.call("namecheap.domains.ns.getInfo", &params, false).await?;
                    let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
                    let res = find_child(doc.root_element(), "CommandResponse")
                        .and_then(|c| find_child(c, "DomainNSInfoResult"))
                        .map(node_to_json)
                        .unwrap_or(Value::Null);
                    Ok(json!({ "nameserver": res, "warnings": resp.warnings }))
                }
                "ns_create" => {
                    let ip = arg_str(args, "ip")
                        .ok_or_else(|| "`ip` is required for `ns_create`.".to_string())?;
                    client.policy().check_mutation("domains.ns_create", Some(domain))?;
                    if dry_run {
                        return Ok(json!({ "dryRun": true, "action": "ns_create", "domain": domain, "nameserver": nameserver, "ip": ip }));
                    }
                    params.push(("IP".into(), ip.to_string()));
                    let resp = client.call("namecheap.domains.ns.create", &params, true).await?;
                    let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
                    let res = find_child(doc.root_element(), "CommandResponse")
                        .and_then(|c| find_child(c, "DomainNSCreateResult"))
                        .map(node_to_json)
                        .unwrap_or(Value::Null);
                    Ok(json!({ "result": res, "warnings": resp.warnings }))
                }
                "ns_update" => {
                    let old_ip = arg_str(args, "oldIp")
                        .ok_or_else(|| "`oldIp` is required for `ns_update`.".to_string())?;
                    let ip = arg_str(args, "ip")
                        .ok_or_else(|| "`ip` is required for `ns_update`.".to_string())?;
                    client.policy().check_mutation("domains.ns_update", Some(domain))?;
                    if dry_run {
                        return Ok(json!({ "dryRun": true, "action": "ns_update", "domain": domain, "nameserver": nameserver, "oldIp": old_ip, "ip": ip }));
                    }
                    params.push(("OldIP".into(), old_ip.to_string()));
                    params.push(("IP".into(), ip.to_string()));
                    let resp = client.call("namecheap.domains.ns.update", &params, true).await?;
                    let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
                    let res = find_child(doc.root_element(), "CommandResponse")
                        .and_then(|c| find_child(c, "DomainNSUpdateResult"))
                        .map(node_to_json)
                        .unwrap_or(Value::Null);
                    Ok(json!({ "result": res, "warnings": resp.warnings }))
                }
                _ => {
                    client.policy().check_mutation("domains.ns_delete", Some(domain))?;
                    if dry_run {
                        return Ok(json!({ "dryRun": true, "action": "ns_delete", "domain": domain, "nameserver": nameserver }));
                    }
                    let resp = client.call("namecheap.domains.ns.delete", &params, true).await?;
                    let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
                    let res = find_child(doc.root_element(), "CommandResponse")
                        .and_then(|c| find_child(c, "DomainNSDeleteResult"))
                        .map(node_to_json)
                        .unwrap_or(Value::Null);
                    Ok(json!({ "result": res, "warnings": resp.warnings }))
                }
            }
        }

        "register" => {
            let domain = arg_str(args, "domain")
                .ok_or_else(|| "`domain` is required for action `register`.".to_string())?;
            let years = arg_u64(args, "years").unwrap_or(1);
            let explicit_price = arg_str(args, "premiumPrice").and_then(|s| s.parse::<f64>().ok());
            let est = check_domain_purchase_cap(client, "domains.register", domain, "REGISTER", years, explicit_price).await?;
            if dry_run {
                return Ok(json!({
                    "dryRun": true,
                    "action": "register",
                    "domain": domain,
                    "years": years,
                    "estimatedUsd": est,
                }));
            }

            let contacts = if let Some(c) = args.get("contacts") {
                c.clone()
            } else {
                let template = if let Some(t) = arg_str(args, "contactTemplateDomain") {
                    t.to_string()
                } else {
                    let list = Box::pin(handle_domains(client, &json!({ "action": "list", "pageSize": 10 }))).await?;
                    list.get("domains")
                        .and_then(|v| v.as_array())
                        .and_then(|arr| arr.first())
                        .and_then(|d| d.get("name"))
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                        .ok_or_else(|| {
                            "No `contacts` provided and no existing domain found to copy contacts from. Pass `contacts` explicitly."
                                .to_string()
                        })?
                };
                let c_resp = client.call(
                    "namecheap.domains.getContacts",
                    &[("DomainName".into(), template)],
                    false,
                ).await?;
                let c_doc = Document::parse(&c_resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
                parse_contacts_xml(&c_doc)
            };

            let wg = if arg_bool(args, "whoisGuard") == Some(false) { "no" } else { "yes" };
            let mut params = vec![
                ("DomainName".into(), domain.to_string()),
                ("Years".into(), arg_u64(args, "years").unwrap_or(1).to_string()),
                ("AddFreeWhoisguard".into(), wg.to_string()),
                ("WGEnabled".into(), wg.to_string()),
            ];
            if let Some(p) = arg_str(args, "promotionCode") {
                params.push(("PromotionCode".into(), p.to_string()));
            }
            if let Some(arr) = args.get("nameservers").and_then(|v| v.as_array()) {
                let ns: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
                if !ns.is_empty() {
                    params.push(("Nameservers".into(), ns.join(",")));
                }
            }
            if arg_bool(args, "isPremium") == Some(true) {
                params.push(("IsPremiumDomain".into(), "true".to_string()));
            }
            if let Some(p) = arg_str(args, "premiumPrice") {
                params.push(("PremiumPrice".into(), p.to_string()));
            }
            params.extend(flatten_contacts(&contacts));

            let resp = client.call("namecheap.domains.create", &params, true).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let r = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "DomainCreateResult"));
            Ok(json!({
                "domain": r.and_then(|x| x.attribute("Domain")).unwrap_or(domain),
                "registered": r.map(|x| parse_bool(x.attribute("Registered"))).unwrap_or(false),
                "chargedAmount": r.and_then(|x| x.attribute("ChargedAmount")),
                "domainId": r.and_then(|x| x.attribute("DomainID")),
                "orderId": r.and_then(|x| x.attribute("OrderID")),
                "transactionId": r.and_then(|x| x.attribute("TransactionID")),
                "warnings": resp.warnings,
            }))
        }

        "renew" => {
            let domain = arg_str(args, "domain")
                .ok_or_else(|| "`domain` is required for action `renew`.".to_string())?;
            let years = arg_u64(args, "years").unwrap_or(1);
            let explicit_price = arg_str(args, "premiumPrice").and_then(|s| s.parse::<f64>().ok());
            let est = check_domain_purchase_cap(client, "domains.renew", domain, "RENEW", years, explicit_price).await?;
            if dry_run {
                return Ok(json!({
                    "dryRun": true,
                    "action": "renew",
                    "domain": domain,
                    "years": years,
                    "estimatedUsd": est,
                }));
            }
            let mut params = vec![
                ("DomainName".into(), domain.to_string()),
                ("Years".into(), years.to_string()),
            ];
            if let Some(p) = arg_str(args, "promotionCode") {
                params.push(("PromotionCode".into(), p.to_string()));
            }
            if arg_bool(args, "isPremium") == Some(true) {
                params.push(("IsPremiumDomain".into(), "true".to_string()));
            }
            if let Some(p) = arg_str(args, "premiumPrice") {
                params.push(("PremiumPrice".into(), p.to_string()));
            }
            let resp = client.call("namecheap.domains.renew", &params, true).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let r = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "DomainRenewResult"));
            Ok(json!({
                "domain": r.and_then(|x| x.attribute("DomainName")).unwrap_or(domain),
                "renewed": r.map(|x| parse_bool(x.attribute("Renew"))).unwrap_or(false),
                "chargedAmount": r.and_then(|x| x.attribute("ChargedAmount")),
                "orderId": r.and_then(|x| x.attribute("OrderID")),
                "transactionId": r.and_then(|x| x.attribute("TransactionID")),
                "warnings": resp.warnings,
            }))
        }

        "reactivate" => {
            let domain = arg_str(args, "domain")
                .ok_or_else(|| "`domain` is required for action `reactivate`.".to_string())?;
            let years = arg_u64(args, "years").unwrap_or(1);
            let explicit_price = arg_str(args, "premiumPrice").and_then(|s| s.parse::<f64>().ok());
            let est = check_domain_purchase_cap(client, "domains.reactivate", domain, "REACTIVATE", years, explicit_price).await?;
            if dry_run {
                return Ok(json!({
                    "dryRun": true,
                    "action": "reactivate",
                    "domain": domain,
                    "years": years,
                    "estimatedUsd": est,
                }));
            }
            let mut params = vec![
                ("DomainName".into(), domain.to_string()),
                ("YearsToAdd".into(), years.to_string()),
            ];
            if let Some(p) = arg_str(args, "promotionCode") {
                params.push(("PromotionCode".into(), p.to_string()));
            }
            if arg_bool(args, "isPremium") == Some(true) {
                params.push(("IsPremiumDomain".into(), "true".to_string()));
            }
            if let Some(p) = arg_str(args, "premiumPrice") {
                params.push(("PremiumPrice".into(), p.to_string()));
            }
            let resp = client.call("namecheap.domains.reactivate", &params, true).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let r = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "DomainReactivateResult"));
            Ok(json!({
                "domain": r.and_then(|x| x.attribute("Domain")).unwrap_or(domain),
                "isSuccess": r.map(|x| parse_bool(x.attribute("IsSuccess"))).unwrap_or(false),
                "chargedAmount": r.and_then(|x| x.attribute("ChargedAmount")),
                "orderId": r.and_then(|x| x.attribute("OrderID")),
                "transactionId": r.and_then(|x| x.attribute("TransactionID")),
                "warnings": resp.warnings,
            }))
        }

        other => Err(format!("Unknown domains action \"{other}\".")),
    }
}

async fn handle_dns(client: &NamecheapClient, args: &Value) -> Result<Value, String> {
    let action = arg_str(args, "action").ok_or_else(|| "`action` is required.".to_string())?;
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);
    let force = arg_bool(args, "force").unwrap_or(false);

    if action == "list_backups" {
        let domain_filter = arg_str(args, "domain");
        let backups = client.policy().list_dns_backups(domain_filter)?;
        return Ok(json!({ "backups": backups }));
    }

    if action == "restore_backup" {
        let backup_ref = arg_str(args, "backupId")
            .or_else(|| arg_str(args, "backupPath"))
            .ok_or_else(|| "`backupId` (or `backupPath`) is required for `restore_backup`.".to_string())?;
        let backup = client.policy().load_dns_backup(backup_ref)?;
        let domain = arg_str(args, "domain").unwrap_or(&backup.domain);
        client.policy().check_dns_write("dns.restore_backup", domain, false)?;
        let current = fetch_dns_hosts(client, domain).await?;
        let diff = diff_dns_records(&current.records, &backup.records);
        let protected = find_protected_record_impacts(&current.records, &backup.records);
        if dry_run {
            return Ok(json!({
                "dryRun": true,
                "domain": current.domain,
                "backupId": backup.id,
                "diff": diff,
                "protectedImpacts": protected,
            }));
        }
        if !protected.is_empty() && !force {
            return Err(format!(
                "Restore would modify/remove {} protected DNS record(s). Re-run with `force: true` to confirm, or `dryRun: true` to inspect.",
                protected.len()
            ));
        }
        let pre_backup = client
            .policy()
            .backup_dns_zone(&current.domain, current.email_type.as_deref(), &current.records)?;
        let email_type = arg_str(args, "emailType")
            .map(|s| s.to_string())
            .or(backup.email_type)
            .or(current.email_type);
        let (ok, warnings) = write_dns_hosts(
            client,
            &current.sld,
            &current.tld,
            &backup.records,
            email_type.as_deref(),
        ).await?;
        return Ok(json!({
            "domain": current.domain,
            "restoredFrom": backup.id,
            "preRestoreBackup": pre_backup,
            "isSuccess": ok,
            "emailType": email_type,
            "recordCount": backup.records.len(),
            "diff": diff,
            "warnings": warnings,
        }));
    }

    let domain = arg_str(args, "domain").ok_or_else(|| "`domain` is required for `dns`.".to_string())?;

    match action {
        "get" => {
            let current = fetch_dns_hosts(client, domain).await?;
            Ok(json!({
                "domain": current.domain,
                "isUsingOurDns": current.is_using_our_dns,
                "emailType": current.email_type,
                "records": current.records,
                "warnings": current.warnings,
            }))
        }

        "security_audit" => {
            let current = fetch_dns_hosts(client, domain).await?;
            let mut audit = audit_dns_security(&current.domain, &current.records);
            if let Some(obj) = audit.as_object_mut() {
                obj.insert("isUsingOurDns".into(), json!(current.is_using_our_dns));
                obj.insert("emailType".into(), json!(current.email_type));
                obj.insert("warnings".into(), json!(current.warnings));
            }
            Ok(audit)
        }

        "apply_security_preset" => {
            let preset = arg_str(args, "preset")
                .ok_or_else(|| "`preset` (`caa`, `spf`, `dmarc`, or `parked_email`) is required.".to_string())?;
            client.policy().check_dns_write("dns.apply_security_preset", domain, false)?;
            let incoming = build_security_preset_records(domain, preset, args)?;
            let current = fetch_dns_hosts(client, domain).await?;
            let merged = merge_dns_records(&current.records, &incoming)?;
            let diff = diff_dns_records(&current.records, &merged);
            let protected = find_protected_record_impacts(&current.records, &merged);
            if dry_run {
                return Ok(json!({
                    "dryRun": true,
                    "domain": current.domain,
                    "preset": preset,
                    "plannedRecords": incoming,
                    "diff": diff,
                    "protectedImpacts": protected,
                }));
            }
            if !protected.is_empty() && !force {
                return Err(format!(
                    "Preset `{preset}` would modify/remove {} protected DNS record(s). Re-run with `force: true` to confirm, or `dryRun: true` to inspect.",
                    protected.len()
                ));
            }
            let backup_path = client
                .policy()
                .backup_dns_zone(&current.domain, current.email_type.as_deref(), &current.records)?;
            let email_type = arg_str(args, "emailType")
                .map(|s| s.to_string())
                .or(current.email_type);
            let (ok, warnings) = write_dns_hosts(
                client,
                &current.sld,
                &current.tld,
                &merged,
                email_type.as_deref(),
            ).await?;
            Ok(json!({
                "domain": current.domain,
                "preset": preset,
                "isSuccess": ok,
                "backupPath": backup_path,
                "diff": diff,
                "recordCount": merged.len(),
                "warnings": warnings,
            }))
        }

        "set" => {
            client.policy().check_dns_write("dns.set", domain, false)?;
            let incoming: Vec<Value> = if let Some(arr) = args.get("records").and_then(|v| v.as_array()) {
                arr.clone()
            } else if let Some(rec) = args.get("record") {
                vec![rec.clone()]
            } else {
                return Err("Provide `record` or `records` array for `dns` action `set`.".to_string());
            };
            if incoming.is_empty() {
                return Err("Provide `record` or `records` array for `dns` action `set`.".to_string());
            }
            let current = fetch_dns_hosts(client, domain).await?;
            let merged = merge_dns_records(&current.records, &incoming)?;
            let diff = diff_dns_records(&current.records, &merged);
            let protected = find_protected_record_impacts(&current.records, &merged);
            if dry_run {
                return Ok(json!({
                    "dryRun": true,
                    "domain": current.domain,
                    "diff": diff,
                    "protectedImpacts": protected,
                }));
            }
            if !protected.is_empty() && !force {
                return Err(format!(
                    "Action `dns.set` would modify/remove {} protected DNS record(s) (MX/NS/SPF/DMARC/DKIM/CAA). Re-run with `force: true` to confirm, or `dryRun: true` to inspect.",
                    protected.len()
                ));
            }
            let backup_path = client
                .policy()
                .backup_dns_zone(&current.domain, current.email_type.as_deref(), &current.records)?;
            let email_type = arg_str(args, "emailType")
                .map(|s| s.to_string())
                .or(current.email_type);
            let (ok, warnings) = write_dns_hosts(
                client,
                &current.sld,
                &current.tld,
                &merged,
                email_type.as_deref(),
            ).await?;
            Ok(json!({
                "domain": current.domain,
                "isSuccess": ok,
                "emailType": email_type,
                "backupPath": backup_path,
                "recordCount": merged.len(),
                "records": merged,
                "diff": diff,
                "warnings": warnings,
            }))
        }

        "delete" => {
            client.policy().check_dns_write("dns.delete", domain, false)?;
            let targets: Vec<Value> = if let Some(arr) = args.get("records").and_then(|v| v.as_array()) {
                arr.clone()
            } else if let Some(rec) = args.get("record") {
                vec![rec.clone()]
            } else if args.get("hostId").is_some() || args.get("name").is_some() || args.get("type").is_some() {
                vec![json!({
                    "hostId": args.get("hostId"),
                    "name": args.get("name"),
                    "type": args.get("type"),
                    "address": args.get("address"),
                })]
            } else {
                return Err("Provide `hostId`, `name`/`type`, `record`, or `records` to delete.".to_string());
            };

            let current = fetch_dns_hosts(client, domain).await?;
            let (kept, removed) = filter_deleted_dns_records(&current.records, &targets);
            if removed.is_empty() {
                return Ok(json!({
                    "domain": current.domain,
                    "isSuccess": true,
                    "removedCount": 0,
                    "message": "No matching DNS records found; zone unchanged.",
                }));
            }
            let diff = diff_dns_records(&current.records, &kept);
            let protected = find_protected_record_impacts(&current.records, &kept);
            if dry_run {
                return Ok(json!({
                    "dryRun": true,
                    "domain": current.domain,
                    "removedCount": removed.len(),
                    "removed": removed,
                    "protectedImpacts": protected,
                    "diff": diff,
                }));
            }
            if !protected.is_empty() && !force {
                return Err(format!(
                    "Action `dns.delete` would remove {} protected DNS record(s) (MX/NS/SPF/DMARC/DKIM/CAA). Re-run with `force: true` to confirm, or `dryRun: true` to inspect.",
                    protected.len()
                ));
            }
            let backup_path = client
                .policy()
                .backup_dns_zone(&current.domain, current.email_type.as_deref(), &current.records)?;
            let email_type = arg_str(args, "emailType")
                .map(|s| s.to_string())
                .or(current.email_type);
            let (ok, warnings) = write_dns_hosts(
                client,
                &current.sld,
                &current.tld,
                &kept,
                email_type.as_deref(),
            ).await?;
            Ok(json!({
                "domain": current.domain,
                "isSuccess": ok,
                "emailType": email_type,
                "backupPath": backup_path,
                "removedCount": removed.len(),
                "removed": removed,
                "remainingCount": kept.len(),
                "warnings": warnings,
            }))
        }

        "replace" => {
            client.policy().check_dns_write("dns.replace", domain, true)?;
            let raw_records = args
                .get("records")
                .and_then(|v| v.as_array())
                .ok_or_else(|| "`records` array is required for `dns` action `replace`.".to_string())?;
            let records = merge_dns_records(&[], raw_records)?;
            let current = fetch_dns_hosts(client, domain).await?;
            let diff = diff_dns_records(&current.records, &records);
            let protected = find_protected_record_impacts(&current.records, &records);
            if dry_run {
                return Ok(json!({
                    "dryRun": true,
                    "domain": current.domain,
                    "diff": diff,
                    "protectedImpacts": protected,
                }));
            }
            if !protected.is_empty() && !force {
                return Err(format!(
                    "Action `dns.replace` would modify/remove {} protected DNS record(s). Re-run with `force: true` to confirm, or `dryRun: true` to inspect.",
                    protected.len()
                ));
            }
            let backup_path = client
                .policy()
                .backup_dns_zone(&current.domain, current.email_type.as_deref(), &current.records)?;
            let email_type = arg_str(args, "emailType")
                .map(|s| s.to_string())
                .or(current.email_type);
            let (ok, warnings) = write_dns_hosts(
                client,
                &current.sld,
                &current.tld,
                &records,
                email_type.as_deref(),
            ).await?;
            Ok(json!({
                "domain": current.domain,
                "isSuccess": ok,
                "emailType": email_type,
                "backupPath": backup_path,
                "recordCount": records.len(),
                "diff": diff,
                "warnings": warnings,
            }))
        }

        "get_email_forwarding" => {
            let resp = client.call(
                "namecheap.domains.dns.getEmailForwarding",
                &[("DomainName".into(), domain.to_string())],
                false,
            ).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let rules: Vec<Value> = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "DomainDNSGetEmailForwardingResult"))
                .map(|r| {
                    find_children(r, "forward")
                        .into_iter()
                        .map(|f| {
                            json!({
                                "mailbox": f.attribute("mailbox"),
                                "forwardTo": f.text().unwrap_or("").trim(),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            Ok(json!({ "domain": domain, "rules": rules, "warnings": resp.warnings }))
        }

        "set_email_forwarding" => {
            client.policy().check_dns_write("dns.set_email_forwarding", domain, false)?;
            let rules = args
                .get("rules")
                .and_then(|v| v.as_array())
                .ok_or_else(|| {
                    "`rules` array of { mailbox, forwardTo } is required for `set_email_forwarding`."
                        .to_string()
                })?;
            let mut params = vec![("DomainName".into(), domain.to_string())];
            for (idx, rule) in rules.iter().enumerate() {
                let n = idx + 1;
                let mb = rule
                    .get("mailbox")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Each rule requires `mailbox` and `forwardTo`.".to_string())?;
                let ft = rule
                    .get("forwardTo")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Each rule requires `mailbox` and `forwardTo`.".to_string())?;
                params.push((format!("MailBox{n}"), mb.to_string()));
                params.push((format!("ForwardTo{n}"), ft.to_string()));
            }
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "ruleCount": rules.len(), "rules": rules }));
            }
            let resp = client.call("namecheap.domains.dns.setEmailForwarding", &params, true).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let ok = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "DomainDNSSetEmailForwardingResult"))
                .map(|r| parse_bool(r.attribute("IsSuccess")))
                .unwrap_or(false);
            Ok(json!({
                "domain": domain,
                "isSuccess": ok,
                "ruleCount": rules.len(),
                "warnings": resp.warnings,
            }))
        }

        other => Err(format!("Unknown dns action \"{other}\".")),
    }
}

async fn handle_account(client: &NamecheapClient, args: &Value) -> Result<Value, String> {
    let action = arg_str(args, "action").ok_or_else(|| "`action` is required.".to_string())?;

    match action {
        "security_policy" => Ok(client.policy().summary()),
        "address_list" | "address_get" | "address_create" | "address_update" | "address_delete" | "address_set_default" => {
            handle_address_action(client, action, args).await
        }
        "balances" => {
            let resp = client.call("namecheap.users.getBalances", &[], false).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let r = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "UserGetBalancesResult"));
            Ok(json!({
                "currency": r.and_then(|x| x.attribute("Currency")),
                "availableBalance": r.and_then(|x| x.attribute("AvailableBalance")),
                "accountBalance": r.and_then(|x| x.attribute("AccountBalance")),
                "earnedAmount": r.and_then(|x| x.attribute("EarnedAmount")),
                "withheldAmount": r.and_then(|x| x.attribute("WithheldAmount")),
                "fundsRequiredForAutoRenew": r.and_then(|x| x.attribute("FundsRequiredForAutoRenew")),
                "warnings": resp.warnings,
            }))
        }

        "pricing" => {
            let mut params = vec![
                ("ProductType".into(), arg_str(args, "productType").unwrap_or("DOMAIN").to_string()),
                ("ProductCategory".into(), arg_str(args, "productCategory").unwrap_or("DOMAINS").to_string()),
                ("ActionName".into(), arg_str(args, "actionName").unwrap_or("REGISTER").to_string()),
            ];
            if let Some(p) = arg_str(args, "tld").or_else(|| arg_str(args, "productName")) {
                params.push(("ProductName".into(), p.to_string()));
            }
            let resp = client.call("namecheap.users.getPricing", &params, false).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let pricing = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "UserGetPricingResult"))
                .map(node_to_json)
                .unwrap_or(Value::Null);
            Ok(json!({ "pricing": pricing, "warnings": resp.warnings }))
        }

        "ssl_list" => {
            let mut params = vec![
                ("ListType".into(), arg_str(args, "listType").unwrap_or("ALL").to_string()),
                ("Page".into(), arg_u64(args, "page").unwrap_or(1).to_string()),
                ("PageSize".into(), arg_u64(args, "pageSize").unwrap_or(20).to_string()),
            ];
            if let Some(s) = arg_str(args, "search") {
                params.push(("SearchTerm".into(), s.to_string()));
            }
            let resp = client.call("namecheap.ssl.getList", &params, false).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let certs: Vec<Value> = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "SSLListResult"))
                .map(|r| find_children(r, "SSL").into_iter().map(node_to_json).collect())
                .unwrap_or_default();
            Ok(json!({ "certificates": certs, "warnings": resp.warnings }))
        }

        other => Err(format!("Unknown account action \"{other}\".")),
    }
}

pub async fn dispatch_tool(client: &NamecheapClient, name: &str, args: &Value) -> Result<Value, String> {
    let action = arg_str(args, "action").unwrap_or("");
    let domain = arg_str(args, "domain");
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);

    if !action.is_empty()
        && let Err(e) = client.policy().check_action_allowed(name, action)
    {
        client.policy().write_audit(name, action, domain, dry_run, false, Some(&e));
        return Err(e);
    }

    let result = match name {
        "domains" => handle_domains(client, args).await,
        "dns" => handle_dns(client, args).await,
        "security" => handle_security(client, args).await,
        "transfers" => handle_transfers(client, args).await,
        "account" => handle_account(client, args).await,
        "billing" => handle_billing(client, args).await,
        other => Err(format!("Unknown tool \"{other}\".")),
    };

    match &result {
        Ok(_) => client.policy().write_audit(name, action, domain, dry_run, true, None),
        Err(e) => client.policy().write_audit(name, action, domain, dry_run, false, Some(e)),
    }
    result
}

pub fn tool_definitions(policy: &SecurityPolicy) -> Value {
    let mut tools: Vec<Value> = Vec::new();

    let domains_actions = policy.exposed_actions_for_tool("domains");
    if !domains_actions.is_empty() {
        let ro = policy.tool_is_read_only("domains");
        let dest = policy.tool_has_destructive("domains");
        tools.push(json!({
            "name": "domains",
            "description": "Manage Namecheap domains: list, get (info/lock/contacts), check availability & premium pricing, tld_list, get_nameservers, set_nameservers, set_lock, set_contacts, glue NS (ns_create/ns_get/ns_update/ns_delete), and (when paid mode is enabled) register, renew, reactivate. Supports dryRun: true on mutations.",
            "annotations": {
                "readOnlyHint": ro,
                "destructiveHint": dest,
                "idempotentHint": ro,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": domains_actions },
                    "domain": { "type": "string", "description": "Domain name (e.g. example.com)." },
                    "domains": { "type": "array", "items": { "type": "string" }, "description": "List of domains for `check`." },
                    "listType": { "type": "string", "enum": ["ALL", "EXPIRING", "EXPIRED"] },
                    "search": { "type": "string", "description": "Search term for `list` or `tld_list`." },
                    "page": { "type": "integer", "minimum": 1 },
                    "pageSize": { "type": "integer", "minimum": 10, "maximum": 100 },
                    "sortBy": { "type": "string" },
                    "includeLock": { "type": "boolean", "description": "Include registrar lock status in `get` (default true)." },
                    "includeContacts": { "type": "boolean", "description": "Include domain contacts in `get` (default false)." },
                    "default": { "type": "boolean", "description": "Use Namecheap BasicDNS in `set_nameservers`." },
                    "nameservers": { "type": "array", "items": { "type": "string" }, "description": "Custom nameservers for `set_nameservers` or `register`." },
                    "nameserver": { "type": "string", "description": "Glue nameserver hostname (e.g. ns1.example.com) for `ns_*` actions." },
                    "ip": { "type": "string", "description": "IPv4 address for `ns_create` or `ns_update`." },
                    "oldIp": { "type": "string", "description": "Previous IPv4 address for `ns_update`." },
                    "locked": { "type": "boolean", "description": "Target registrar lock state for `set_lock`. Unlocking requires NAMECHEAP_ALLOW_UNLOCK=1." },
                    "contacts": { "type": "object", "description": "Single contact object or role-keyed { Registrant, Tech, Admin, AuxBilling }." },
                    "contactTemplateDomain": { "type": "string", "description": "Existing domain to copy contacts from during `register` when `contacts` is omitted." },
                    "years": { "type": "integer", "minimum": 1, "maximum": 10 },
                    "whoisGuard": { "type": "boolean", "description": "Enable free WhoisGuard on `register` (default true)." },
                    "promotionCode": { "type": "string" },
                    "isPremium": { "type": "boolean" },
                    "premiumPrice": { "type": "string" },
                    "dryRun": { "type": "boolean", "description": "Preview mutation without calling Namecheap write API." }
                }
            }
        }));
    }

    let dns_actions = policy.exposed_actions_for_tool("dns");
    if !dns_actions.is_empty() {
        let ro = policy.tool_is_read_only("dns");
        let dest = policy.tool_has_destructive("dns");
        tools.push(json!({
            "name": "dns",
            "description": "Manage Namecheap DNS host records, email forwarding, security audits (SPF/DMARC/DKIM/CAA/MTA-STS), security presets, and automatic local zone backups/restore. Writes support dryRun: true and protect root MX/NS/SPF/DMARC/DKIM/CAA unless force: true.",
            "annotations": {
                "readOnlyHint": ro,
                "destructiveHint": dest,
                "idempotentHint": ro,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": dns_actions },
                    "domain": { "type": "string", "description": "Domain name (e.g. example.com). Optional for `list_backups`." },
                    "emailType": { "type": "string", "enum": ["NONE", "MXE", "MX", "FWD", "OX", "GMAIL"] },
                    "record": { "type": "object", "description": "Single DNS record for `set` or `delete`: { hostId?, name, type, address, ttl?, mxPref?, append? }." },
                    "records": { "type": "array", "items": { "type": "object" }, "description": "Array of DNS records for `set`, `delete`, or `replace`." },
                    "hostId": { "type": "string" },
                    "name": { "type": "string" },
                    "type": { "type": "string" },
                    "address": { "type": "string" },
                    "rules": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["mailbox", "forwardTo"],
                            "properties": {
                                "mailbox": { "type": "string" },
                                "forwardTo": { "type": "string" }
                            }
                        }
                    },
                    "preset": { "type": "string", "enum": ["caa", "spf", "dmarc", "parked_email"], "description": "Security record preset for `apply_security_preset`." },
                    "ca": { "type": "string", "description": "CA domain for `caa` preset (default letsencrypt.org)." },
                    "issuewild": { "type": "string", "description": "Optional wildcard CA for `caa` preset." },
                    "iodef": { "type": "string", "description": "Optional CAA reporting URI." },
                    "includes": { "type": "array", "items": { "type": "string" }, "description": "SPF include domains for `spf` preset." },
                    "qualifier": { "type": "string", "enum": ["-all", "~all"], "description": "SPF qualifier (default ~all)." },
                    "policy": { "type": "string", "enum": ["none", "quarantine", "reject"], "description": "DMARC policy (default quarantine)." },
                    "pct": { "type": "integer", "minimum": 1, "maximum": 100 },
                    "rua": { "type": "string", "description": "DMARC aggregate report email/URI." },
                    "ruf": { "type": "string", "description": "DMARC forensic report email/URI." },
                    "backupId": { "type": "string", "description": "Backup ID or path for `restore_backup`." },
                    "dryRun": { "type": "boolean", "description": "Preview DNS diff & protected-record impacts without writing." },
                    "force": { "type": "boolean", "description": "Confirm modifying/removing protected records (MX/NS/SPF/DMARC/DKIM/CAA)." }
                }
            }
        }));
    }

    let sec_actions = policy.exposed_actions_for_tool("security");
    if !sec_actions.is_empty() {
        let ro = policy.tool_is_read_only("security");
        let dest = policy.tool_has_destructive("security");
        tools.push(json!({
            "name": "security",
            "description": "Free Namecheap domain security management: WhoisGuard privacy (list/enable/disable/allot/unallot/change_email) and SSL certificate lifecycle (ssl_list/ssl_get/ssl_activate/ssl_reissue/ssl_revoke/ssl_parse_csr/ssl_approver_emails/ssl_resend_approver_email). Paid SSL/WhoisGuard purchases live in `billing`.",
            "annotations": {
                "readOnlyHint": ro,
                "destructiveHint": dest,
                "idempotentHint": ro,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": sec_actions },
                    "domain": { "type": "string" },
                    "whoisguardId": { "type": "string" },
                    "forwardedToEmail": { "type": "string" },
                    "enableWg": { "type": "boolean" },
                    "certificateId": { "type": "string" },
                    "certificateType": { "type": "string" },
                    "csr": { "type": "string" },
                    "adminEmailAddress": { "type": "string" },
                    "approverEmail": { "type": "string" },
                    "webServerType": { "type": "string" },
                    "httpDcValidation": { "type": "boolean" },
                    "dnsDcValidation": { "type": "boolean" },
                    "returnCertificate": { "type": "boolean" },
                    "returnType": { "type": "string", "enum": ["individual", "pkcs7"] },
                    "listType": { "type": "string" },
                    "search": { "type": "string" },
                    "page": { "type": "integer", "minimum": 1 },
                    "pageSize": { "type": "integer", "minimum": 1, "maximum": 100 },
                    "dryRun": { "type": "boolean" }
                }
            }
        }));
    }

    let tr_actions = policy.exposed_actions_for_tool("transfers");
    if !tr_actions.is_empty() {
        let ro = policy.tool_is_read_only("transfers");
        let dest = policy.tool_has_destructive("transfers");
        tools.push(json!({
            "name": "transfers",
            "description": "Manage Namecheap inbound domain transfers: list, get_status, update_status (free), and create (paid, requires NAMECHEAP_ALLOW_TRANSFER=1 or paid mode).",
            "annotations": {
                "readOnlyHint": ro,
                "destructiveHint": dest,
                "idempotentHint": ro,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": tr_actions },
                    "transferId": { "type": "string" },
                    "resubmit": { "type": "boolean" },
                    "domain": { "type": "string" },
                    "eppCode": { "type": "string" },
                    "years": { "type": "integer", "minimum": 1, "maximum": 10 },
                    "whoisGuard": { "type": "boolean" },
                    "promotionCode": { "type": "string" },
                    "isPremium": { "type": "boolean" },
                    "premiumPrice": { "type": "string" },
                    "listType": { "type": "string", "enum": ["ALL", "INPROGRESS", "CANCELLED", "COMPLETED"] },
                    "search": { "type": "string" },
                    "sortBy": { "type": "string" },
                    "page": { "type": "integer", "minimum": 1 },
                    "pageSize": { "type": "integer", "minimum": 1, "maximum": 100 },
                    "dryRun": { "type": "boolean" }
                }
            }
        }));
    }

    let acc_actions = policy.exposed_actions_for_tool("account");
    if !acc_actions.is_empty() {
        let ro = policy.tool_is_read_only("account");
        let dest = policy.tool_has_destructive("account");
        tools.push(json!({
            "name": "account",
            "description": "Namecheap account utilities (all free): check balances, query TLD/SSL pricing, inspect active security_policy, list SSL certificates, and manage saved address book entries.",
            "annotations": {
                "readOnlyHint": ro,
                "destructiveHint": dest,
                "idempotentHint": ro,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": acc_actions },
                    "tld": { "type": "string", "description": "TLD name for `pricing` (e.g. com, io, dev)." },
                    "actionName": { "type": "string", "enum": ["REGISTER", "RENEW", "REACTIVATE", "TRANSFER"] },
                    "productType": { "type": "string" },
                    "productCategory": { "type": "string" },
                    "addressId": { "type": "string" },
                    "address": { "type": "object", "description": "Address fields for `address_create` / `address_update`." },
                    "defaultYn": { "type": "boolean" },
                    "listType": { "type": "string" },
                    "search": { "type": "string" },
                    "page": { "type": "integer", "minimum": 1 },
                    "pageSize": { "type": "integer", "minimum": 1, "maximum": 100 },
                    "dryRun": { "type": "boolean" }
                }
            }
        }));
    }

    let bill_actions = policy.exposed_actions_for_tool("billing");
    if !bill_actions.is_empty() {
        tools.push(json!({
            "name": "billing",
            "description": "Dedicated paid Namecheap actions (ALL actions here charge money): domain_register, domain_renew, domain_reactivate, domain_transfer, ssl_create, ssl_renew, whoisguard_renew. Hidden by default; enabled only when NAMECHEAP_ALLOW_PURCHASE=1 / NAMECHEAP_ALLOW_PAID=1 (or NAMECHEAP_MODE=paid/full) and capped by NAMECHEAP_MAX_PURCHASE_USD.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": bill_actions },
                    "domain": { "type": "string" },
                    "eppCode": { "type": "string" },
                    "years": { "type": "integer", "minimum": 1, "maximum": 10 },
                    "whoisGuard": { "type": "boolean" },
                    "whoisguardId": { "type": "string" },
                    "certificateId": { "type": "string" },
                    "type": { "type": "string", "description": "SSL type for `ssl_create` (e.g. PositiveSSL)." },
                    "sslType": { "type": "string", "description": "SSL type for `ssl_renew`." },
                    "sansToAdd": { "type": "integer" },
                    "contacts": { "type": "object" },
                    "contactTemplateDomain": { "type": "string" },
                    "nameservers": { "type": "array", "items": { "type": "string" } },
                    "promotionCode": { "type": "string" },
                    "isPremium": { "type": "boolean" },
                    "premiumPrice": { "type": "string" },
                    "estimatedPriceUsd": { "type": "number" },
                    "dryRun": { "type": "boolean", "description": "Preview cost & parameters without charging." }
                }
            }
        }));
    }

    Value::Array(tools)
}
