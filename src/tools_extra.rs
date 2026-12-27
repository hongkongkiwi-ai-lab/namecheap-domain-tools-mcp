use roxmltree::Document;
use serde_json::{Value, json};

use crate::namecheap::{NamecheapClient, find_child, find_children, node_to_json, split_domain};
use crate::tools::{arg_bool, arg_str, arg_u64, handle_domains, parse_bool};

fn arg_f64(args: &Value, key: &str) -> Option<f64> {
    args.get(key).and_then(|v| {
        v.as_f64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
    })
}

async fn estimate_purchase_usd(
    client: &NamecheapClient,
    product_type: &str,
    product_category: &str,
    action_name: &str,
    product_name: &str,
    years: u64,
    explicit_price: Option<f64>,
) -> Option<f64> {
    if let Some(p) = explicit_price {
        return Some(p);
    }
    client.policy().max_purchase_usd?;
    let params = vec![
        ("ProductType".into(), product_type.to_string()),
        ("ProductCategory".into(), product_category.to_string()),
        ("ActionName".into(), action_name.to_string()),
        ("ProductName".into(), product_name.to_string()),
    ];
    let resp = client.call("namecheap.users.getPricing", &params, false).await.ok()?;
    let doc = Document::parse(&resp.raw_xml).ok()?;
    for node in doc.descendants() {
        if node.is_element() && node.tag_name().name().eq_ignore_ascii_case("Price") {
            let dur = node
                .attribute("Duration")
                .and_then(|d| d.parse::<u64>().ok())
                .unwrap_or(1);
            if dur == years
                && let Some(price) = node
                    .attribute("YourPrice")
                    .or_else(|| node.attribute("Price"))
                    .and_then(|p| p.parse::<f64>().ok())
            {
                return Some(price);
            }
        }
    }
    None
}

pub async fn handle_security(client: &NamecheapClient, args: &Value) -> Result<Value, String> {
    let action = arg_str(args, "action").ok_or_else(|| "`action` is required.".to_string())?;
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);

    match action {
        // ---- WhoisGuard ----
        "whoisguard_list" => {
            let mut params = vec![
                ("ListType".into(), arg_str(args, "listType").unwrap_or("ALL").to_string()),
                ("Page".into(), arg_u64(args, "page").unwrap_or(1).to_string()),
                ("PageSize".into(), arg_u64(args, "pageSize").unwrap_or(20).to_string()),
            ];
            if let Some(t) = arg_str(args, "search") {
                params.push(("SearchTerm".into(), t.to_string()));
            }
            let resp = client.call("namecheap.whoisguard.getList", &params, false).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let list = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "WhoisguardGetListResult"))
                .map(|r| find_children(r, "Whoisguard").into_iter().map(node_to_json).collect::<Vec<_>>())
                .unwrap_or_default();
            Ok(json!({ "whoisguards": list, "warnings": resp.warnings }))
        }

        "whoisguard_enable" => {
            let id = arg_str(args, "whoisguardId")
                .ok_or_else(|| "`whoisguardId` is required for `whoisguard_enable`.".to_string())?;
            let email = arg_str(args, "forwardedToEmail")
                .ok_or_else(|| "`forwardedToEmail` is required for `whoisguard_enable`.".to_string())?;
            let domain = arg_str(args, "domain");
            client.policy().check_mutation("security.whoisguard_enable", domain)?;
            if dry_run {
                return Ok(json!({ "dryRun": true, "action": "whoisguard_enable", "whoisguardId": id, "forwardedToEmail": email }));
            }
            let resp = client.call(
                "namecheap.whoisguard.enable",
                &[("WhoisguardID".into(), id.to_string()), ("ForwardedToEmail".into(), email.to_string())],
                true,
            ).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let ok = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "WhoisguardEnableResult"))
                .map(|r| parse_bool(r.attribute("IsSuccess")))
                .unwrap_or(false);
            Ok(json!({ "whoisguardId": id, "enabled": true, "isSuccess": ok, "warnings": resp.warnings }))
        }

        "whoisguard_disable" => {
            let id = arg_str(args, "whoisguardId")
                .ok_or_else(|| "`whoisguardId` is required for `whoisguard_disable`.".to_string())?;
            let domain = arg_str(args, "domain");
            client.policy().check_mutation("security.whoisguard_disable", domain)?;
            if dry_run {
                return Ok(json!({ "dryRun": true, "action": "whoisguard_disable", "whoisguardId": id }));
            }
            let resp = client.call(
                "namecheap.whoisguard.disable",
                &[("WhoisguardID".into(), id.to_string())],
                true,
            ).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let ok = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "WhoisguardDisableResult"))
                .map(|r| parse_bool(r.attribute("IsSuccess")))
                .unwrap_or(false);
            Ok(json!({ "whoisguardId": id, "enabled": false, "isSuccess": ok, "warnings": resp.warnings }))
        }

        "whoisguard_allot" => {
            let id = arg_str(args, "whoisguardId")
                .ok_or_else(|| "`whoisguardId` is required for `whoisguard_allot`.".to_string())?;
            let domain = arg_str(args, "domain")
                .ok_or_else(|| "`domain` is required for `whoisguard_allot`.".to_string())?;
            client.policy().check_mutation("security.whoisguard_allot", Some(domain))?;
            let mut params = vec![
                ("WhoisguardID".into(), id.to_string()),
                ("DomainName".into(), domain.to_string()),
            ];
            if let Some(email) = arg_str(args, "forwardedToEmail") {
                params.push(("ForwardedToEmail".into(), email.to_string()));
            }
            if let Some(en) = arg_bool(args, "enableWg") {
                params.push(("EnableWG".into(), if en { "True" } else { "False" }.into()));
            }
            if dry_run {
                return Ok(json!({ "dryRun": true, "action": "whoisguard_allot", "whoisguardId": id, "domain": domain }));
            }
            let resp = client.call("namecheap.whoisguard.allot", &params, true).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let res = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "WhoisguardAllotResult"))
                .map(node_to_json)
                .unwrap_or(Value::Null);
            Ok(json!({ "result": res, "warnings": resp.warnings }))
        }

        "whoisguard_unallot" => {
            let id = arg_str(args, "whoisguardId")
                .ok_or_else(|| "`whoisguardId` is required for `whoisguard_unallot`.".to_string())?;
            let domain = arg_str(args, "domain");
            client.policy().check_mutation("security.whoisguard_unallot", domain)?;
            if dry_run {
                return Ok(json!({ "dryRun": true, "action": "whoisguard_unallot", "whoisguardId": id }));
            }
            let resp = client.call(
                "namecheap.whoisguard.unallot",
                &[("WhoisguardID".into(), id.to_string())],
                true,
            ).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let ok = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "WhoisguardUnallotResult"))
                .map(|r| parse_bool(r.attribute("IsSuccess")))
                .unwrap_or(false);
            Ok(json!({ "whoisguardId": id, "isSuccess": ok, "warnings": resp.warnings }))
        }

        "whoisguard_change_email" => {
            let id = arg_str(args, "whoisguardId")
                .ok_or_else(|| "`whoisguardId` is required for `whoisguard_change_email`.".to_string())?;
            let domain = arg_str(args, "domain");
            client.policy().check_mutation("security.whoisguard_change_email", domain)?;
            if dry_run {
                return Ok(json!({ "dryRun": true, "action": "whoisguard_change_email", "whoisguardId": id }));
            }
            let resp = client.call(
                "namecheap.whoisguard.changeEmailAddress",
                &[("WhoisguardID".into(), id.to_string())],
                true,
            ).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let res = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "WhoisguardChangeEmailAddressResult"))
                .map(node_to_json)
                .unwrap_or(Value::Null);
            Ok(json!({ "result": res, "warnings": resp.warnings }))
        }

        // ---- SSL Certificates (free lifecycle) ----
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

        "ssl_get" => {
            let cert_id = arg_str(args, "certificateId")
                .ok_or_else(|| "`certificateId` is required for `ssl_get`.".to_string())?;
            let mut params = vec![("CertificateID".into(), cert_id.to_string())];
            if let Some(rc) = arg_bool(args, "returnCertificate") {
                params.push(("Returncertificate".into(), if rc { "true" } else { "false" }.into()));
            }
            if let Some(rt) = arg_str(args, "returnType") {
                params.push(("Returntype".into(), rt.to_string()));
            }
            let resp = client.call("namecheap.ssl.getInfo", &params, false).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let info = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "SSLGetInfoResult"))
                .map(node_to_json)
                .unwrap_or(Value::Null);
            Ok(json!({ "certificate": info, "warnings": resp.warnings }))
        }

        "ssl_parse_csr" => {
            let csr = arg_str(args, "csr")
                .ok_or_else(|| "`csr` (PEM string) is required for `ssl_parse_csr`.".to_string())?;
            let mut params = vec![("csr".into(), csr.to_string())];
            if let Some(ct) = arg_str(args, "certificateType") {
                params.push(("CertificateType".into(), ct.to_string()));
            }
            let resp = client.call("namecheap.ssl.parseCSR", &params, true).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let parsed = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "SSLParseCSRResult"))
                .map(node_to_json)
                .unwrap_or(Value::Null);
            Ok(json!({ "csr": parsed, "warnings": resp.warnings }))
        }

        "ssl_approver_emails" => {
            let domain = arg_str(args, "domain")
                .ok_or_else(|| "`domain` is required for `ssl_approver_emails`.".to_string())?;
            let cert_type = arg_str(args, "certificateType").unwrap_or("PositiveSSL");
            let resp = client.call(
                "namecheap.ssl.getApproverEmailList",
                &[
                    ("DomainName".into(), domain.to_string()),
                    ("CertificateType".into(), cert_type.to_string()),
                ],
                false,
            ).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let list = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "GetApproverEmailListResult"))
                .map(node_to_json)
                .unwrap_or(Value::Null);
            Ok(json!({ "domain": domain, "approverEmails": list, "warnings": resp.warnings }))
        }

        "ssl_resend_approver_email" => {
            let cert_id = arg_str(args, "certificateId")
                .ok_or_else(|| "`certificateId` is required for `ssl_resend_approver_email`.".to_string())?;
            client.policy().check_mutation("security.ssl_resend_approver_email", None)?;
            if dry_run {
                return Ok(json!({ "dryRun": true, "action": "ssl_resend_approver_email", "certificateId": cert_id }));
            }
            let resp = client.call(
                "namecheap.ssl.resendApproverEmail",
                &[("CertificateID".into(), cert_id.to_string())],
                true,
            ).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let ok = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "SSLResendApproverEmailResult"))
                .map(|r| parse_bool(r.attribute("IsSuccess")))
                .unwrap_or(false);
            Ok(json!({ "certificateId": cert_id, "isSuccess": ok, "warnings": resp.warnings }))
        }

        "ssl_activate" | "ssl_reissue" => {
            let cert_id = arg_str(args, "certificateId")
                .ok_or_else(|| format!("`certificateId` is required for `{action}`."))?;
            let csr = arg_str(args, "csr")
                .ok_or_else(|| format!("`csr` is required for `{action}`."))?;
            let admin_email = arg_str(args, "adminEmailAddress")
                .ok_or_else(|| format!("`adminEmailAddress` is required for `{action}`."))?;
            let domain = arg_str(args, "domain");
            client.policy().check_mutation(&format!("security.{action}"), domain)?;

            let mut params = vec![
                ("CertificateID".into(), cert_id.to_string()),
                ("CSR".into(), csr.to_string()),
                ("AdminEmailAddress".into(), admin_email.to_string()),
                ("WebServerType".into(), arg_str(args, "webServerType").unwrap_or("other").to_string()),
            ];
            if let Some(v) = arg_str(args, "approverEmail") {
                params.push(("ApproverEmail".into(), v.to_string()));
            }
            if arg_bool(args, "httpDcValidation") == Some(true) {
                params.push(("HTTPDCValidation".into(), "true".into()));
            }
            if arg_bool(args, "dnsDcValidation") == Some(true) {
                params.push(("DNSDCValidation".into(), "true".into()));
            }
            if dry_run {
                return Ok(json!({ "dryRun": true, "action": action, "certificateId": cert_id, "adminEmailAddress": admin_email }));
            }
            let cmd = if action == "ssl_activate" {
                "namecheap.ssl.activate"
            } else {
                "namecheap.ssl.reissue"
            };
            let resp = client.call(cmd, &params, true).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let tag = if action == "ssl_activate" {
                "SSLActivateResult"
            } else {
                "SSLReissueResult"
            };
            let res = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, tag))
                .map(node_to_json)
                .unwrap_or(Value::Null);
            Ok(json!({ "result": res, "warnings": resp.warnings }))
        }

        "ssl_revoke" => {
            let cert_id = arg_str(args, "certificateId")
                .ok_or_else(|| "`certificateId` is required for `ssl_revoke`.".to_string())?;
            let cert_type = arg_str(args, "certificateType")
                .ok_or_else(|| "`certificateType` is required for `ssl_revoke`.".to_string())?;
            client.policy().check_ssl_revoke()?;
            if dry_run {
                return Ok(json!({ "dryRun": true, "action": "ssl_revoke", "certificateId": cert_id, "certificateType": cert_type }));
            }
            let resp = client.call(
                "namecheap.ssl.revokeCertificate",
                &[
                    ("CertificateID".into(), cert_id.to_string()),
                    ("CertificateType".into(), cert_type.to_string()),
                ],
                true,
            ).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let ok = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "RevokeCertificateResult"))
                .map(|r| parse_bool(r.attribute("IsSuccess")))
                .unwrap_or(false);
            Ok(json!({ "certificateId": cert_id, "revoked": ok, "warnings": resp.warnings }))
        }

        other => Err(format!("Unknown security action \"{other}\".")),
    }
}

pub async fn handle_transfers(client: &NamecheapClient, args: &Value) -> Result<Value, String> {
    let action = arg_str(args, "action").ok_or_else(|| "`action` is required.".to_string())?;
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);

    match action {
        "list" => {
            let mut params = vec![
                ("ListType".into(), arg_str(args, "listType").unwrap_or("ALL").to_string()),
                ("Page".into(), arg_u64(args, "page").unwrap_or(1).to_string()),
                ("PageSize".into(), arg_u64(args, "pageSize").unwrap_or(20).to_string()),
            ];
            if let Some(s) = arg_str(args, "search") {
                params.push(("SearchTerm".into(), s.to_string()));
            }
            if let Some(s) = arg_str(args, "sortBy") {
                params.push(("SortBy".into(), s.to_string()));
            }
            let resp = client.call("namecheap.domains.transfer.getList", &params, false).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let transfers: Vec<Value> = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "TransferGetListResult"))
                .map(|r| find_children(r, "Transfer").into_iter().map(node_to_json).collect())
                .unwrap_or_default();
            Ok(json!({ "transfers": transfers, "warnings": resp.warnings }))
        }

        "get_status" => {
            let id = arg_str(args, "transferId")
                .ok_or_else(|| "`transferId` is required for `get_status`.".to_string())?;
            let resp = client.call(
                "namecheap.domains.transfer.getStatus",
                &[("TransferID".into(), id.to_string())],
                false,
            ).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let status = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "DomainTransferGetStatusResult"))
                .map(node_to_json)
                .unwrap_or(Value::Null);
            Ok(json!({ "status": status, "warnings": resp.warnings }))
        }

        "update_status" => {
            let id = arg_str(args, "transferId")
                .ok_or_else(|| "`transferId` is required for `update_status`.".to_string())?;
            let resubmit = arg_bool(args, "resubmit").unwrap_or(true);
            client.policy().check_mutation("transfers.update_status", None)?;
            if dry_run {
                return Ok(json!({ "dryRun": true, "action": "update_status", "transferId": id, "resubmit": resubmit }));
            }
            let resp = client.call(
                "namecheap.domains.transfer.updateStatus",
                &[
                    ("TransferID".into(), id.to_string()),
                    ("Resubmit".into(), if resubmit { "true" } else { "false" }.into()),
                ],
                true,
            ).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let ok = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "DomainTransferUpdateStatusResult"))
                .map(|r| parse_bool(r.attribute("IsSuccess")))
                .unwrap_or(false);
            Ok(json!({ "transferId": id, "isSuccess": ok, "warnings": resp.warnings }))
        }

        "create" => {
            let domain = arg_str(args, "domain")
                .ok_or_else(|| "`domain` is required for `transfers.create`.".to_string())?;
            let epp_code = arg_str(args, "eppCode")
                .ok_or_else(|| "`eppCode` is required for `transfers.create`.".to_string())?;
            let years = arg_u64(args, "years").unwrap_or(1);
            let parts = split_domain(domain)?;
            let est = estimate_purchase_usd(
                client,
                "DOMAIN",
                "DOMAINS",
                "TRANSFER",
                &parts.tld,
                years,
                arg_f64(args, "premiumPrice"),
            ).await;
            client.policy().check_transfer(domain, est)?;

            let mut params = vec![
                ("DomainName".into(), domain.to_string()),
                ("Years".into(), years.to_string()),
                ("EPPCode".into(), epp_code.to_string()),
            ];
            if let Some(p) = arg_str(args, "promotionCode") {
                params.push(("PromotionCode".into(), p.to_string()));
            }
            let wg = if arg_bool(args, "whoisGuard") == Some(false) { "no" } else { "yes" };
            params.push(("AddFreeWhoisguard".into(), wg.into()));
            params.push(("WGenable".into(), wg.into()));
            if arg_bool(args, "isPremium") == Some(true) {
                params.push(("IsPremiumDomain".into(), "true".into()));
            }
            if let Some(p) = arg_str(args, "premiumPrice") {
                params.push(("PremiumPrice".into(), p.to_string()));
            }
            if dry_run {
                return Ok(json!({
                    "dryRun": true,
                    "action": "transfers.create",
                    "domain": domain,
                    "years": years,
                    "estimatedUsd": est,
                }));
            }
            let resp = client.call("namecheap.domains.transfer.create", &params, true).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let res = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "DomainTransferCreateResult"))
                .map(node_to_json)
                .unwrap_or(Value::Null);
            Ok(json!({ "transfer": res, "warnings": resp.warnings }))
        }

        other => Err(format!("Unknown transfers action \"{other}\".")),
    }
}

pub async fn handle_billing(client: &NamecheapClient, args: &Value) -> Result<Value, String> {
    let action = arg_str(args, "action").ok_or_else(|| "`action` is required.".to_string())?;
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);

    match action {
        "domain_register" => {
            let mut forwarded = args.clone();
            if let Some(obj) = forwarded.as_object_mut() {
                obj.insert("action".into(), json!("register"));
            }
            handle_domains(client, &forwarded).await
        }
        "domain_renew" => {
            let mut forwarded = args.clone();
            if let Some(obj) = forwarded.as_object_mut() {
                obj.insert("action".into(), json!("renew"));
            }
            handle_domains(client, &forwarded).await
        }
        "domain_reactivate" => {
            let mut forwarded = args.clone();
            if let Some(obj) = forwarded.as_object_mut() {
                obj.insert("action".into(), json!("reactivate"));
            }
            handle_domains(client, &forwarded).await
        }
        "domain_transfer" => {
            let mut forwarded = args.clone();
            if let Some(obj) = forwarded.as_object_mut() {
                obj.insert("action".into(), json!("create"));
            }
            handle_transfers(client, &forwarded).await
        }
        "ssl_create" => {
            let years = arg_u64(args, "years").unwrap_or(1);
            let ssl_type = arg_str(args, "type").unwrap_or("PositiveSSL");
            let est = estimate_purchase_usd(
                client,
                "SSL",
                "SSL",
                "REGISTER",
                ssl_type,
                years,
                arg_f64(args, "estimatedPriceUsd"),
            ).await;
            client.policy().check_purchase("billing.ssl_create", None, est)?;
            let mut params = vec![
                ("Years".into(), years.to_string()),
                ("Type".into(), ssl_type.to_string()),
            ];
            if let Some(s) = arg_u64(args, "sansToAdd") {
                params.push(("SANStoADD".into(), s.to_string()));
            }
            if let Some(p) = arg_str(args, "promotionCode") {
                params.push(("PromotionCode".into(), p.to_string()));
            }
            if dry_run {
                return Ok(json!({ "dryRun": true, "action": "ssl_create", "type": ssl_type, "years": years, "estimatedUsd": est }));
            }
            let resp = client.call("namecheap.ssl.create", &params, true).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let res = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "SSLCreateResult"))
                .map(node_to_json)
                .unwrap_or(Value::Null);
            Ok(json!({ "result": res, "warnings": resp.warnings }))
        }
        "ssl_renew" => {
            let cert_id = arg_str(args, "certificateId")
                .ok_or_else(|| "`certificateId` is required for `ssl_renew`.".to_string())?;
            let years = arg_u64(args, "years").unwrap_or(1);
            let ssl_type = arg_str(args, "sslType").unwrap_or("PositiveSSL");
            let est = estimate_purchase_usd(
                client,
                "SSL",
                "SSL",
                "RENEW",
                ssl_type,
                years,
                arg_f64(args, "estimatedPriceUsd"),
            ).await;
            client.policy().check_purchase("billing.ssl_renew", None, est)?;
            let mut params = vec![
                ("CertificateID".into(), cert_id.to_string()),
                ("Years".into(), years.to_string()),
                ("SSLType".into(), ssl_type.to_string()),
            ];
            if let Some(p) = arg_str(args, "promotionCode") {
                params.push(("PromotionCode".into(), p.to_string()));
            }
            if dry_run {
                return Ok(json!({ "dryRun": true, "action": "ssl_renew", "certificateId": cert_id, "sslType": ssl_type, "years": years, "estimatedUsd": est }));
            }
            let resp = client.call("namecheap.ssl.renew", &params, true).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let res = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "SSLRenewResult"))
                .map(node_to_json)
                .unwrap_or(Value::Null);
            Ok(json!({ "result": res, "warnings": resp.warnings }))
        }
        "whoisguard_renew" => {
            let id = arg_str(args, "whoisguardId")
                .ok_or_else(|| "`whoisguardId` is required for `whoisguard_renew`.".to_string())?;
            let years = arg_u64(args, "years").unwrap_or(1);
            let est = arg_f64(args, "estimatedPriceUsd");
            client.policy().check_purchase("billing.whoisguard_renew", None, est)?;
            let mut params = vec![
                ("WhoisguardID".into(), id.to_string()),
                ("Years".into(), years.to_string()),
            ];
            if let Some(p) = arg_str(args, "promotionCode") {
                params.push(("PromotionCode".into(), p.to_string()));
            }
            if dry_run {
                return Ok(json!({ "dryRun": true, "action": "whoisguard_renew", "whoisguardId": id, "years": years }));
            }
            let resp = client.call("namecheap.whoisguard.renew", &params, true).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let res = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "WhoisguardRenewResult"))
                .map(node_to_json)
                .unwrap_or(Value::Null);
            Ok(json!({ "result": res, "warnings": resp.warnings }))
        }
        other => Err(format!("Unknown billing action \"{other}\".")),
    }
}

pub async fn handle_address_action(
    client: &NamecheapClient,
    action: &str,
    args: &Value,
) -> Result<Value, String> {
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);
    match action {
        "address_list" => {
            let resp = client.call("namecheap.users.address.getList", &[], false).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let list: Vec<Value> = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "AddressGetListResult"))
                .map(|r| find_children(r, "List").into_iter().map(node_to_json).collect())
                .unwrap_or_default();
            Ok(json!({ "addresses": list, "warnings": resp.warnings }))
        }
        "address_get" => {
            let id = arg_str(args, "addressId")
                .ok_or_else(|| "`addressId` is required for `address_get`.".to_string())?;
            let resp = client.call(
                "namecheap.users.address.getInfo",
                &[("AddressId".into(), id.to_string())],
                false,
            ).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let info = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "GetAddressInfoResult"))
                .map(node_to_json)
                .unwrap_or(Value::Null);
            Ok(json!({ "address": info, "warnings": resp.warnings }))
        }
        "address_create" | "address_update" => {
            client.policy().check_mutation(&format!("account.{action}"), None)?;
            let mut params = Vec::new();
            if action == "address_update" {
                let id = arg_str(args, "addressId")
                    .ok_or_else(|| "`addressId` is required for `address_update`.".to_string())?;
                params.push(("AddressId".into(), id.to_string()));
            }
            let fields = [
                "AddressName", "EmailAddress", "FirstName", "LastName", "JobTitle",
                "Organization", "Address1", "Address2", "City", "StateProvince",
                "StateProvinceChoice", "Zip", "Country", "Phone", "PhoneExt", "Fax",
            ];
            let src = args.get("address").unwrap_or(args);
            for f in fields {
                let camel = format!("{}{}", &f[..1].to_ascii_lowercase(), &f[1..]);
                if let Some(v) = src.get(f).or_else(|| src.get(&camel)).and_then(|v| v.as_str()) {
                    params.push((f.to_string(), v.to_string()));
                }
            }
            if let Some(def) = arg_bool(src, "defaultYn").or_else(|| arg_bool(args, "defaultYn")) {
                params.push(("DefaultYN".into(), if def { "1" } else { "0" }.into()));
            }
            if dry_run {
                return Ok(json!({ "dryRun": true, "action": action, "paramCount": params.len() }));
            }
            let cmd = if action == "address_create" {
                "namecheap.users.address.create"
            } else {
                "namecheap.users.address.update"
            };
            let resp = client.call(cmd, &params, true).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let tag = if action == "address_create" {
                "AddressCreateResult"
            } else {
                "AddressUpdateResult"
            };
            let res = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, tag))
                .map(node_to_json)
                .unwrap_or(Value::Null);
            Ok(json!({ "result": res, "warnings": resp.warnings }))
        }
        "address_delete" => {
            let id = arg_str(args, "addressId")
                .ok_or_else(|| "`addressId` is required for `address_delete`.".to_string())?;
            client.policy().check_mutation("account.address_delete", None)?;
            if dry_run {
                return Ok(json!({ "dryRun": true, "action": "address_delete", "addressId": id }));
            }
            let resp = client.call(
                "namecheap.users.address.delete",
                &[("AddressId".into(), id.to_string())],
                true,
            ).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let ok = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "AddressDeleteResult"))
                .map(|r| parse_bool(r.attribute("Success")))
                .unwrap_or(false);
            Ok(json!({ "addressId": id, "deleted": ok, "warnings": resp.warnings }))
        }
        "address_set_default" => {
            let id = arg_str(args, "addressId")
                .ok_or_else(|| "`addressId` is required for `address_set_default`.".to_string())?;
            client.policy().check_mutation("account.address_set_default", None)?;
            if dry_run {
                return Ok(json!({ "dryRun": true, "action": "address_set_default", "addressId": id }));
            }
            let resp = client.call(
                "namecheap.users.address.setDefault",
                &[("AddressId".into(), id.to_string())],
                true,
            ).await?;
            let doc = Document::parse(&resp.raw_xml).map_err(|e| format!("XML parse error: {e}"))?;
            let ok = find_child(doc.root_element(), "CommandResponse")
                .and_then(|c| find_child(c, "AddressSetDefaultResult"))
                .map(|r| parse_bool(r.attribute("Success")))
                .unwrap_or(false);
            Ok(json!({ "addressId": id, "isDefault": ok, "warnings": resp.warnings }))
        }
        other => Err(format!("Unknown address action \"{other}\".")),
    }
}

pub async fn check_domain_purchase_cap(
    client: &NamecheapClient,
    action_label: &str,
    domain: &str,
    api_action_name: &str,
    years: u64,
    explicit_price: Option<f64>,
) -> Result<Option<f64>, String> {
    let parts = split_domain(domain)?;
    let est = estimate_purchase_usd(
        client,
        "DOMAIN",
        "DOMAINS",
        api_action_name,
        &parts.tld,
        years,
        explicit_price,
    ).await;
    client.policy().check_purchase(action_label, Some(domain), est)?;
    Ok(est)
}
