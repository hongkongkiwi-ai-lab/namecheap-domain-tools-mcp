mod cli;
mod http_server;
mod mcp;
mod namecheap;
mod proxy;
mod security;
mod tools;
mod tools_extra;

use std::io::{self, BufRead, Write};
use std::process::ExitCode;
use std::sync::Arc;

use serde_json::{Value, json};

use crate::cli::{Command, parse_args, usage_text};
use crate::http_server::HttpServerConfig;
use crate::mcp::handle_message;
use crate::namecheap::NamecheapClient;
use crate::proxy::ProxyConfig;
use crate::tools::{dispatch_tool, tool_definitions};

const MAX_STDIO_LINE_BYTES: usize = 2 * 1024 * 1024; // 2 MiB

#[derive(Debug, PartialEq, Eq)]
enum BoundedLine {
    Eof,
    Line(String),
    TooLarge,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<BoundedLine> {
    let mut buf = Vec::new();
    let mut too_large = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if too_large {
                return Ok(BoundedLine::TooLarge);
            }
            if buf.is_empty() {
                return Ok(BoundedLine::Eof);
            }
            let line = String::from_utf8(buf)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            return Ok(BoundedLine::Line(line));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..pos];
            if !too_large && buf.len() + chunk.len() <= max_bytes {
                buf.extend_from_slice(chunk);
            } else {
                too_large = true;
            }
            reader.consume(pos + 1);
            if too_large {
                return Ok(BoundedLine::TooLarge);
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            let line = String::from_utf8(buf)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            return Ok(BoundedLine::Line(line));
        } else {
            let len = available.len();
            if !too_large && buf.len() + len <= max_bytes {
                buf.extend_from_slice(available);
            } else {
                too_large = true;
                buf.clear();
            }
            reader.consume(len);
        }
    }
}

fn run_stdio(client: &NamecheapClient) {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    loop {
        let line = match read_bounded_line(&mut reader, MAX_STDIO_LINE_BYTES) {
            Ok(BoundedLine::Eof) => break,
            Ok(BoundedLine::TooLarge) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32600, "message": "Request line too large" }
                });
                let _ = writeln!(out, "{err}");
                let _ = out.flush();
                continue;
            }
            Ok(BoundedLine::Line(l)) => l,
            Err(_) => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": "Parse error" }
                });
                let _ = writeln!(out, "{err}");
                let _ = out.flush();
                continue;
            }
        };

        if let Some(res) = futures_executor::block_on(handle_message(client, &msg)) {
            let _ = writeln!(out, "{res}");
            let _ = out.flush();
        }
    }
}

fn main() -> ExitCode {
    let cli = match parse_args(std::env::args().skip(1)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {e}\n\n{}", usage_text());
            return ExitCode::from(2);
        }
    };

    match cli.command {
        Command::Help => {
            print!("{}", usage_text());
            return ExitCode::SUCCESS;
        }
        Command::Version => {
            println!("namecheap-domain-tools-mcp {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        _ => {}
    }

    let proxy_config = ProxyConfig::from_env_and_cli(cli.proxy.as_deref(), cli.no_proxy.as_deref());
    proxy_config.emit_warnings();

    let client = match NamecheapClient::from_env_with_proxy(&proxy_config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::FAILURE;
        }
    };

    match cli.command {
        Command::Stdio => {
            run_stdio(&client);
            ExitCode::SUCCESS
        }
        Command::Serve {
            host,
            port,
            api_key,
            allow_unauthenticated,
        } => {
            let server_cfg = match HttpServerConfig::from_env_and_cli(
                host,
                port,
                api_key,
                allow_unauthenticated,
            ) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = http_server::serve(Arc::new(client), &server_cfg) {
                eprintln!("Error: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Command::ListTools => {
            let tools = tool_definitions(client.policy());
            let pretty = serde_json::to_string_pretty(&tools).unwrap_or_else(|_| "[]".to_string());
            println!("{pretty}");
            ExitCode::SUCCESS
        }
        Command::Call { tool, args } => match futures_executor::block_on(dispatch_tool(&client, &tool, &args)) {
            Ok(data) => {
                let pretty =
                    serde_json::to_string_pretty(&data).unwrap_or_else(|_| data.to_string());
                println!("{pretty}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("Error: {err}");
                ExitCode::FAILURE
            }
        },
        Command::Help | Command::Version => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use serde_json::json;

    use crate::mcp::handle_message;
    use crate::namecheap::{
        DomainParts, HttpResponse, HttpTransport, NamecheapClient, split_domain,
    };
    use crate::tools::{DnsRecord, dispatch_tool, filter_deleted_dns_records, merge_dns_records};

    #[derive(Clone, Default)]
    struct RecordedCall {
        method: String,
        url: String,
        params: Vec<(String, String)>,
        headers: Vec<(String, String)>,
    }

    struct MockTransport {
        calls: Arc<Mutex<Vec<RecordedCall>>>,
        handler: Box<dyn Fn(&RecordedCall) -> HttpResponse + Send + Sync>,
    }

    #[async_trait::async_trait]
    impl HttpTransport for MockTransport {
        async fn request(
            &self,
            method: &str,
            url: &str,
            params: &[(String, String)],
            headers: &[(String, String)],
        ) -> Result<HttpResponse, String> {
            let rec = RecordedCall {
                method: method.to_string(),
                url: url.to_string(),
                params: params.to_vec(),
                headers: headers.to_vec(),
            };
            self.calls.lock().unwrap().push(rec.clone());
            Ok((self.handler)(&rec))
        }
    }

    fn base_env() -> HashMap<String, String> {
        HashMap::from([
            ("NAMECHEAP_API_USER".into(), "alice".into()),
            ("NAMECHEAP_API_KEY".into(), "secret".into()),
            ("NAMECHEAP_CLIENT_IP".into(), "203.0.113.10".into()),
        ])
    }

    #[test]
    fn split_domain_handles_standard_and_multipart_tlds() {
        assert_eq!(
            split_domain("Example.COM.").unwrap(),
            DomainParts {
                domain: "example.com".into(),
                sld: "example".into(),
                tld: "com".into()
            }
        );
        assert_eq!(
            split_domain("foo.co.uk").unwrap(),
            DomainParts {
                domain: "foo.co.uk".into(),
                sld: "foo".into(),
                tld: "co.uk".into()
            }
        );
        assert_eq!(
            split_domain("shop.com.hk").unwrap(),
            DomainParts {
                domain: "shop.com.hk".into(),
                sld: "shop".into(),
                tld: "com.hk".into()
            }
        );
        assert!(split_domain("localhost").is_err());
    }

    #[test]
    fn safe_merge_write_dns_preserves_records_ttls_and_email_type() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let transport = MockTransport {
            calls: calls.clone(),
            handler: Box::new(|rec| {
                let cmd = rec
                    .params
                    .iter()
                    .find(|(k, _)| k == "Command")
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                if cmd == "namecheap.domains.dns.getHosts" {
                    HttpResponse {
                        status: 200,
                        body: r#"<ApiResponse Status="OK"><Errors /><CommandResponse>
                            <DomainDNSGetHostsResult Domain="example.com" EmailType="FWD" IsUsingOurDNS="true">
                                <host HostId="10" Name="@" Type="A" Address="1.1.1.1" TTL="600" IsActive="true" />
                                <host HostId="11" Name="www" Type="CNAME" Address="example.com." TTL="1800" IsActive="true" />
                            </DomainDNSGetHostsResult>
                        </CommandResponse></ApiResponse>"#.into(),
                    }
                } else {
                    HttpResponse {
                        status: 200,
                        body: r#"<ApiResponse Status="OK"><Errors /><CommandResponse>
                            <DomainDNSSetHostsResult Domain="example.com" IsSuccess="true" />
                        </CommandResponse></ApiResponse>"#
                            .into(),
                    }
                }
            }),
        };

        let client = NamecheapClient::new(base_env(), Box::new(transport));
        let res = futures_executor::block_on(dispatch_tool(
            &client,
            "dns",
            &json!({
                "action": "set",
                "domain": "example.com",
                "records": [
                    { "name": "@", "type": "A", "address": "2.2.2.2" },
                    { "name": "api", "type": "A", "address": "3.3.3.3", "ttl": 300 }
                ]
            }),
        ))
        .unwrap();

        assert_eq!(res["isSuccess"], json!(true));
        assert_eq!(res["emailType"], json!("FWD"));
        assert_eq!(res["recordCount"], json!(3));

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[1].method, "POST");
        let get_param = |k: &str| {
            recorded[1]
                .params
                .iter()
                .find(|(pk, _)| pk == k)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(get_param("EmailType"), Some("FWD"));
        assert_eq!(get_param("HostName1"), Some("@"));
        assert_eq!(get_param("Address1"), Some("2.2.2.2"));
        assert_eq!(get_param("TTL1"), Some("600"));
        assert_eq!(get_param("HostName2"), Some("www"));
        assert_eq!(get_param("HostName3"), Some("api"));
        assert_eq!(get_param("Address3"), Some("3.3.3.3"));
    }

    #[test]
    fn filter_deleted_and_append_merge_work() {
        let existing = vec![
            DnsRecord {
                host_id: Some("1".into()),
                name: "@".into(),
                record_type: "TXT".into(),
                address: "v=spf1 ~all".into(),
                mx_pref: None,
                ttl: 300,
                is_active: true,
            },
            DnsRecord {
                host_id: Some("2".into()),
                name: "www".into(),
                record_type: "CNAME".into(),
                address: "example.com.".into(),
                mx_pref: None,
                ttl: 1800,
                is_active: true,
            },
        ];

        let merged = merge_dns_records(
            &existing,
            &[json!({ "name": "@", "type": "TXT", "address": "google-site-verification=abc", "append": true })],
        )
        .unwrap();
        assert_eq!(merged.len(), 3);

        let (kept, removed) =
            filter_deleted_dns_records(&existing, &[json!({ "name": "www", "type": "CNAME" })]);
        assert_eq!(removed.len(), 1);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].host_id.as_deref(), Some("1"));
    }

    #[test]
    fn purchase_actions_blocked_by_default() {
        let transport = MockTransport {
            calls: Arc::new(Mutex::new(Vec::new())),
            handler: Box::new(|_| unreachable!()),
        };
        let client = NamecheapClient::new(base_env(), Box::new(transport));
        let err = futures_executor::block_on(dispatch_tool(
            &client,
            "domains",
            &json!({ "action": "register", "domain": "new.com" }),
        ))
        .unwrap_err();
        assert!(err.contains("disabled for safety"));
        let err = futures_executor::block_on(dispatch_tool(
            &client,
            "domains",
            &json!({ "action": "renew", "domain": "new.com" }),
        ))
        .unwrap_err();
        assert!(err.contains("disabled for safety"));
    }

    #[test]
    fn proxy_url_and_bearer_token_forwarded() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let transport = MockTransport {
            calls: calls.clone(),
            handler: Box::new(|_| {
                HttpResponse {
                status: 200,
                body: r#"<ApiResponse Status="OK"><Errors /><CommandResponse>
                    <UserGetBalancesResult Currency="USD" AvailableBalance="42.50" AccountBalance="42.50" />
                </CommandResponse></ApiResponse>"#.into(),
            }
            }),
        };
        let mut env = base_env();
        env.insert(
            "NAMECHEAP_PROXY_URL".into(),
            "https://proxy.example.net/namecheap".into(),
        );
        env.insert("NAMECHEAP_PROXY_TOKEN".into(), "tok-123".into());
        let client = NamecheapClient::new(env, Box::new(transport));

        let res = futures_executor::block_on(dispatch_tool(&client, "account", &json!({ "action": "balances" }))).unwrap();
        assert_eq!(res["availableBalance"], json!("42.50"));

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded[0].url, "https://proxy.example.net/namecheap");
        assert!(
            recorded[0]
                .headers
                .iter()
                .any(|(k, v)| k == "Authorization" && v == "Bearer tok-123")
        );
    }

    #[test]
    fn mcp_initialize_list_and_error_wrapping() {
        let transport = MockTransport {
            calls: Arc::new(Mutex::new(Vec::new())),
            handler: Box::new(|_| unreachable!()),
        };
        let client = NamecheapClient::new(HashMap::new(), Box::new(transport));

        let init = futures_executor::block_on(handle_message(
            &client,
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-03-26" } }),
        ))
        .unwrap();
        assert_eq!(init["result"]["protocolVersion"], json!("2025-03-26"));
        assert_eq!(
            init["result"]["serverInfo"]["name"],
            json!("namecheap-domain-tools-mcp")
        );

        let list = futures_executor::block_on(handle_message(
            &client,
            &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
        ))
        .unwrap();
        let names: Vec<&str> = list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            vec!["domains", "dns", "security", "transfers", "account"]
        );

        let err = futures_executor::block_on(handle_message(
            &client,
            &json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "account", "arguments": { "action": "balances" } } }),
        ))
        .unwrap();
        assert_eq!(err["result"]["isError"], json!(true));
        assert!(
            err["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Missing Namecheap credentials")
        );
    }

    #[test]
    fn mode_presets_filter_readonly_vs_write_vs_paid() {
        let transport = MockTransport {
            calls: Arc::new(Mutex::new(Vec::new())),
            handler: Box::new(|_| unreachable!()),
        };

        // 1. Read-only mode: only read actions exposed, all tools have readOnlyHint=true, billing hidden
        let mut ro_env = base_env();
        ro_env.insert("NAMECHEAP_MODE".into(), "read-only".into());
        let ro_client = NamecheapClient::new(
            ro_env,
            Box::new(MockTransport {
                calls: Arc::new(Mutex::new(Vec::new())),
                handler: Box::new(|_| unreachable!()),
            }),
        );
        let ro_list = futures_executor::block_on(handle_message(
            &ro_client,
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
        ))
        .unwrap();
        let ro_tools = ro_list["result"]["tools"].as_array().unwrap();
        let ro_names: Vec<&str> = ro_tools
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            ro_names,
            vec!["domains", "dns", "security", "transfers", "account"]
        );
        for t in ro_tools {
            assert_eq!(t["annotations"]["readOnlyHint"], json!(true));
            assert_eq!(t["annotations"]["destructiveHint"], json!(false));
        }
        let err = futures_executor::block_on(dispatch_tool(
            &ro_client,
            "dns",
            &json!({ "action": "set", "domain": "example.com", "record": { "name": "a", "type": "A", "address": "1.1.1.1" } }),
        ))
        .unwrap_err();
        assert!(err.contains("read-only mode"));

        // 2. Paid mode: billing tool appears and paid domain actions are exposed
        let mut paid_env = base_env();
        paid_env.insert("NAMECHEAP_MODE".into(), "paid".into());
        let paid_client = NamecheapClient::new(paid_env, Box::new(transport));
        let paid_list = futures_executor::block_on(handle_message(
            &paid_client,
            &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
        ))
        .unwrap();
        let paid_names: Vec<&str> = paid_list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert!(paid_names.contains(&"billing"));
    }

    #[test]
    fn feature_and_action_filters_hide_and_block() {
        let transport = MockTransport {
            calls: Arc::new(Mutex::new(Vec::new())),
            handler: Box::new(|_| unreachable!()),
        };
        let mut env = base_env();
        env.insert(
            "NAMECHEAP_ENABLED_FEATURES".into(),
            "dns_audit,account".into(),
        );
        env.insert(
            "NAMECHEAP_DISABLED_ACTIONS".into(),
            "account.address_*".into(),
        );
        let client = NamecheapClient::new(env, Box::new(transport));
        let list = futures_executor::block_on(handle_message(
            &client,
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
        ))
        .unwrap();
        let tools = list["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["dns", "account"]);
        let dns_enum: Vec<&str> = tools[0]["inputSchema"]["properties"]["action"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(dns_enum, vec!["security_audit", "apply_security_preset"]);
        let acc_enum: Vec<&str> = tools[1]["inputSchema"]["properties"]["action"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(!acc_enum.iter().any(|a| a.starts_with("address_")));

        let err = futures_executor::block_on(dispatch_tool(&client, "domains", &json!({ "action": "list" }))).unwrap_err();
        assert!(err.contains("disabled"));
    }

    #[test]
    fn domain_scope_and_protected_domains_enforced() {
        let transport = MockTransport {
            calls: Arc::new(Mutex::new(Vec::new())),
            handler: Box::new(|_| unreachable!()),
        };
        let mut env = base_env();
        env.insert(
            "NAMECHEAP_ALLOWED_DOMAINS".into(),
            "*.staging.example.com,dev.io".into(),
        );
        env.insert(
            "NAMECHEAP_PROTECTED_DOMAINS".into(),
            "prod.staging.example.com".into(),
        );
        let client = NamecheapClient::new(env, Box::new(transport));

        let err1 = futures_executor::block_on(dispatch_tool(
            &client,
            "dns",
            &json!({ "action": "set", "domain": "other.com", "record": { "name": "@", "type": "A", "address": "1.1.1.1" } }),
        ))
        .unwrap_err();
        assert!(err1.contains("NAMECHEAP_ALLOWED_DOMAINS"));

        let err2 = futures_executor::block_on(dispatch_tool(
            &client,
            "dns",
            &json!({ "action": "set", "domain": "prod.staging.example.com", "record": { "name": "@", "type": "A", "address": "1.1.1.1" } }),
        ))
        .unwrap_err();
        assert!(err2.contains("NAMECHEAP_PROTECTED_DOMAINS"));
    }

    #[test]
    fn dns_security_audit_dry_run_protected_guard_and_backup() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let transport = MockTransport {
            calls: calls.clone(),
            handler: Box::new(|_| {
                HttpResponse {
                status: 200,
                body: r#"<ApiResponse Status="OK"><Errors/><CommandResponse>
                    <DomainDNSGetHostsResult Domain="example.com" EmailType="MX" IsUsingOurDNS="true">
                        <host HostId="1" Name="@" Type="MX" Address="mail.example.com." MXPref="10" TTL="1800" IsActive="true"/>
                        <host HostId="2" Name="@" Type="TXT" Address="v=spf1 +all" TTL="1800" IsActive="true"/>
                        <host HostId="3" Name="www" Type="A" Address="1.2.3.4" TTL="1800" IsActive="true"/>
                    </DomainDNSGetHostsResult>
                </CommandResponse></ApiResponse>"#.into(),
            }
            }),
        };
        let mut env = base_env();
        env.insert("NAMECHEAP_DISABLE_BACKUPS".into(), "1".into());
        let client = NamecheapClient::new(env, Box::new(transport));

        // 1. Security audit flags +all SPF and missing DMARC/CAA
        let audit = futures_executor::block_on(dispatch_tool(
            &client,
            "dns",
            &json!({ "action": "security_audit", "domain": "example.com" }),
        ))
        .unwrap();
        assert!(audit["score"].as_i64().unwrap() < 60);

        // 2. Deleting root MX without force is blocked
        let blocked = futures_executor::block_on(dispatch_tool(
            &client,
            "dns",
            &json!({ "action": "delete", "domain": "example.com", "name": "@", "type": "MX" }),
        ))
        .unwrap_err();
        assert!(blocked.contains("protected DNS record"));

        // 3. dryRun previews protected impact without writing
        let dry = futures_executor::block_on(dispatch_tool(
            &client,
            "dns",
            &json!({ "action": "delete", "domain": "example.com", "name": "@", "type": "MX", "dryRun": true }),
        ))
        .unwrap();
        assert_eq!(dry["dryRun"], json!(true));
        assert_eq!(dry["protectedImpacts"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn billing_spend_cap_and_unlock_gate() {
        let transport = MockTransport {
            calls: Arc::new(Mutex::new(Vec::new())),
            handler: Box::new(|_| unreachable!()),
        };
        let mut env = base_env();
        env.insert("NAMECHEAP_ALLOW_PAID".into(), "1".into());
        env.insert("NAMECHEAP_MAX_PURCHASE_USD".into(), "20".into());
        let client = NamecheapClient::new(env, Box::new(transport));

        let err = futures_executor::block_on(dispatch_tool(
            &client,
            "billing",
            &json!({ "action": "domain_register", "domain": "expensive.com", "premiumPrice": "150.00" }),
        ))
        .unwrap_err();
        assert!(err.contains("NAMECHEAP_MAX_PURCHASE_USD"));

        let unlock_err = futures_executor::block_on(dispatch_tool(
            &client,
            "domains",
            &json!({ "action": "set_lock", "domain": "example.com", "locked": false }),
        ))
        .unwrap_err();
        assert!(unlock_err.contains("NAMECHEAP_ALLOW_UNLOCK=1"));
    }

    #[test]
    fn mcp_initialize_negotiates_2025_06_18() {
        let transport = MockTransport {
            calls: Arc::new(Mutex::new(Vec::new())),
            handler: Box::new(|_| unreachable!()),
        };
        let client = NamecheapClient::new(HashMap::new(), Box::new(transport));

        let init = futures_executor::block_on(handle_message(
            &client,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-06-18" }
            }),
        ))
        .unwrap();
        assert_eq!(init["result"]["protocolVersion"], json!("2025-06-18"));
    }

    #[test]
    fn read_bounded_line_caps_oversized_lines_and_recovers() {
        let input = b"short\n0123456789abcdef\nafter\n";
        let mut cursor = std::io::Cursor::new(&input[..]);
        assert_eq!(
            super::read_bounded_line(&mut cursor, 10).unwrap(),
            super::BoundedLine::Line("short".into())
        );
        assert_eq!(
            super::read_bounded_line(&mut cursor, 10).unwrap(),
            super::BoundedLine::TooLarge
        );
        assert_eq!(
            super::read_bounded_line(&mut cursor, 10).unwrap(),
            super::BoundedLine::Line("after".into())
        );
        assert_eq!(
            super::read_bounded_line(&mut cursor, 10).unwrap(),
            super::BoundedLine::Eof
        );
    }
}
