use std::collections::HashMap;
use std::time::Duration;
use ureq::tls::TlsConfig;
use ureq::{Agent, Proxy};

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_GLOBAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Environment variables checked for proxy configuration, in precedence order.
pub const PROXY_ENV_KEYS: &[&str] = &[
    "MCP_PROXY",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
    "SOCKS_PROXY",
    "socks_proxy",
];

/// Environment variables checked for no-proxy bypass lists, in precedence order.
pub const NO_PROXY_ENV_KEYS: &[&str] = &["NO_PROXY", "no_proxy"];

/// Resolved proxy configuration from CLI flags and environment variables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyConfig {
    pub proxy_url: Option<String>,
    pub no_proxy: Option<String>,
    pub insecure: bool,
    pub warnings: Vec<String>,
}

/// Redacts embedded `user:pass@` or `user@` credentials from a proxy URL.
pub fn redact_proxy_url(raw: &str) -> String {
    let (prefix, rest) = match raw.find("://") {
        Some(idx) => (&raw[..idx + 3], &raw[idx + 3..]),
        None => ("", raw),
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let suffix = &rest[authority_end..];

    let Some(at_idx) = authority.rfind('@') else {
        return raw.to_string();
    };

    let userinfo = &authority[..at_idx];
    let hostport = &authority[at_idx + 1..];
    let redacted_userinfo = if userinfo.contains(':') {
        "***:***"
    } else {
        "***"
    };

    format!("{prefix}{redacted_userinfo}@{hostport}{suffix}")
}

fn non_empty(val: Option<&str>) -> Option<&str> {
    val.map(str::trim).filter(|s| !s.is_empty())
}

fn env_truthy(env: &HashMap<String, String>, key: &str) -> bool {
    env.get(key)
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

impl ProxyConfig {
    /// Resolves proxy configuration from process environment variables and optional CLI flags.
    pub fn from_env_and_cli(cli_proxy: Option<&str>, cli_no_proxy: Option<&str>) -> Self {
        let env: HashMap<String, String> = std::env::vars().collect();
        Self::from_map_and_cli(&env, cli_proxy, cli_no_proxy)
    }

    /// Resolves proxy configuration from an explicit environment map and optional CLI flags.
    pub fn from_map_and_cli(
        env: &HashMap<String, String>,
        cli_proxy: Option<&str>,
        cli_no_proxy: Option<&str>,
    ) -> Self {
        let mut warnings = Vec::new();

        let env_proxies: Vec<(&str, &str)> = PROXY_ENV_KEYS
            .iter()
            .filter_map(|&k| {
                env.get(k)
                    .and_then(|v| non_empty(Some(v.as_str())))
                    .map(|v| (k, v))
            })
            .collect();

        let proxy_url = if let Some(cli_val) = non_empty(cli_proxy) {
            if !env_proxies.is_empty() {
                let env_desc: Vec<String> = env_proxies
                    .iter()
                    .map(|(k, v)| format!("{k}={}", redact_proxy_url(v)))
                    .collect();
                warnings.push(format!(
                    "Warning: --proxy ({}) overrides proxy environment variable(s): {}",
                    redact_proxy_url(cli_val),
                    env_desc.join(", ")
                ));
            }
            Some(cli_val.to_string())
        } else {
            env_proxies.first().map(|(_, v)| (*v).to_string())
        };

        let env_no_proxies: Vec<(&str, &str)> = NO_PROXY_ENV_KEYS
            .iter()
            .filter_map(|&k| {
                env.get(k)
                    .and_then(|v| non_empty(Some(v.as_str())))
                    .map(|v| (k, v))
            })
            .collect();

        let no_proxy = if let Some(cli_val) = non_empty(cli_no_proxy) {
            if !env_no_proxies.is_empty() {
                let env_desc: Vec<String> = env_no_proxies
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect();
                warnings.push(format!(
                    "Warning: --no-proxy ({cli_val}) overrides environment variable(s): {}",
                    env_desc.join(", ")
                ));
            }
            Some(cli_val.to_string())
        } else {
            env_no_proxies.first().map(|(_, v)| (*v).to_string())
        };

        let insecure = env_truthy(env, "MCP_PROXY_INSECURE");
        if insecure {
            warnings.push(
                "Warning: MCP_PROXY_INSECURE is enabled; TLS certificate verification is disabled for outbound HTTP requests."
                    .to_string(),
            );
        }

        Self {
            proxy_url,
            no_proxy,
            insecure,
            warnings,
        }
    }

    /// Writes any configuration warnings to `stderr` (never `stdout`).
    pub fn emit_warnings(&self) {
        for warning in &self.warnings {
            eprintln!("{warning}");
        }
    }
}

/// Builds a `ureq::Agent` configured with the resolved proxy, timeout, redirect, and TLS settings.
pub fn build_agent(config: &ProxyConfig) -> Result<Agent, String> {
    let mut builder = Agent::config_builder()
        .http_status_as_error(false)
        .timeout_connect(Some(DEFAULT_CONNECT_TIMEOUT))
        .timeout_global(Some(DEFAULT_GLOBAL_TIMEOUT))
        .max_redirects(0);

    if let Some(ref raw_url) = config.proxy_url {
        let parsed = Proxy::new(raw_url)
            .map_err(|e| format!("Invalid proxy URL '{}': {e}", redact_proxy_url(raw_url)))?;

        let proxy = if let Some(ref no_proxy_list) = config.no_proxy {
            let mut pb = Proxy::builder(parsed.protocol())
                .host(parsed.host())
                .port(parsed.port())
                .resolve_target(parsed.resolve_target());
            if let Some(user) = parsed.username() {
                pb = pb.username(user);
            }
            if let Some(pass) = parsed.password() {
                pb = pb.password(pass);
            }
            for entry in no_proxy_list
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                pb = pb.no_proxy(entry);
            }
            pb.build().map_err(|e| {
                format!(
                    "Failed to build proxy '{}' with no-proxy list: {e}",
                    redact_proxy_url(raw_url)
                )
            })?
        } else {
            parsed
        };

        builder = builder.proxy(Some(proxy));
    } else {
        builder = builder.proxy(None);
    }

    if config.insecure {
        let tls = TlsConfig::builder().disable_verification(true).build();
        builder = builder.tls_config(tls);
    }

    Ok(builder.build().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn redacts_credentials_in_proxy_urls() {
        assert_eq!(
            redact_proxy_url("http://alice:s3cr3t@proxy.internal:8080"),
            "http://***:***@proxy.internal:8080"
        );
        assert_eq!(
            redact_proxy_url("socks5://user:p@ssword@127.0.0.1:1080/path"),
            "socks5://***:***@127.0.0.1:1080/path"
        );
        assert_eq!(
            redact_proxy_url("http://tokenonly@proxy.internal:8080"),
            "http://***@proxy.internal:8080"
        );
        assert_eq!(
            redact_proxy_url("http://proxy.internal:8080/foo@bar"),
            "http://proxy.internal:8080/foo@bar"
        );
        assert_eq!(
            redact_proxy_url("http://127.0.0.1:3128"),
            "http://127.0.0.1:3128"
        );
    }

    #[test]
    fn cli_proxy_overrides_env_and_emits_redacted_warning() {
        let mut env = HashMap::new();
        env.insert(
            "HTTPS_PROXY".into(),
            "http://envuser:envpass@env.proxy:8080".into(),
        );
        env.insert("NO_PROXY".into(), "localhost,127.0.0.1".into());

        let cfg = ProxyConfig::from_map_and_cli(
            &env,
            Some("http://cliuser:clipass@cli.proxy:9090"),
            Some(".internal"),
        );

        assert_eq!(
            cfg.proxy_url.as_deref(),
            Some("http://cliuser:clipass@cli.proxy:9090")
        );
        assert_eq!(cfg.no_proxy.as_deref(), Some(".internal"));
        assert_eq!(cfg.warnings.len(), 2);

        let proxy_warn = &cfg.warnings[0];
        assert!(proxy_warn.contains("http://***:***@cli.proxy:9090"));
        assert!(proxy_warn.contains("HTTPS_PROXY=http://***:***@env.proxy:8080"));
        assert!(!proxy_warn.contains("clipass"));
        assert!(!proxy_warn.contains("envpass"));

        let no_proxy_warn = &cfg.warnings[1];
        assert!(no_proxy_warn.contains("--no-proxy (.internal)"));
        assert!(no_proxy_warn.contains("NO_PROXY=localhost,127.0.0.1"));
    }

    #[test]
    fn no_warning_when_only_one_source_is_set() {
        let empty = HashMap::new();
        let cli_only =
            ProxyConfig::from_map_and_cli(&empty, Some("http://127.0.0.1:8080"), Some("localhost"));
        assert!(cli_only.warnings.is_empty());

        let mut env = HashMap::new();
        env.insert("HTTP_PROXY".into(), "http://127.0.0.1:8080".into());
        env.insert("no_proxy".into(), "localhost".into());
        let env_only = ProxyConfig::from_map_and_cli(&env, None, None);
        assert!(env_only.warnings.is_empty());
        assert_eq!(env_only.proxy_url.as_deref(), Some("http://127.0.0.1:8080"));
        assert_eq!(env_only.no_proxy.as_deref(), Some("localhost"));

        let neither = ProxyConfig::from_map_and_cli(&empty, None, None);
        assert!(neither.warnings.is_empty());
        assert!(neither.proxy_url.is_none());
        assert!(neither.no_proxy.is_none());
    }

    #[test]
    fn precedence_and_case_insensitive_socks_proxy_env_vars() {
        let mut env = HashMap::new();
        env.insert("socks_proxy".into(), "socks5://127.0.0.1:1080".into());
        let cfg = ProxyConfig::from_map_and_cli(&env, None, None);
        assert_eq!(cfg.proxy_url.as_deref(), Some("socks5://127.0.0.1:1080"));
        assert!(build_agent(&cfg).is_ok());

        env.insert("SOCKS_PROXY".into(), "socks5h://127.0.0.1:1081".into());
        let cfg = ProxyConfig::from_map_and_cli(&env, None, None);
        assert_eq!(cfg.proxy_url.as_deref(), Some("socks5h://127.0.0.1:1081"));

        env.insert("all_proxy".into(), "http://127.0.0.1:8001".into());
        let cfg = ProxyConfig::from_map_and_cli(&env, None, None);
        assert_eq!(cfg.proxy_url.as_deref(), Some("http://127.0.0.1:8001"));

        env.insert("http_proxy".into(), "http://127.0.0.1:8002".into());
        let cfg = ProxyConfig::from_map_and_cli(&env, None, None);
        assert_eq!(cfg.proxy_url.as_deref(), Some("http://127.0.0.1:8002"));

        env.insert("https_proxy".into(), "http://127.0.0.1:8003".into());
        let cfg = ProxyConfig::from_map_and_cli(&env, None, None);
        assert_eq!(cfg.proxy_url.as_deref(), Some("http://127.0.0.1:8003"));

        env.insert("MCP_PROXY".into(), "http://127.0.0.1:8004".into());
        let cfg = ProxyConfig::from_map_and_cli(&env, None, None);
        assert_eq!(cfg.proxy_url.as_deref(), Some("http://127.0.0.1:8004"));
    }

    #[test]
    fn routes_request_through_local_tcp_http_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local proxy");
        let addr = listener.local_addr().unwrap();

        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept connection");
            let mut reader = BufReader::new(stream.try_clone().unwrap());

            // 1. Read HTTP CONNECT tunnel handshake
            let mut connect_line = String::new();
            reader.read_line(&mut connect_line).unwrap();
            loop {
                let mut header = String::new();
                reader.read_line(&mut header).unwrap();
                if header == "\r\n" || header.is_empty() {
                    break;
                }
            }
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .unwrap();
            stream.flush().unwrap();

            // 2. Read tunneled HTTP request
            let mut request_line = String::new();
            reader.read_line(&mut request_line).unwrap();
            loop {
                let mut header = String::new();
                reader.read_line(&mut header).unwrap();
                if header == "\r\n" || header.is_empty() {
                    break;
                }
            }

            let body = "proxied-ok";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.flush().unwrap();
            (connect_line, request_line)
        });

        let cfg = ProxyConfig {
            proxy_url: Some(format!("http://{addr}")),
            no_proxy: None,
            insecure: false,
            warnings: vec![],
        };
        let agent = build_agent(&cfg).expect("build agent with local proxy");
        let mut resp = agent
            .get("http://example.test/hello")
            .call()
            .expect("request via local proxy");
        assert_eq!(resp.status().as_u16(), 200);
        let body = resp.body_mut().read_to_string().unwrap();
        assert_eq!(body, "proxied-ok");

        let (connect_line, request_line) = handle.join().unwrap();
        assert!(
            connect_line.starts_with("CONNECT example.test:80 HTTP/1.1"),
            "unexpected CONNECT line: {connect_line}"
        );
        assert!(
            request_line.starts_with("GET /hello HTTP/1.1"),
            "unexpected tunneled request line: {request_line}"
        );
    }

    #[test]
    fn mcp_proxy_insecure_emits_warning() {
        let mut env = HashMap::new();
        env.insert("MCP_PROXY_INSECURE".into(), "1".into());
        let cfg = ProxyConfig::from_map_and_cli(&env, None, None);
        assert!(cfg.insecure);
        assert!(
            cfg.warnings
                .iter()
                .any(|w| w.contains("MCP_PROXY_INSECURE"))
        );
    }

    #[test]
    fn agent_does_not_follow_redirects() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind redirect server");
        let addr = listener.local_addr().unwrap();

        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            loop {
                let mut h = String::new();
                let _ = reader.read_line(&mut h);
                if h == "\r\n" || h.is_empty() {
                    break;
                }
            }
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/never\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream.write_all(resp.as_bytes()).unwrap();
            stream.flush().unwrap();
        });

        let agent = build_agent(&ProxyConfig::default()).unwrap();
        let resp = agent
            .get(&format!("http://{addr}/start"))
            .call()
            .expect("302 should be returned directly without following");
        assert_eq!(resp.status().as_u16(), 302);
        handle.join().unwrap();
    }
}
