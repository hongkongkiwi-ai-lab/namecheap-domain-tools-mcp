use std::collections::HashMap;
use std::io::Read;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

use crate::mcp::handle_message;
use crate::namecheap::NamecheapClient;

const MAX_BODY_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
const MAX_CONCURRENT_REQUESTS: usize = 64;
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const SERVER_NAME: &str = "namecheap-domain-tools-mcp";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone)]
pub struct HttpServerConfig {
    pub host: String,
    pub port: u16,
    pub api_key: Option<String>,
    pub allow_unauthenticated: bool,
    pub allowed_hosts: Vec<String>,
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

pub fn is_loopback_bind_host(host: &str) -> bool {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.eq_ignore_ascii_case("localhost")
        || unbracketed
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

impl HttpServerConfig {
    pub fn from_env_and_cli(
        cli_host: Option<String>,
        cli_port: Option<u16>,
        cli_api_key: Option<String>,
        cli_allow_unauthenticated: bool,
    ) -> Result<Self, String> {
        let env: HashMap<String, String> = std::env::vars().collect();
        Self::from_env_map_and_cli(
            &env,
            cli_host,
            cli_port,
            cli_api_key,
            cli_allow_unauthenticated,
        )
    }

    pub fn from_env_map_and_cli(
        env: &HashMap<String, String>,
        cli_host: Option<String>,
        cli_port: Option<u16>,
        cli_api_key: Option<String>,
        cli_allow_unauthenticated: bool,
    ) -> Result<Self, String> {
        let host = cli_host
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                env.get("NAMECHEAP_MCP_HOST")
                    .cloned()
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or_else(|| "127.0.0.1".to_string());

        let port = match cli_port {
            Some(p) => p,
            None => match env.get("NAMECHEAP_MCP_PORT") {
                Some(raw) if !raw.trim().is_empty() => raw
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid NAMECHEAP_MCP_PORT value: '{raw}'"))?,
                _ => 8080,
            },
        };

        let api_key = cli_api_key
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                env.get("NAMECHEAP_MCP_API_KEY")
                    .cloned()
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| {
                env.get("MCP_API_KEY")
                    .cloned()
                    .filter(|s| !s.trim().is_empty())
            });

        let allow_unauthenticated =
            cli_allow_unauthenticated || env_truthy(env, "MCP_ALLOW_UNAUTHENTICATED");

        if !is_loopback_bind_host(&host) && api_key.is_none() && !allow_unauthenticated {
            return Err(format!(
                "Refusing to bind HTTP server on non-loopback address '{host}' without authentication. Set --api-key / NAMECHEAP_MCP_API_KEY / MCP_API_KEY, or explicitly opt in with --allow-unauthenticated / MCP_ALLOW_UNAUTHENTICATED=1."
            ));
        }

        let allowed_hosts: Vec<String> = env
            .get("MCP_ALLOWED_HOSTS")
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        Ok(Self {
            host,
            port,
            api_key,
            allow_unauthenticated,
            allowed_hosts,
        })
    }
}

/// Normalize a Host header or authority by stripping port and bracketed IPv6 wrappers.
pub fn normalize_host_header(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return rest[..end].to_ascii_lowercase();
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return trimmed.to_ascii_lowercase();
    }
    trimmed.split(':').next().unwrap_or("").to_ascii_lowercase()
}

/// Normalize an entry in `MCP_ALLOWED_HOSTS` (accepts `[::1]`, `[::1]:8080`, `example.com:8080`, etc.).
pub fn normalize_allowed_host(allowed: &str) -> String {
    normalize_host_header(allowed)
}

/// Check if an incoming `Host` header is permitted (DNS rebinding protection).
pub fn is_allowed_host(host_header: Option<&str>, extra_hosts: &[String]) -> bool {
    let Some(raw) = host_header else {
        return false;
    };
    let host = normalize_host_header(raw);
    if host.is_empty() {
        return false;
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
    {
        return true;
    }
    extra_hosts
        .iter()
        .any(|allowed| normalize_allowed_host(allowed) == host)
}

/// Check if an incoming `Origin` header is permitted (prevents cross-origin browser attacks).
/// Non-browser MCP clients typically omit `Origin`; when absent, requests are allowed.
/// When present, the origin must be a valid `http`/`https` origin whose host is loopback or in `extra_hosts`.
pub fn is_allowed_origin(origin_header: Option<&str>, extra_hosts: &[String]) -> bool {
    let Some(raw) = origin_header else {
        return true;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("null")
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let rest = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        &trimmed[8..]
    } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        &trimmed[7..]
    } else {
        return false;
    };
    // RFC 6454 Origin has no userinfo, path, query, or fragment.
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
    {
        return false;
    }
    is_allowed_host(Some(authority), extra_hosts)
}

fn get_header<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request.headers().iter().find_map(|h| {
        if h.field.as_str().as_str().eq_ignore_ascii_case(name) {
            Some(h.value.as_str())
        } else {
            None
        }
    })
}

struct ActiveRequestGuard(Arc<AtomicUsize>);

impl Drop for ActiveRequestGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_slot(counter: &Arc<AtomicUsize>, max: usize) -> Option<ActiveRequestGuard> {
    counter
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            if cur < max { Some(cur + 1) } else { None }
        })
        .ok()
        .map(|_| ActiveRequestGuard(Arc::clone(counter)))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_authorized(request: &Request, expected_key: &str) -> bool {
    for header in request.headers() {
        let field = header.field.as_str().as_str();
        let value = header.value.as_str().trim();
        if field.eq_ignore_ascii_case("authorization") {
            if let Some(rest) = value.get(..7)
                && rest.eq_ignore_ascii_case("bearer ")
            {
                let token = value[7..].trim();
                if constant_time_eq(token.as_bytes(), expected_key.as_bytes()) {
                    return true;
                }
            }
        } else if field.eq_ignore_ascii_case("x-api-key")
            && constant_time_eq(value.as_bytes(), expected_key.as_bytes())
        {
            return true;
        }
    }
    false
}

fn json_response(status: u16, body: &Value) -> Response<std::io::Cursor<Vec<u8>>> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::from_data(bytes).with_status_code(StatusCode(status));
    if let Ok(header) = Header::from_bytes("Content-Type", "application/json") {
        resp = resp.with_header(header);
    }
    resp
}

fn empty_response(status: u16) -> Response<std::io::Cursor<Vec<u8>>> {
    Response::from_data(Vec::new()).with_status_code(StatusCode(status))
}

fn handle_request(
    mut request: Request,
    client: &NamecheapClient,
    api_key: Option<&str>,
    allowed_hosts: &[String],
) {
    let url_path = request.url().split('?').next().unwrap_or(request.url());
    let method = request.method().clone();

    match (method, url_path) {
        (Method::Get, "/health") => {
            let body = json!({
                "status": "ok",
                "name": SERVER_NAME,
                "version": SERVER_VERSION,
            });
            let _ = request.respond(json_response(200, &body));
        }
        (Method::Post, "/mcp") => {
            let host_header = get_header(&request, "host");
            if !is_allowed_host(host_header, allowed_hosts) {
                let body = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32003,
                        "message": "Forbidden host header"
                    }
                });
                let _ = request.respond(json_response(403, &body));
                return;
            }

            let origin_header = get_header(&request, "origin");
            if !is_allowed_origin(origin_header, allowed_hosts) {
                let body = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32003,
                        "message": "Forbidden origin header"
                    }
                });
                let _ = request.respond(json_response(403, &body));
                return;
            }

            if let Some(expected) = api_key
                && !is_authorized(&request, expected)
            {
                let body = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32001,
                        "message": "Unauthorized"
                    }
                });
                let _ = request.respond(json_response(401, &body));
                return;
            }

            let mut buf = Vec::new();
            let read_result = request
                .as_reader()
                .take((MAX_BODY_BYTES + 1) as u64)
                .read_to_end(&mut buf);
            if let Err(e) = read_result {
                let body = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32700,
                        "message": format!("Failed to read request body: {e}")
                    }
                });
                let _ = request.respond(json_response(400, &body));
                return;
            }
            if buf.len() > MAX_BODY_BYTES {
                let body = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32600,
                        "message": "Request body too large"
                    }
                });
                let _ = request.respond(json_response(413, &body));
                return;
            }

            let msg: Value = match serde_json::from_slice(&buf) {
                Ok(v) => v,
                Err(_) => {
                    let body = json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": {
                            "code": -32700,
                            "message": "Parse error"
                        }
                    });
                    let _ = request.respond(json_response(400, &body));
                    return;
                }
            };

            match futures_executor::block_on(handle_message(client, &msg)) {
                Some(resp_json) => {
                    let _ = request.respond(json_response(200, &resp_json));
                }
                None => {
                    let _ = request.respond(empty_response(202));
                }
            }
        }
        (_, "/mcp") | (_, "/health") => {
            let body = json!({ "error": "Method not allowed" });
            let _ = request.respond(json_response(405, &body));
        }
        _ => {
            let body = json!({ "error": "Not found" });
            let _ = request.respond(json_response(404, &body));
        }
    }
}

pub fn serve(client: Arc<NamecheapClient>, config: &HttpServerConfig) -> Result<(), String> {
    if !is_loopback_bind_host(&config.host)
        && config.api_key.is_none()
        && !config.allow_unauthenticated
    {
        return Err(format!(
            "Refusing to bind HTTP server on non-loopback address '{}' without authentication. Set --api-key / NAMECHEAP_MCP_API_KEY / MCP_API_KEY, or explicitly opt in with --allow-unauthenticated / MCP_ALLOW_UNAUTHENTICATED=1.",
            config.host
        ));
    }

    let bind_addr = format!("{}:{}", config.host, config.port);
    let server = Arc::new(
        Server::http(&bind_addr)
            .map_err(|e| format!("Failed to bind HTTP server on {bind_addr}: {e}"))?,
    );
    let auth_status = if config.api_key.is_some() {
        "enabled"
    } else {
        "disabled"
    };
    eprintln!(
        "{SERVER_NAME} v{SERVER_VERSION} listening on http://{bind_addr} (endpoints: POST /mcp, GET /health; auth: {auth_status})"
    );

    let shutdown = Arc::new(AtomicBool::new(false));
    let server_for_signal = Arc::clone(&server);
    let shutdown_for_signal = Arc::clone(&shutdown);
    if let Err(e) = ctrlc::set_handler(move || {
        if !shutdown_for_signal.swap(true, Ordering::SeqCst) {
            eprintln!("Received shutdown signal, stopping {SERVER_NAME} HTTP server gracefully...");
            server_for_signal.unblock();
        }
    }) {
        eprintln!("Warning: failed to install shutdown signal handler: {e}");
    }

    let api_key = Arc::new(config.api_key.clone());
    let allowed_hosts = Arc::new(config.allowed_hosts.clone());
    let active_requests = Arc::new(AtomicUsize::new(0));

    for request in server.incoming_requests() {
        if shutdown.load(Ordering::Acquire) {
            let body = json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {
                    "code": -32000,
                    "message": "Server shutting down"
                }
            });
            let _ = request.respond(json_response(503, &body));
            break;
        }

        let Some(guard) = try_acquire_slot(&active_requests, MAX_CONCURRENT_REQUESTS) else {
            let body = json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {
                    "code": -32000,
                    "message": "Server busy: too many concurrent requests"
                }
            });
            let mut resp = json_response(503, &body);
            if let Ok(h) = Header::from_bytes("Retry-After", "1") {
                resp = resp.with_header(h);
            }
            let _ = request.respond(resp);
            continue;
        };

        let client = Arc::clone(&client);
        let api_key = Arc::clone(&api_key);
        let allowed_hosts = Arc::clone(&allowed_hosts);
        if std::thread::Builder::new()
            .name("mcp-http-worker".to_string())
            .spawn(move || {
                let _guard = guard;
                handle_request(request, &client, api_key.as_deref(), &allowed_hosts);
            })
            .is_err()
        {
            eprintln!("Warning: failed to spawn HTTP worker thread");
        }
    }

    let deadline = Instant::now() + SHUTDOWN_DRAIN_TIMEOUT;
    while active_requests.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::namecheap::{HttpResponse, HttpTransport};
    use std::collections::HashMap;

    struct DummyTransport;
    #[async_trait::async_trait]
    impl HttpTransport for DummyTransport {
        async fn request(
            &self,
            _method: &str,
            _url: &str,
            _params: &[(String, String)],
            _headers: &[(String, String)],
        ) -> Result<HttpResponse, String> {
            Ok(HttpResponse {
                status: 200,
                body: String::new(),
            })
        }
    }

    fn spawn_test_server(api_key: Option<&str>) -> (String, Arc<Server>) {
        spawn_test_server_with_hosts(api_key, vec![])
    }

    fn spawn_test_server_with_hosts(
        api_key: Option<&str>,
        allowed_hosts: Vec<String>,
    ) -> (String, Arc<Server>) {
        let server = Arc::new(Server::http("127.0.0.1:0").expect("bind ephemeral port"));
        let addr = server.server_addr().to_ip().expect("ip addr").to_string();
        let client = Arc::new(NamecheapClient::new(
            HashMap::new(),
            Box::new(DummyTransport),
        ));
        let key = api_key.map(|s| s.to_string());
        let server_bg = Arc::clone(&server);
        std::thread::spawn(move || {
            for req in server_bg.incoming_requests() {
                handle_request(req, &client, key.as_deref(), &allowed_hosts);
            }
        });
        (format!("http://{addr}"), server)
    }

    fn test_agent() -> ureq::Agent {
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into()
    }

    #[test]
    fn health_and_mcp_without_auth() {
        let (base, server) = spawn_test_server(None);
        let agent = test_agent();

        let mut health = agent.get(&format!("{base}/health")).call().unwrap();
        assert_eq!(health.status().as_u16(), 200);
        let health_json: Value =
            serde_json::from_str(&health.body_mut().read_to_string().unwrap()).unwrap();
        assert_eq!(health_json["status"], "ok");
        assert_eq!(health_json["name"], SERVER_NAME);

        let mut init = agent
            .post(&format!("{base}/mcp"))
            .header("Content-Type", "application/json")
            .send(
                json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
                    .to_string(),
            )
            .unwrap();
        assert_eq!(init.status().as_u16(), 200);
        let init_json: Value =
            serde_json::from_str(&init.body_mut().read_to_string().unwrap()).unwrap();
        assert_eq!(init_json["result"]["serverInfo"]["name"], SERVER_NAME);

        let notif = agent
            .post(&format!("{base}/mcp"))
            .header("Content-Type", "application/json")
            .send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string())
            .unwrap();
        assert_eq!(notif.status().as_u16(), 202);

        let bad = agent
            .post(&format!("{base}/mcp"))
            .header("Content-Type", "application/json")
            .send("not-json")
            .unwrap();
        assert_eq!(bad.status().as_u16(), 400);

        server.unblock();
    }

    #[test]
    fn mcp_enforces_bearer_and_x_api_key() {
        let (base, server) = spawn_test_server(Some("s3cr3t-key"));
        let agent = test_agent();
        let payload = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string();

        // Health remains accessible without auth
        let health = agent.get(&format!("{base}/health")).call().unwrap();
        assert_eq!(health.status().as_u16(), 200);

        // Missing auth -> 401
        let no_auth = agent
            .post(&format!("{base}/mcp"))
            .header("Content-Type", "application/json")
            .send(&payload)
            .unwrap();
        assert_eq!(no_auth.status().as_u16(), 401);

        // Wrong auth -> 401
        let wrong_auth = agent
            .post(&format!("{base}/mcp"))
            .header("Content-Type", "application/json")
            .header("Authorization", "Bearer wrong")
            .send(&payload)
            .unwrap();
        assert_eq!(wrong_auth.status().as_u16(), 401);

        // Bearer auth -> 200
        let mut bearer_ok = agent
            .post(&format!("{base}/mcp"))
            .header("Content-Type", "application/json")
            .header("Authorization", "Bearer s3cr3t-key")
            .send(&payload)
            .unwrap();
        assert_eq!(bearer_ok.status().as_u16(), 200);
        let bearer_json: Value =
            serde_json::from_str(&bearer_ok.body_mut().read_to_string().unwrap()).unwrap();
        assert!(bearer_json["result"]["tools"].is_array());

        // X-API-Key auth -> 200
        let x_api_ok = agent
            .post(&format!("{base}/mcp"))
            .header("Content-Type", "application/json")
            .header("X-API-Key", "s3cr3t-key")
            .send(&payload)
            .unwrap();
        assert_eq!(x_api_ok.status().as_u16(), 200);

        server.unblock();
    }

    #[test]
    fn non_loopback_bind_requires_auth_or_explicit_opt_in() {
        let empty = HashMap::new();

        // Loopback without auth is allowed
        assert!(
            HttpServerConfig::from_env_map_and_cli(
                &empty,
                Some("127.0.0.1".into()),
                None,
                None,
                false
            )
            .is_ok()
        );
        assert!(
            HttpServerConfig::from_env_map_and_cli(
                &empty,
                Some("localhost".into()),
                None,
                None,
                false
            )
            .is_ok()
        );
        assert!(
            HttpServerConfig::from_env_map_and_cli(&empty, Some("::1".into()), None, None, false)
                .is_ok()
        );

        // Non-loopback without auth is refused by default
        let err = HttpServerConfig::from_env_map_and_cli(
            &empty,
            Some("0.0.0.0".into()),
            None,
            None,
            false,
        )
        .unwrap_err();
        assert!(err.contains("non-loopback"));

        // Non-loopback with API key is allowed
        assert!(
            HttpServerConfig::from_env_map_and_cli(
                &empty,
                Some("0.0.0.0".into()),
                None,
                Some("s3cr3t".into()),
                false
            )
            .is_ok()
        );

        // Non-loopback with CLI opt-in is allowed
        assert!(
            HttpServerConfig::from_env_map_and_cli(
                &empty,
                Some("0.0.0.0".into()),
                None,
                None,
                true
            )
            .is_ok()
        );

        // Non-loopback with env opt-in is allowed
        let mut opt_in_env = HashMap::new();
        opt_in_env.insert("MCP_ALLOW_UNAUTHENTICATED".into(), "1".into());
        assert!(
            HttpServerConfig::from_env_map_and_cli(
                &opt_in_env,
                Some("0.0.0.0".into()),
                None,
                None,
                false
            )
            .is_ok()
        );
    }

    #[test]
    fn host_and_origin_validation_blocks_dns_rebinding_and_foreign_origins() {
        assert!(is_allowed_host(Some("localhost:8080"), &[]));
        assert!(is_allowed_host(Some("127.0.0.1:8080"), &[]));
        assert!(is_allowed_host(Some("[::1]:8080"), &[]));
        assert!(is_allowed_host(Some("sub.localhost:3000"), &[]));
        assert!(!is_allowed_host(Some("evil.example.com"), &[]));
        assert!(!is_allowed_host(None, &[]));
        assert!(is_allowed_host(
            Some("mcp.internal:8080"),
            &["mcp.internal".into()]
        ));

        assert!(is_allowed_origin(None, &[]));
        assert!(is_allowed_origin(Some("http://localhost:8080"), &[]));
        assert!(is_allowed_origin(Some("https://127.0.0.1:8443"), &[]));
        assert!(is_allowed_origin(Some("http://[::1]:8080"), &[]));
        assert!(!is_allowed_origin(Some("https://evil.example.com"), &[]));
        assert!(!is_allowed_origin(Some("null"), &[]));
        assert!(!is_allowed_origin(Some("http://evil@localhost"), &[]));
        assert!(!is_allowed_origin(Some("ftp://localhost:8080"), &[]));
        assert!(is_allowed_origin(
            Some("https://mcp.internal:8443"),
            &["mcp.internal".into()]
        ));

        let (base, server) = spawn_test_server_with_hosts(None, vec!["mcp.internal".into()]);
        let agent = test_agent();
        let payload = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}).to_string();

        // Foreign Origin -> 403
        let bad_origin = agent
            .post(&format!("{base}/mcp"))
            .header("Content-Type", "application/json")
            .header("Origin", "https://evil.example.com")
            .send(&payload)
            .unwrap();
        assert_eq!(bad_origin.status().as_u16(), 403);

        // Null Origin -> 403
        let null_origin = agent
            .post(&format!("{base}/mcp"))
            .header("Content-Type", "application/json")
            .header("Origin", "null")
            .send(&payload)
            .unwrap();
        assert_eq!(null_origin.status().as_u16(), 403);

        // Foreign Host -> 403
        let bad_host = agent
            .post(&format!("{base}/mcp"))
            .header("Content-Type", "application/json")
            .header("Host", "evil.example.com")
            .send(&payload)
            .unwrap();
        assert_eq!(bad_host.status().as_u16(), 403);

        // Allowed custom Host + Origin -> 200
        let ok_custom = agent
            .post(&format!("{base}/mcp"))
            .header("Content-Type", "application/json")
            .header("Host", "mcp.internal:8080")
            .header("Origin", "https://mcp.internal:8080")
            .send(&payload)
            .unwrap();
        assert_eq!(ok_custom.status().as_u16(), 200);

        server.unblock();
    }

    #[test]
    fn concurrency_slot_guard_enforces_bound_and_releases_on_drop() {
        let active = Arc::new(AtomicUsize::new(0));
        let g1 = try_acquire_slot(&active, 2).expect("slot 1");
        let g2 = try_acquire_slot(&active, 2).expect("slot 2");
        assert!(try_acquire_slot(&active, 2).is_none());
        drop(g1);
        let g3 = try_acquire_slot(&active, 2).expect("slot freed");
        drop(g2);
        drop(g3);
        assert_eq!(active.load(Ordering::Acquire), 0);
    }
}
