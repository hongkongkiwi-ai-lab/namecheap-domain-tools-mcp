use std::io::Read;
use std::sync::Arc;

use serde_json::{Value, json};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

use crate::mcp::handle_message;
use crate::namecheap::NamecheapClient;

const MAX_BODY_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
const SERVER_NAME: &str = "namecheap-domain-tools-mcp";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone)]
pub struct HttpServerConfig {
    pub host: String,
    pub port: u16,
    pub api_key: Option<String>,
}

impl HttpServerConfig {
    pub fn from_env_and_cli(
        cli_host: Option<String>,
        cli_port: Option<u16>,
        cli_api_key: Option<String>,
    ) -> Result<Self, String> {
        let host = cli_host
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("NAMECHEAP_MCP_HOST")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or_else(|| "127.0.0.1".to_string());

        let port = match cli_port {
            Some(p) => p,
            None => match std::env::var("NAMECHEAP_MCP_PORT") {
                Ok(raw) if !raw.trim().is_empty() => raw
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid NAMECHEAP_MCP_PORT value: '{raw}'"))?,
                _ => 8080,
            },
        };

        let api_key = cli_api_key
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("NAMECHEAP_MCP_API_KEY")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| {
                std::env::var("MCP_API_KEY")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });

        Ok(Self {
            host,
            port,
            api_key,
        })
    }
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

fn handle_request(mut request: Request, client: &NamecheapClient, api_key: Option<&str>) {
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
    let bind_addr = format!("{}:{}", config.host, config.port);
    let server =
        Server::http(&bind_addr).map_err(|e| format!("Failed to bind HTTP server on {bind_addr}: {e}"))?;
    let auth_status = if config.api_key.is_some() {
        "enabled"
    } else {
        "disabled"
    };
    eprintln!(
        "{SERVER_NAME} v{SERVER_VERSION} listening on http://{bind_addr} (endpoints: POST /mcp, GET /health; auth: {auth_status})"
    );

    let api_key = Arc::new(config.api_key.clone());
    for request in server.incoming_requests() {
        let client = Arc::clone(&client);
        let api_key = Arc::clone(&api_key);
        std::thread::spawn(move || {
            handle_request(request, &client, api_key.as_deref());
        });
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
        let server = Arc::new(Server::http("127.0.0.1:0").expect("bind ephemeral port"));
        let addr = server.server_addr().to_ip().expect("ip addr").to_string();
        let client = Arc::new(NamecheapClient::new(HashMap::new(), Box::new(DummyTransport)));
        let key = api_key.map(|s| s.to_string());
        let server_bg = Arc::clone(&server);
        std::thread::spawn(move || {
            for req in server_bg.incoming_requests() {
                handle_request(req, &client, key.as_deref());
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
        let health_json: Value = serde_json::from_str(&health.body_mut().read_to_string().unwrap()).unwrap();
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
        let init_json: Value = serde_json::from_str(&init.body_mut().read_to_string().unwrap()).unwrap();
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
}
