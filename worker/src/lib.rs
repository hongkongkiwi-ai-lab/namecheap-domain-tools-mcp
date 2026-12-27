use std::collections::HashMap;

use async_trait::async_trait;
use namecheap_domain_tools_mcp::mcp::handle_message;
use namecheap_domain_tools_mcp::namecheap::{HttpResponse, HttpTransport, NamecheapClient};
use serde_json::{Value, json};
use wasm_bindgen::JsValue;
use worker::*;

const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

const FORWARDED_ENV_KEYS: &[&str] = &[
    "NAMECHEAP_API_USER",
    "NAMECHEAP_API_KEY",
    "NAMECHEAP_USERNAME",
    "NAMECHEAP_CLIENT_IP",
    "NAMECHEAP_SANDBOX",
    "NAMECHEAP_PROXY_URL",
    "NAMECHEAP_PROXY_TOKEN",
    "NAMECHEAP_MODE",
    "NAMECHEAP_READ_ONLY",
    "NAMECHEAP_ALLOW_WRITE",
    "NAMECHEAP_ALLOW_DESTRUCTIVE",
    "NAMECHEAP_ALLOW_PAID",
    "NAMECHEAP_ALLOW_PURCHASE",
    "NAMECHEAP_ALLOW_TRANSFER",
    "NAMECHEAP_ALLOW_UNLOCK",
    "NAMECHEAP_ALLOW_DNS_WRITE",
    "NAMECHEAP_ALLOW_DNS_REPLACE",
    "NAMECHEAP_ALLOW_SSL_REVOKE",
    "NAMECHEAP_MAX_PURCHASE_USD",
    "NAMECHEAP_ENABLED_FEATURES",
    "NAMECHEAP_DISABLED_FEATURES",
    "NAMECHEAP_ENABLED_TOOLS",
    "NAMECHEAP_DISABLED_TOOLS",
    "NAMECHEAP_ENABLED_ACTIONS",
    "NAMECHEAP_DISABLED_ACTIONS",
    "NAMECHEAP_ALLOWED_DOMAINS",
    "NAMECHEAP_PROTECTED_DOMAINS",
    "NAMECHEAP_DISABLE_BACKUPS",
];

fn form_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => {
                out.push(byte as char);
            }
            b' ' => out.push('+'),
            b => {
                out.push('%');
                out.push(char::from_digit((b >> 4) as u32, 16).unwrap().to_ascii_uppercase());
                out.push(char::from_digit((b & 0x0f) as u32, 16).unwrap().to_ascii_uppercase());
            }
        }
    }
    out
}

fn form_encode(params: &[(String, String)]) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{}={}", form_encode_component(k), form_encode_component(v)))
        .collect::<Vec<_>>()
        .join("&")
}

#[derive(Clone, Default)]
struct WorkerHttpTransport;

#[async_trait]
impl HttpTransport for WorkerHttpTransport {
    async fn request(
        &self,
        method: &str,
        url: &str,
        params: &[(String, String)],
        headers: &[(String, String)],
    ) -> std::result::Result<HttpResponse, String> {
        let method = method.to_string();
        let url = url.to_string();
        let params = params.to_vec();
        let headers = headers.to_vec();
        let (sender, receiver) = futures::channel::oneshot::channel();
        wasm_bindgen_futures::spawn_local(async move {
            let result = fetch_inner(&method, &url, &params, &headers).await;
            let _ = sender.send(result);
        });
        receiver
            .await
            .map_err(|err| format!("worker fetch task cancelled: {err}"))?
    }
}

async fn fetch_inner(
    method: &str,
    url: &str,
    params: &[(String, String)],
    headers: &[(String, String)],
) -> std::result::Result<HttpResponse, String> {
    let encoded = form_encode(params);
    let is_post = method.eq_ignore_ascii_case("POST");
    let final_url = if is_post || encoded.is_empty() {
        url.to_string()
    } else if url.contains('?') {
        format!("{url}&{encoded}")
    } else {
        format!("{url}?{encoded}")
    };

    let request_headers = Headers::new();
    for (name, value) in headers {
        request_headers
            .set(name, value)
            .map_err(|err| format!("header error for {final_url}: {err}"))?;
    }
    if is_post {
        request_headers
            .set("Content-Type", "application/x-www-form-urlencoded")
            .map_err(|err| format!("header error for {final_url}: {err}"))?;
    }

    let mut init = RequestInit::new();
    init.with_method(if is_post { Method::Post } else { Method::Get })
        .with_headers(request_headers);
    if is_post {
        init.with_body(Some(JsValue::from_str(&encoded)));
    }

    let request = Request::new_with_init(&final_url, &init)
        .map_err(|err| format!("creating request for {final_url}: {err}"))?;
    let mut response = Fetch::Request(request)
        .send()
        .await
        .map_err(|err| format!("fetching {final_url}: {err}"))?;
    let status = response.status_code();
    let body = response
        .text()
        .await
        .map_err(|err| format!("reading body from {final_url}: {err}"))?;
    Ok(HttpResponse { status, body })
}

fn collect_env(env: &Env) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for key in FORWARDED_ENV_KEYS {
        if let Ok(val) = env.var(key) {
            let s = val.to_string();
            if !s.trim().is_empty() {
                map.insert((*key).to_string(), s);
            }
        }
    }
    map.entry("NAMECHEAP_DISABLE_BACKUPS".to_string())
        .or_insert_with(|| "1".to_string());
    map
}

fn cors(mut response: Response) -> Result<Response> {
    let headers = response.headers_mut();
    headers.set("Access-Control-Allow-Origin", "*")?;
    headers.set(
        "Access-Control-Allow-Headers",
        "Content-Type, Authorization, X-API-Key, Mcp-Session-Id",
    )?;
    headers.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")?;
    headers.set("Access-Control-Expose-Headers", "Mcp-Session-Id")?;
    Ok(response)
}

fn json_response(value: &Value) -> Result<Response> {
    cors(Response::from_json(value)?)
}

fn rpc_error(id: Value, code: i64, message: &str) -> Response {
    json_response(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    }))
    .unwrap_or_else(|_| Response::error("serialization failed", 500).unwrap())
}

fn authorized(req: &Request, env: &Env) -> bool {
    let expected = ["NAMECHEAP_MCP_API_KEY", "MCP_API_KEY"]
        .iter()
        .find_map(|name| env.var(name).ok())
        .map(|v| v.to_string())
        .filter(|v| !v.trim().is_empty());
    let Some(expected) = expected else {
        return true;
    };
    let bearer = req
        .headers()
        .get("Authorization")
        .ok()
        .flatten()
        .and_then(|value| {
            value
                .strip_prefix("Bearer ")
                .or_else(|| value.strip_prefix("bearer "))
                .map(|s| s.to_string())
        });
    let api_key = req.headers().get("X-API-Key").ok().flatten();
    bearer.is_some_and(|value| constant_time_eq(value.as_bytes(), expected.as_bytes()))
        || api_key.is_some_and(|value| constant_time_eq(value.as_bytes(), expected.as_bytes()))
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in left.iter().zip(right) {
        difference |= left ^ right;
    }
    difference == 0
}

async fn handle_rpc(req: Request, env: &Env) -> Result<Response> {
    let mut req = req;
    let payload: Value = match req.json().await {
        Ok(payload) => payload,
        Err(err) => return Ok(rpc_error(Value::Null, -32700, &format!("Parse error: {err}"))),
    };

    let client = NamecheapClient::new(collect_env(env), Box::new(WorkerHttpTransport));

    if let Some(batch) = payload.as_array() {
        let mut responses = Vec::with_capacity(batch.len());
        for item in batch {
            if let Some(response) = handle_message(&client, item).await {
                responses.push(response);
            }
        }
        return json_response(&Value::Array(responses));
    }

    match handle_message(&client, &payload).await {
        Some(response) => json_response(&response),
        None => cors(Response::empty()?.with_status(202)),
    }
}

#[event(fetch)]
async fn main(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let path = req.path();
    if req.method() == Method::Options {
        return cors(Response::empty()?.with_status(204));
    }
    if path == "/health" {
        return json_response(&json!({
            "status": "ok",
            "service": "namecheap-domain-tools-mcp",
            "version": SERVER_VERSION,
            "transport": "streamable-http",
            "runtime": "cloudflare-workers",
        }));
    }
    if path != "/mcp" && !path.starts_with("/mcp/") && path != "/" {
        return cors(Response::error("Not found", 404)?);
    }
    if req.method() != Method::Post {
        return cors(Response::error("Use POST for Streamable HTTP MCP", 405)?);
    }
    if !authorized(&req, &env) {
        return cors(Response::error("Unauthorized", 401)?);
    }
    handle_rpc(req, &env).await
}

#[cfg(test)]
mod tests {
    use super::{constant_time_eq, form_encode};

    #[test]
    fn api_keys_are_compared_without_early_exit() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secrex"));
        assert!(!constant_time_eq(b"secret", b"secret-longer"));
    }

    #[test]
    fn form_encoding_escapes_spaces_and_specials() {
        let encoded = form_encode(&[
            ("a".to_string(), "hello world".to_string()),
            ("b".to_string(), "x&y=1".to_string()),
        ]);
        assert_eq!(encoded, "a=hello+world&b=x%26y%3D1");
    }
}
