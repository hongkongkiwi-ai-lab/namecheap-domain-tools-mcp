use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::Mutex;

use roxmltree::{Document, Node};
use serde_json::{Map, Value, json};

#[cfg(feature = "native")]
use crate::proxy::{ProxyConfig, build_agent};
use crate::security::SecurityPolicy;

const MULTI_PART_TLDS: &[&str] = &[
    "co.uk", "org.uk", "me.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "com.au", "net.au",
    "org.au", "id.au", "asn.au", "co.nz", "net.nz", "org.nz", "govt.nz", "com.hk", "org.hk",
    "net.hk", "edu.hk", "gov.hk", "com.sg", "org.sg", "net.sg", "co.jp", "ne.jp", "or.jp",
    "com.br", "net.br", "org.br", "com.mx", "com.cn", "net.cn", "org.cn", "co.in", "net.in",
    "org.in", "firm.in", "co.za", "com.tw", "com.tr", "co.kr", "co.il",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainParts {
    pub domain: String,
    pub sld: String,
    pub tld: String,
}

pub fn split_domain(raw: &str) -> Result<DomainParts, String> {
    let domain = raw.trim().to_ascii_lowercase();
    let domain = domain.trim_end_matches('.');
    let parts: Vec<&str> = domain.split('.').filter(|s| !s.is_empty()).collect();
    if parts.len() < 2 {
        return Err(format!(
            "Invalid domain \"{raw}\": expected at least SLD and TLD."
        ));
    }
    if parts.len() >= 3 {
        let last_two = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
        if MULTI_PART_TLDS.contains(&last_two.as_str()) {
            return Ok(DomainParts {
                domain: domain.to_string(),
                sld: parts[..parts.len() - 2].join("."),
                tld: last_two,
            });
        }
    }
    Ok(DomainParts {
        domain: domain.to_string(),
        sld: parts[..parts.len() - 1].join("."),
        tld: parts[parts.len() - 1].to_string(),
    })
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

#[async_trait]
pub trait HttpTransport: Send + Sync {
    async fn request(
        &self,
        method: &str,
        url: &str,
        params: &[(String, String)],
        headers: &[(String, String)],
    ) -> Result<HttpResponse, String>;
}

#[cfg(feature = "native")]
pub struct UreqTransport {
    agent: ureq::Agent,
}

#[cfg(feature = "native")]
impl UreqTransport {
    pub fn from_proxy_config(config: &ProxyConfig) -> Result<Self, String> {
        let agent = build_agent(config)?;
        Ok(Self { agent })
    }
}

#[cfg(feature = "native")]
impl Default for UreqTransport {
    fn default() -> Self {
        let agent = build_agent(&ProxyConfig::default())
            .expect("default ureq agent configuration must be valid");
        Self { agent }
    }
}

#[cfg(feature = "native")]
#[async_trait]
impl HttpTransport for UreqTransport {
    async fn request(
        &self,
        method: &str,
        url: &str,
        params: &[(String, String)],
        headers: &[(String, String)],
    ) -> Result<HttpResponse, String> {
        let mut res = if method.eq_ignore_ascii_case("POST") {
            let mut req = self.agent.post(url);
            for (k, v) in headers {
                req = req.header(k.as_str(), v.as_str());
            }
            let form: Vec<(&str, &str)> = params
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            req.send_form(form)
                .map_err(|e| format!("HTTP POST failed: {e}"))?
        } else {
            let mut req = self.agent.get(url);
            for (k, v) in headers {
                req = req.header(k.as_str(), v.as_str());
            }
            for (k, v) in params {
                req = req.query(k.as_str(), v.as_str());
            }
            req.call().map_err(|e| format!("HTTP GET failed: {e}"))?
        };

        let status = res.status().as_u16();
        let body = res
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("Failed to read HTTP response body: {e}"))?;
        Ok(HttpResponse { status, body })
    }
}

#[derive(Debug, Clone)]
pub struct ApiResponseData {
    pub raw_xml: String,
    pub warnings: Vec<Value>,
}

pub struct NamecheapClient {
    env: HashMap<String, String>,
    transport: Box<dyn HttpTransport>,
    cached_ip: Mutex<Option<String>>,
    policy: SecurityPolicy,
}

impl NamecheapClient {
    #[cfg(feature = "native")]
    #[allow(dead_code)]
    pub fn from_env() -> Self {
        let env: HashMap<String, String> = std::env::vars().collect();
        Self::new(env, Box::new(UreqTransport::default()))
    }

    #[cfg(feature = "native")]
    pub fn from_env_with_proxy(proxy_config: &ProxyConfig) -> Result<Self, String> {
        let env: HashMap<String, String> = std::env::vars().collect();
        if let Some(proxy) = env
            .get("NAMECHEAP_PROXY_URL")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            validate_proxy_url(proxy)?;
        }
        let transport = UreqTransport::from_proxy_config(proxy_config)?;
        Ok(Self::new(env, Box::new(transport)))
    }

    pub fn new(env: HashMap<String, String>, transport: Box<dyn HttpTransport>) -> Self {
        let policy = SecurityPolicy::from_env_map(&env);
        Self {
            env,
            transport,
            cached_ip: Mutex::new(None),
            policy,
        }
    }

    pub fn policy(&self) -> &SecurityPolicy {
        &self.policy
    }

    fn env_flag(&self, key: &str) -> bool {
        self.env
            .get(key)
            .map(|v| {
                let s = v.trim();
                s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("yes")
            })
            .unwrap_or(false)
    }

    pub fn sandbox(&self) -> bool {
        self.env_flag("NAMECHEAP_SANDBOX")
    }

    pub fn endpoint(&self) -> Result<String, String> {
        if let Some(proxy) = self
            .env
            .get("NAMECHEAP_PROXY_URL")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            return validate_proxy_url(proxy);
        }
        if self.sandbox() {
            Ok("https://api.sandbox.namecheap.com/xml.response".to_string())
        } else {
            Ok("https://api.namecheap.com/xml.response".to_string())
        }
    }

    fn get_credentials(&self) -> Result<(String, String, String), String> {
        let api_user = self
            .env
            .get("NAMECHEAP_API_USER")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let api_key = self
            .env
            .get("NAMECHEAP_API_KEY")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let user_name = self
            .env
            .get("NAMECHEAP_USERNAME")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| api_user.clone());

        if api_user.is_empty() || api_key.is_empty() {
            return Err(
                "Missing Namecheap credentials. Set NAMECHEAP_API_USER and NAMECHEAP_API_KEY (and optionally NAMECHEAP_CLIENT_IP)."
                    .to_string(),
            );
        }
        Ok((api_user, api_key, user_name))
    }

    async fn resolve_client_ip(&self) -> Result<String, String> {
        if let Some(ip) = self
            .env
            .get("NAMECHEAP_CLIENT_IP")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            return Ok(ip.to_string());
        }
        if let Ok(guard) = self.cached_ip.lock()
            && let Some(ip) = guard.as_ref()
        {
            return Ok(ip.clone());
        }

        let res = self
            .transport
            .request(
                "GET",
                "https://api.ipify.org",
                &[("format".to_string(), "text".to_string())],
                &[],
            )
            .await?;
        if res.status < 200 || res.status >= 300 {
            return Err(format!(
                "NAMECHEAP_CLIENT_IP is not set and auto-detect failed (HTTP {}). Set NAMECHEAP_CLIENT_IP to your whitelisted IPv4 address.",
                res.status
            ));
        }
        let ip = res.body.trim().to_string();
        if ip.parse::<std::net::Ipv4Addr>().is_err() {
            return Err(format!(
                "Auto-detected IP \"{ip}\" is not a valid IPv4 address. Set NAMECHEAP_CLIENT_IP explicitly."
            ));
        }
        if let Ok(mut guard) = self.cached_ip.lock() {
            *guard = Some(ip.clone());
        }
        Ok(ip)
    }

    pub async fn call(
        &self,
        command: &str,
        extra_params: &[(String, String)],
        post: bool,
    ) -> Result<ApiResponseData, String> {
        let (api_user, api_key, user_name) = self.get_credentials()?;
        let client_ip = self.resolve_client_ip().await?;

        let mut params = vec![
            ("ApiUser".to_string(), api_user),
            ("ApiKey".to_string(), api_key),
            ("UserName".to_string(), user_name),
            ("ClientIp".to_string(), client_ip),
            ("Command".to_string(), command.to_string()),
        ];
        params.extend(extra_params.iter().cloned());

        let mut headers = vec![(
            "Accept".to_string(),
            "application/xml, text/xml".to_string(),
        )];
        if let Some(token) = self
            .env
            .get("NAMECHEAP_PROXY_TOKEN")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            headers.push(("Authorization".to_string(), format!("Bearer {token}")));
        }

        let url = self.endpoint()?;
        let method = if post { "POST" } else { "GET" };
        let res = self
            .transport
            .request(method, &url, &params, &headers)
            .await?;

        if res.status < 200 || res.status >= 300 {
            let preview: String = res.body.chars().take(300).collect();
            return Err(format!("Namecheap API HTTP {}: {}", res.status, preview));
        }

        let doc = Document::parse(&res.body)
            .map_err(|e| format!("Failed to parse Namecheap XML response: {e}"))?;
        let root = doc.root_element();
        if !root.tag_name().name().eq_ignore_ascii_case("ApiResponse") {
            return Err(format!(
                "Unexpected Namecheap response root <{}>",
                root.tag_name().name()
            ));
        }

        let status = root.attribute("Status").unwrap_or("");
        let errors: Vec<String> = find_child(root, "Errors")
            .map(|errs| {
                find_children(errs, "Error")
                    .into_iter()
                    .map(|e| {
                        let num = e.attribute("Number").unwrap_or("");
                        let msg = e.text().unwrap_or("").trim();
                        format!("[{num}] {msg}")
                    })
                    .collect()
            })
            .unwrap_or_default();

        let warnings: Vec<Value> = find_child(root, "Warnings")
            .map(|ws| {
                find_children(ws, "Warning")
                    .into_iter()
                    .map(|w| {
                        json!({
                            "number": w.attribute("Number").unwrap_or(""),
                            "message": w.text().unwrap_or("").trim(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        if !status.eq_ignore_ascii_case("OK") || !errors.is_empty() {
            let detail = if errors.is_empty() {
                "Unknown API error".to_string()
            } else {
                errors.join("; ")
            };
            return Err(format!("Namecheap API error ({command}): {detail}"));
        }

        Ok(ApiResponseData {
            raw_xml: res.body,
            warnings,
        })
    }
}

pub fn find_child<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Option<Node<'a, 'input>> {
    node.children()
        .find(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case(name))
}

pub fn find_children<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Vec<Node<'a, 'input>> {
    node.children()
        .filter(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case(name))
        .collect()
}

pub fn child_text(node: Node<'_, '_>, name: &str) -> Option<String> {
    find_child(node, name)
        .and_then(|c| c.text())
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
}

pub fn node_to_json(node: Node<'_, '_>) -> Value {
    let mut map = Map::new();
    for attr in node.attributes() {
        map.insert(
            attr.name().to_string(),
            Value::String(attr.value().to_string()),
        );
    }
    for child in node.children().filter(|c| c.is_element()) {
        let key = child.tag_name().name().to_string();
        let has_attrs = child.attributes().len() > 0;
        let has_elem_children = child.children().any(|c| c.is_element());
        let val = if !has_attrs && !has_elem_children {
            Value::String(child.text().unwrap_or("").trim().to_string())
        } else {
            node_to_json(child)
        };
        if let Some(existing) = map.get_mut(&key) {
            match existing {
                Value::Array(arr) => arr.push(val),
                other => {
                    let prev = std::mem::replace(other, Value::Null);
                    *other = Value::Array(vec![prev, val]);
                }
            }
        } else {
            map.insert(key, val);
        }
    }
    let text = node.text().unwrap_or("").trim();
    if !text.is_empty() {
        if map.is_empty() {
            return Value::String(text.to_string());
        }
        map.insert("_text".to_string(), Value::String(text.to_string()));
    }
    Value::Object(map)
}

/// Validates `NAMECHEAP_PROXY_URL`: requires `https://`, except loopback hosts
/// (`localhost`, `127.0.0.1`, `::1`, or other loopback IPs) where `http://` is allowed.
pub fn validate_proxy_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!("Invalid NAMECHEAP_PROXY_URL \"{trimmed}\"."));
    }

    let (is_https, rest) = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        (true, &trimmed[8..])
    } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        (false, &trimmed[7..])
    } else {
        return Err(format!(
            "Invalid NAMECHEAP_PROXY_URL \"{trimmed}\": must use https:// (http:// is allowed only for loopback hosts)."
        ));
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    if hostport.is_empty() {
        return Err(format!(
            "Invalid NAMECHEAP_PROXY_URL \"{trimmed}\": missing host."
        ));
    }

    let host = if let Some(inner) = hostport.strip_prefix('[') {
        let Some(end) = inner.find(']') else {
            return Err(format!(
                "Invalid NAMECHEAP_PROXY_URL \"{trimmed}\": malformed IPv6 host."
            ));
        };
        &inner[..end]
    } else {
        hostport.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err(format!(
            "Invalid NAMECHEAP_PROXY_URL \"{trimmed}\": missing host."
        ));
    }

    if !is_https {
        let is_loopback = host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<std::net::IpAddr>()
                .map(|ip| ip.is_loopback())
                .unwrap_or(false);
        if !is_loopback {
            return Err(
                "NAMECHEAP_PROXY_URL must use https:// (http:// is allowed only for loopback hosts localhost, 127.0.0.1, or ::1)."
                    .to_string(),
            );
        }
    }

    Ok(trimmed.trim_end_matches('/').to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_proxy_url_enforces_https_except_loopback() {
        assert_eq!(
            validate_proxy_url("https://proxy.example.net/namecheap/").unwrap(),
            "https://proxy.example.net/namecheap"
        );
        assert_eq!(
            validate_proxy_url("http://localhost:8080/namecheap").unwrap(),
            "http://localhost:8080/namecheap"
        );
        assert_eq!(
            validate_proxy_url("http://127.0.0.1:8080/namecheap").unwrap(),
            "http://127.0.0.1:8080/namecheap"
        );
        assert_eq!(
            validate_proxy_url("http://[::1]:8080/namecheap").unwrap(),
            "http://[::1]:8080/namecheap"
        );
        assert!(validate_proxy_url("http://proxy.example.net/namecheap").is_err());
        assert!(validate_proxy_url("http://10.0.0.5:8080/namecheap").is_err());
        assert!(validate_proxy_url("ftp://proxy.example.net/namecheap").is_err());
        assert!(validate_proxy_url("http://").is_err());
    }
}
