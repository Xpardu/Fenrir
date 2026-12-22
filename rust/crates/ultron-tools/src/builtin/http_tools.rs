//! HTTP request tool.

use crate::traits::BaseTool;
use once_cell::sync::Lazy;
use openjarvis_core::{ToolResult, ToolSpec, UltronError};
use openjarvis_security::ssrf::resolve_and_check_ssrf;
use serde_json::Value;
use std::collections::HashMap;
use std::io::Read;

const MAX_RESPONSE_BYTES: usize = 100_000;
const MAX_DISPLAY_BYTES: usize = 10_000;

fn truncate_utf8_safe(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

static SPEC: Lazy<ToolSpec> = Lazy::new(|| ToolSpec {
    name: "http_request".into(),
    description: "Make an HTTP request".into(),
    parameters: serde_json::json!({
        "type": "object",
        "properties": {
            "url": { "type": "string", "description": "URL to request" },
            "method": { "type": "string", "description": "HTTP method (GET, POST, etc.)" },
            "body": { "type": "string", "description": "Request body (optional)" },
            "headers": { "type": "object", "description": "HTTP headers (optional)" }
        },
        "required": ["url"]
    }),
    category: "network".into(),
    cost_estimate: 0.0,
    latency_estimate: 0.0,
    requires_confirmation: false,
    timeout_seconds: 30.0,
    required_capabilities: vec!["network:fetch".into()],
    metadata: HashMap::new(),
});

pub struct HttpRequestTool;

const MAX_REQUEST_BODY_BYTES: usize = 1_048_576;
const MAX_REQUEST_HEADERS: usize = 32;

fn is_forbidden_request_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "upgrade"
            | "te"
            | "trailer"
    ) || lower.starts_with("proxy-")
        || lower.starts_with("sec-")
}

impl BaseTool for HttpRequestTool {
    fn tool_id(&self) -> &str {
        "http_request"
    }
    fn spec(&self) -> &ToolSpec {
        &SPEC
    }
    fn execute(&self, params: &Value) -> Result<ToolResult, UltronError> {
        let url = params["url"].as_str().unwrap_or("");
        let method = params["method"].as_str().unwrap_or("GET").to_uppercase();

        let pinned_addrs = match resolve_and_check_ssrf(url) {
            Ok(addrs) => addrs,
            Err(ssrf_error) => return Ok(ToolResult::failure("http_request", ssrf_error)),
        };

        // Disable automatic redirects so a public URL cannot 30x-redirect into
        // loopback, link-local metadata, or private RFC1918 addresses (SSRF bypass).
        // Pin the DNS-validated SocketAddr to prevent DNS rebinding TOCTOU.
        let mut builder = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none());
        if let Ok(parsed) = reqwest::Url::parse(url) {
            if let Some(host) = parsed.host_str() {
                if let Some(addr) = pinned_addrs.first().copied() {
                    builder = builder.resolve(host, addr);
                }
            }
        }
        let client = builder
            .build()
            .map_err(|e| UltronError::Io(std::io::Error::other(e.to_string())))?;

        let mut request = match method.as_str() {
            "GET" => client.get(url),
            "POST" => client.post(url),
            "PUT" => client.put(url),
            "DELETE" => client.delete(url),
            "PATCH" => client.patch(url),
            "HEAD" => client.head(url),
            other => {
                return Ok(ToolResult::failure(
                    "http_request",
                    format!("Unsupported HTTP method: {other}"),
                ));
            }
        };

        if let Some(body) = params["body"].as_str() {
            if body.len() > MAX_REQUEST_BODY_BYTES {
                return Ok(ToolResult::failure(
                    "http_request",
                    format!("Request body exceeds {MAX_REQUEST_BODY_BYTES} bytes limit"),
                ));
            }
            request = request.body(body.to_string());
        }

        if let Some(headers) = params["headers"].as_object() {
            if headers.len() > MAX_REQUEST_HEADERS {
                return Ok(ToolResult::failure(
                    "http_request",
                    format!("Too many request headers (max {MAX_REQUEST_HEADERS})"),
                ));
            }
            for (k, v) in headers {
                if is_forbidden_request_header(k) {
                    return Ok(ToolResult::failure(
                        "http_request",
                        format!("Forbidden request header: {k}"),
                    ));
                }
                if let Some(val) = v.as_str() {
                    request = request.header(k.as_str(), val);
                }
            }
        }

        match request.send() {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let mut buf = Vec::new();
                let _ = resp.take(MAX_RESPONSE_BYTES as u64).read_to_end(&mut buf);
                let body = String::from_utf8_lossy(&buf);
                let truncated = if body.len() > MAX_DISPLAY_BYTES {
                    format!(
                        "{}...(truncated)",
                        truncate_utf8_safe(&body, MAX_DISPLAY_BYTES)
                    )
                } else {
                    body.into_owned()
                };
                let content = format!("Status: {status}\n{truncated}");
                if status < 400 {
                    Ok(ToolResult::success("http_request", content))
                } else {
                    Ok(ToolResult::failure("http_request", content))
                }
            }
            Err(e) => Ok(ToolResult::failure(
                "http_request",
                format!("Request failed: {e}"),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_truncate_utf8_safe() {
        let s = "şğüıöç".repeat(10); // 2-byte UTF-8 chars
        let out = truncate_utf8_safe(&s, 5);
        assert_eq!(out, "şğ");
        assert!(out.len() <= 5);
    }
}
