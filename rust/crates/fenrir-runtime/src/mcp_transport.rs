//! Loopback-only MCP transport validation helpers.
//!
//! STDIO is the preferred transport. HTTP is never enabled by default and
//! accepts only exact loopback hosts plus a strong bearer token.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct LoopbackMcpTransport {
    expected_token_hash: String,
    recent_bearer_failures: Mutex<HashMap<String, (u32, Instant)>>,
}

impl LoopbackMcpTransport {
    pub fn new(expected_token: &str) -> Result<Self, String> {
        if expected_token.len() < 32
            || !expected_token.is_ascii()
            || !expected_token.chars().all(|c| c.is_ascii_graphic())
        {
            return Err("MCP bearer token must contain 32+ printable ASCII characters".into());
        }
        use sha2::{Digest, Sha256};
        let hash = Sha256::digest(expected_token.as_bytes());
        let hash = hash.iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(Self {
            expected_token_hash: hash,
            recent_bearer_failures: Mutex::new(HashMap::new()),
        })
    }

    pub fn validate_http(&self, peer_ip: &str, authorization: Option<&str>) -> Result<(), String> {
        if !matches!(peer_ip, "127.0.0.1" | "::1") {
            return Err("MCP HTTP accepts loopback peers only".into());
        }
        let authorization =
            authorization.ok_or_else(|| "MCP bearer token is missing".to_string())?;
        let Some(token) = authorization.strip_prefix("Bearer ") else {
            return Err("MCP authorization must use Bearer".into());
        };
        if token.len() < 32 || token.chars().any(|c| !c.is_ascii_graphic()) {
            return Err("MCP bearer token is malformed".into());
        }

        use sha2::{Digest, Sha256};
        let supplied = Sha256::digest(token.as_bytes());
        let supplied = supplied
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let valid = constant_time_hex_eq(&supplied, &self.expected_token_hash);

        if let Ok(mut failures) = self.recent_bearer_failures.lock() {
            let entry = failures
                .entry(peer_ip.to_string())
                .or_insert((0, Instant::now()));
            if entry.1.elapsed() > Duration::from_secs(60) {
                *entry = (0, Instant::now());
            }
            if entry.0 >= 5 {
                return Err("MCP bearer authentication temporarily locked".into());
            }
            if !valid {
                entry.0 = entry.0.saturating_add(1);
            } else {
                entry.0 = 0;
            }
        }
        if !valid {
            return Err("MCP bearer token is invalid".into());
        }
        Ok(())
    }
}

fn constant_time_hex_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.bytes()
        .zip(right.bytes())
        .fold(0u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_and_valid_token_are_accepted() {
        let token = "FENRIR-MCP-LOOPBACK-ONLY-TEST-TOKEN-123456";
        let transport = LoopbackMcpTransport::new(token).unwrap();
        assert!(transport
            .validate_http("127.0.0.1", Some(&format!("Bearer {token}")))
            .is_ok());
        assert!(transport
            .validate_http("::1", Some(&format!("Bearer {token}")))
            .is_ok());
    }

    #[test]
    fn remote_peer_is_rejected_before_token() {
        let token = "FENRIR-MCP-LOOPBACK-ONLY-TEST-TOKEN-123456";
        let transport = LoopbackMcpTransport::new(token).unwrap();
        assert!(transport
            .validate_http("192.168.1.20", Some(&format!("Bearer {token}")))
            .is_err());
    }

    #[test]
    fn wrong_token_is_rejected_without_logging_it() {
        let token = "FENRIR-MCP-LOOPBACK-ONLY-TEST-TOKEN-123456";
        let transport = LoopbackMcpTransport::new(token).unwrap();
        assert!(transport
            .validate_http(
                "127.0.0.1",
                Some("Bearer WRONG-TOKEN-WITH-NO-SENSITIVE-VALUES")
            )
            .is_err());
        assert!(!format!("{transport:?}").contains("WRONG-TOKEN"));
    }

    #[test]
    fn ipv4_mapped_remote_peer_and_brute_force_are_rejected() {
        let token = "FENRIR-MCP-LOOPBACK-ONLY-TEST-TOKEN-123456";
        let transport = LoopbackMcpTransport::new(token).unwrap();
        assert!(transport
            .validate_http("::ffff:192.168.1.50", Some(&format!("Bearer {token}")))
            .is_err());
        assert!(transport
            .validate_http("127.0.0.1", Some("Basic dXNlcjpwYXNz"))
            .is_err());
        for _ in 0..5 {
            assert!(transport
                .validate_http(
                    "127.0.0.1",
                    Some("Bearer WRONG-TOKEN-WITH-NO-SENSITIVE-VALUES")
                )
                .is_err());
        }
        // Locked out even if the valid token is supplied immediately after 5 failures.
        assert!(transport
            .validate_http("127.0.0.1", Some(&format!("Bearer {token}")))
            .is_err());
    }
}
