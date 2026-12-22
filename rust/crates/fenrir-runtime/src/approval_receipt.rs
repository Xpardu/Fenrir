//! Cryptographic approval receipts for FENRIR computer-control actions.
//!
//! Receipts bind an explicit user approval to the exact user identity, task,
//! tool name, canonicalized parameters, plan fingerprint, WindowIdentity,
//! validity window, and a single-use nonce using RFC 2104 HMAC-SHA256.
//!
//! No external crate beyond `sha2` (already required by `fenrir-runtime`) is used.

use crate::computer_use::{PlanFingerprint, WindowIdentity};
use crate::mcp_bridge::FenrirUserRole;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::Path;
use std::sync::Mutex;

/// Maximum allowed lifetime of an approval receipt (5 minutes).
pub const DEFAULT_MAX_RECEIPT_TTL_MS: u64 = 5 * 60 * 1000;
/// Maximum in-memory or persisted nonce entries before failing closed.
pub const MAX_CONSUMED_NONCES: usize = 100_000;

/// Secret key material used to sign and verify approval receipts.
///
/// Intentionally NOT `Clone` so callers share ownership through `Arc` and
/// key material is zeroed once on drop. Never printed by `Debug`.
pub struct ApprovalReceiptSecret {
    key: [u8; 32],
}

impl std::fmt::Debug for ApprovalReceiptSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovalReceiptSecret")
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl Drop for ApprovalReceiptSecret {
    fn drop(&mut self) {
        for byte in &mut self.key {
            unsafe {
                std::ptr::write_volatile(byte, 0);
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl ApprovalReceiptSecret {
    /// Generates a fresh 32-byte signing key using the operating system CSPRNG.
    pub fn generate() -> Result<Self, String> {
        let mut key = [0u8; 32];
        os_csprng_fill(&mut key)?;
        Self::from_bytes(key)
    }

    /// Creates a signing key from 32 caller-supplied CSPRNG entropy bytes.
    /// Rejects trivial all-identical-byte keys.
    pub fn from_bytes(key: [u8; 32]) -> Result<Self, String> {
        if key.iter().all(|b| *b == key[0]) {
            return Err("Approval receipt signing key must have non-trivial entropy".into());
        }
        Ok(Self { key })
    }

    pub(crate) fn hmac_sha256_hex(&self, message: &[u8]) -> String {
        hex_encode(&hmac_sha256(&self.key, message))
    }
}

/// Cryptographically bound, single-use user approval receipt.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalReceipt {
    pub user_id: String,
    pub user_role: FenrirUserRole,
    pub task_id: String,
    pub tool: String,
    pub canonical_arguments_sha256: String,
    pub plan_fingerprint: String,
    pub window_identity: WindowIdentity,
    pub window_fingerprint: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub nonce: String,
    pub hmac_sha256: String,
}

/// Expected execution context verified against an [`ApprovalReceipt`].
#[derive(Debug, Clone)]
pub struct ReceiptVerificationRequest<'a> {
    pub user_id: &'a str,
    pub user_role: FenrirUserRole,
    pub task_id: &'a str,
    pub tool: &'a str,
    pub arguments: &'a Value,
    pub plan_fingerprint: &'a PlanFingerprint,
    pub window_identity: &'a WindowIdentity,
    pub now_ms: u64,
}

/// Stateful verifier that validates receipt signatures, bindings, TTLs,
/// and enforces single-use nonce consumption against replay attacks.
pub struct ApprovalReceiptVerifier {
    secret: std::sync::Arc<ApprovalReceiptSecret>,
    max_ttl_ms: u64,
    consumed_nonces: Mutex<HashSet<String>>,
    persistent_store: Option<Mutex<Connection>>,
}

impl std::fmt::Debug for ApprovalReceiptVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovalReceiptVerifier")
            .field("secret", &self.secret)
            .field("max_ttl_ms", &self.max_ttl_ms)
            .field("persistent", &self.persistent_store.is_some())
            .finish()
    }
}

impl ApprovalReceiptVerifier {
    pub fn new(secret: ApprovalReceiptSecret) -> Self {
        Self::with_max_ttl(std::sync::Arc::new(secret), DEFAULT_MAX_RECEIPT_TTL_MS)
    }

    pub fn from_arc(secret: std::sync::Arc<ApprovalReceiptSecret>) -> Self {
        Self::with_max_ttl(secret, DEFAULT_MAX_RECEIPT_TTL_MS)
    }

    pub fn with_max_ttl(secret: std::sync::Arc<ApprovalReceiptSecret>, max_ttl_ms: u64) -> Self {
        Self {
            secret,
            max_ttl_ms: max_ttl_ms.max(1),
            consumed_nonces: Mutex::new(HashSet::new()),
            persistent_store: None,
        }
    }

    /// Creates a verifier backed by a persistent atomic SQLite nonce store so
    /// unexpired receipts cannot be replayed across process restarts.
    pub fn new_persistent(
        secret: std::sync::Arc<ApprovalReceiptSecret>,
        db_path: &Path,
        max_ttl_ms: u64,
    ) -> Result<Self, String> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Could not create nonce store directory: {e}"))?;
        }
        let conn = Connection::open(db_path)
            .map_err(|e| format!("Could not open nonce store database: {e}"))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA busy_timeout=5000;
             CREATE TABLE IF NOT EXISTS consumed_approval_nonces (
                 nonce TEXT PRIMARY KEY,
                 expires_at_ms INTEGER NOT NULL
             );",
        )
        .map_err(|e| format!("Could not initialize nonce store schema: {e}"))?;
        Ok(Self {
            secret,
            max_ttl_ms: max_ttl_ms.max(1),
            consumed_nonces: Mutex::new(HashSet::new()),
            persistent_store: Some(Mutex::new(conn)),
        })
    }

    /// Issues a signed approval receipt bound to all required security fields.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        &self,
        user_id: &str,
        user_role: FenrirUserRole,
        task_id: &str,
        tool: &str,
        arguments: &Value,
        plan_fingerprint: &PlanFingerprint,
        window_identity: &WindowIdentity,
        issued_at_ms: u64,
        expires_at_ms: u64,
        nonce: &str,
    ) -> Result<ApprovalReceipt, String> {
        if user_role == FenrirUserRole::Unknown {
            return Err("Unknown users cannot receive approval receipts".into());
        }
        if user_id.trim().is_empty() || user_id.len() > 128 || user_id.chars().any(char::is_control)
        {
            return Err("Invalid user identity for approval receipt".into());
        }
        if task_id.trim().is_empty() || task_id.len() > 128 || task_id.chars().any(char::is_control)
        {
            return Err("Invalid task id for approval receipt".into());
        }
        if tool.trim().is_empty()
            || tool.len() > 128
            || tool.chars().any(|c| !c.is_ascii_alphanumeric() && c != '_')
        {
            return Err("Invalid tool name for approval receipt".into());
        }
        if nonce.trim().is_empty()
            || nonce.len() < 16
            || nonce.len() > 128
            || nonce
                .chars()
                .any(|c| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        {
            return Err("Approval receipt nonce must contain 16-128 safe ASCII characters".into());
        }
        if !window_identity.is_complete() {
            return Err(
                "WindowIdentity must be complete before issuing an approval receipt".into(),
            );
        }
        if expires_at_ms <= issued_at_ms {
            return Err("Approval receipt expiration must follow issuance time".into());
        }
        if expires_at_ms.saturating_sub(issued_at_ms) > self.max_ttl_ms {
            return Err("Approval receipt lifetime exceeds the maximum allowed TTL".into());
        }

        let canonical_arguments_sha256 = canonical_json_sha256(arguments)?;
        let window_fingerprint = window_identity.fingerprint();
        let payload = canonical_signing_payload(
            user_id,
            user_role,
            task_id,
            tool,
            &canonical_arguments_sha256,
            &plan_fingerprint.sha256,
            window_identity,
            &window_fingerprint,
            issued_at_ms,
            expires_at_ms,
            nonce,
        );
        let hmac_sha256 = self.secret.hmac_sha256_hex(&payload);

        Ok(ApprovalReceipt {
            user_id: user_id.to_string(),
            user_role,
            task_id: task_id.to_string(),
            tool: tool.to_string(),
            canonical_arguments_sha256,
            plan_fingerprint: plan_fingerprint.sha256.clone(),
            window_identity: window_identity.clone(),
            window_fingerprint,
            issued_at_ms,
            expires_at_ms,
            nonce: nonce.to_string(),
            hmac_sha256,
        })
    }

    /// Verifies every binding, the HMAC-SHA256 tag, TTL, and atomically
    /// consumes the single-use nonce so the receipt cannot be replayed.
    pub fn verify_and_consume(
        &self,
        receipt: &ApprovalReceipt,
        expected: &ReceiptVerificationRequest<'_>,
    ) -> Result<(), String> {
        if expected.user_role == FenrirUserRole::Unknown
            || receipt.user_role == FenrirUserRole::Unknown
        {
            return Err("Unknown users are denied approval receipt verification".into());
        }
        if receipt.expires_at_ms <= receipt.issued_at_ms {
            return Err("Approval receipt has an invalid validity window".into());
        }
        if receipt.expires_at_ms.saturating_sub(receipt.issued_at_ms) > self.max_ttl_ms {
            return Err("Approval receipt TTL exceeds maximum policy limit".into());
        }
        if expected.now_ms < receipt.issued_at_ms {
            return Err("Approval receipt is not yet valid".into());
        }
        if expected.now_ms > receipt.expires_at_ms {
            return Err("Approval receipt has expired".into());
        }
        if !constant_time_eq(receipt.user_id.as_bytes(), expected.user_id.as_bytes())
            || receipt.user_role != expected.user_role
        {
            return Err("Approval receipt user identity mismatch".into());
        }
        if !constant_time_eq(receipt.task_id.as_bytes(), expected.task_id.as_bytes()) {
            return Err("Approval receipt task id mismatch".into());
        }
        if !constant_time_eq(receipt.tool.as_bytes(), expected.tool.as_bytes()) {
            return Err("Approval receipt tool name mismatch".into());
        }
        if !expected.window_identity.is_complete() || !receipt.window_identity.is_complete() {
            return Err("WindowIdentity is incomplete".into());
        }
        if receipt.window_identity != *expected.window_identity {
            return Err("Approval receipt WindowIdentity mismatch".into());
        }
        let expected_window_fp = expected.window_identity.fingerprint();
        if !constant_time_eq(
            receipt.window_fingerprint.as_bytes(),
            expected_window_fp.as_bytes(),
        ) {
            return Err("Approval receipt window fingerprint mismatch".into());
        }

        let expected_args_hash = canonical_json_sha256(expected.arguments)?;
        if !constant_time_eq(
            receipt.canonical_arguments_sha256.as_bytes(),
            expected_args_hash.as_bytes(),
        ) {
            return Err("Approval receipt parameters were modified".into());
        }

        if !constant_time_eq(
            receipt.plan_fingerprint.as_bytes(),
            expected.plan_fingerprint.sha256.as_bytes(),
        ) {
            return Err("Approval receipt plan fingerprint mismatch".into());
        }

        let payload = canonical_signing_payload(
            &receipt.user_id,
            receipt.user_role,
            &receipt.task_id,
            &receipt.tool,
            &receipt.canonical_arguments_sha256,
            &receipt.plan_fingerprint,
            &receipt.window_identity,
            &receipt.window_fingerprint,
            receipt.issued_at_ms,
            receipt.expires_at_ms,
            &receipt.nonce,
        );
        let expected_mac = self.secret.hmac_sha256_hex(&payload);
        if !constant_time_eq(receipt.hmac_sha256.as_bytes(), expected_mac.as_bytes()) {
            return Err("Approval receipt cryptographic signature is invalid".into());
        }

        if let Some(store) = &self.persistent_store {
            let conn = store
                .lock()
                .map_err(|_| "Persistent nonce store lock poisoned".to_string())?;
            let _ = conn.execute(
                "DELETE FROM consumed_approval_nonces WHERE expires_at_ms < ?1",
                params![expected.now_ms as i64],
            );
            let count: i64 = conn
                .query_row("SELECT COUNT(*) FROM consumed_approval_nonces", [], |r| {
                    r.get(0)
                })
                .map_err(|_| "Could not inspect persistent nonce store".to_string())?;
            if count as usize >= MAX_CONSUMED_NONCES {
                return Err("Persistent nonce store capacity reached; fail closed".into());
            }
            conn.execute(
                "INSERT INTO consumed_approval_nonces (nonce, expires_at_ms) VALUES (?1, ?2)",
                params![receipt.nonce, receipt.expires_at_ms as i64],
            )
            .map_err(|err| match err {
                rusqlite::Error::SqliteFailure(sqlite_err, _)
                    if sqlite_err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    "Approval receipt nonce has already been used (replay blocked)".to_string()
                }
                _ => "Persistent nonce store write failed (fail closed)".to_string(),
            })?;
            return Ok(());
        }

        let mut consumed = self
            .consumed_nonces
            .lock()
            .map_err(|_| "Approval receipt nonce store lock poisoned".to_string())?;
        if consumed.len() >= MAX_CONSUMED_NONCES {
            return Err("Approval receipt nonce store capacity reached; fail closed".into());
        }
        if !consumed.insert(receipt.nonce.clone()) {
            return Err("Approval receipt nonce has already been used (replay blocked)".into());
        }
        Ok(())
    }

    /// Returns whether a nonce has already been consumed.
    pub fn is_nonce_consumed(&self, nonce: &str) -> bool {
        if let Some(store) = &self.persistent_store {
            return store
                .lock()
                .map(|conn| {
                    conn.query_row(
                        "SELECT 1 FROM consumed_approval_nonces WHERE nonce = ?1 LIMIT 1",
                        params![nonce],
                        |_| Ok(()),
                    )
                    .is_ok()
                })
                .unwrap_or(true);
        }
        self.consumed_nonces
            .lock()
            .map(|set| set.contains(nonce))
            .unwrap_or(true)
    }
}

/// Recursively canonicalizes JSON by sorting all object keys lexicographically.
pub fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.cmp(b));
            let mut sorted = Map::with_capacity(entries.len());
            for (k, v) in entries {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Computes SHA-256 hex digest of the canonical compact JSON representation.
pub fn canonical_json_sha256(value: &Value) -> Result<String, String> {
    let canonical = canonicalize_json(value);
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|_| "Could not serialize canonical JSON parameters".to_string())?;
    let digest = Sha256::digest(&bytes);
    Ok(hex_encode(&digest))
}

/// Constant-time byte slice equality check.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

#[allow(clippy::too_many_arguments)]
fn canonical_signing_payload(
    user_id: &str,
    user_role: FenrirUserRole,
    task_id: &str,
    tool: &str,
    canonical_args_sha256: &str,
    plan_fingerprint: &str,
    window: &WindowIdentity,
    window_fingerprint: &str,
    issued_at_ms: u64,
    expires_at_ms: u64,
    nonce: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(b"FENRIR_APPROVAL_RECEIPT_V1");
    push_lp(&mut out, user_id.as_bytes());
    let role_str = match user_role {
        FenrirUserRole::Master => "master",
        FenrirUserRole::TrustedUser => "trusted_user",
        FenrirUserRole::Unknown => "unknown",
    };
    push_lp(&mut out, role_str.as_bytes());
    push_lp(&mut out, task_id.as_bytes());
    push_lp(&mut out, tool.as_bytes());
    push_lp(&mut out, canonical_args_sha256.as_bytes());
    push_lp(&mut out, plan_fingerprint.as_bytes());
    push_lp(&mut out, &window.hwnd.unwrap_or_default().to_le_bytes());
    push_lp(&mut out, &window.pid.unwrap_or_default().to_le_bytes());
    push_lp(
        &mut out,
        &window
            .process_creation_time
            .unwrap_or_default()
            .to_le_bytes(),
    );
    push_lp(
        &mut out,
        window.app_id.as_deref().unwrap_or_default().as_bytes(),
    );
    push_lp(
        &mut out,
        window.session_id.as_deref().unwrap_or_default().as_bytes(),
    );
    push_lp(
        &mut out,
        window.title.as_deref().unwrap_or_default().as_bytes(),
    );
    push_lp(&mut out, window_fingerprint.as_bytes());
    push_lp(&mut out, &issued_at_ms.to_le_bytes());
    push_lp(&mut out, &expires_at_ms.to_le_bytes());
    push_lp(&mut out, nonce.as_bytes());
    out
}

fn push_lp(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

/// Pure RFC 2104 HMAC-SHA256 over `sha2::Sha256`.
pub(crate) fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut padded_key = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        padded_key[..32].copy_from_slice(&hashed);
    } else {
        padded_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= padded_key[i];
        opad[i] ^= padded_key[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let result = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    for b in &mut padded_key {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    for b in &mut ipad {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    for b in &mut opad {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    out
}

#[cfg(unix)]
pub(crate) fn os_csprng_fill(buf: &mut [u8]) -> Result<(), String> {
    use std::io::Read;
    let mut file = std::fs::File::open("/dev/urandom")
        .map_err(|_| "OS CSPRNG (/dev/urandom) unavailable".to_string())?;
    file.read_exact(buf)
        .map_err(|_| "Could not read entropy from OS CSPRNG".to_string())
}

#[cfg(windows)]
pub(crate) fn os_csprng_fill(buf: &mut [u8]) -> Result<(), String> {
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut core::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err("OS CSPRNG (BCryptGenRandom) failed".into());
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn os_csprng_fill(_buf: &mut [u8]) -> Result<(), String> {
    Err("No supported OS CSPRNG backend for this target".into())
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_window() -> WindowIdentity {
        WindowIdentity {
            hwnd: Some(1001),
            pid: Some(4242),
            process_creation_time: Some(987654321),
            app_id: Some("notepad.exe".into()),
            session_id: Some("sess-1".into()),
            title: Some("Untitled - Notepad".into()),
        }
    }

    fn verifier() -> ApprovalReceiptVerifier {
        let secret = ApprovalReceiptSecret::from_bytes(core::array::from_fn(|i| {
            (i as u8).wrapping_mul(7).wrapping_add(0x5a)
        }))
        .unwrap();
        ApprovalReceiptVerifier::new(secret)
    }

    #[test]
    fn rfc4231_hmac_sha256_vector_2_matches() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_encode(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn canonical_json_is_key_order_independent() {
        let a = json!({"b": 1, "a": {"d": 4, "c": 3}});
        let b = json!({"a": {"c": 3, "d": 4}, "b": 1});
        assert_eq!(
            canonical_json_sha256(&a).unwrap(),
            canonical_json_sha256(&b).unwrap()
        );
    }

    #[test]
    fn valid_receipt_verifies_and_consumes_nonce() {
        let v = verifier();
        let w = sample_window();
        let args = json!({"lines": ["click 10 20"]});
        let args_hash = canonical_json_sha256(&args).unwrap();
        let fp = PlanFingerprint::from_canonical_action(
            "alice",
            "task-1",
            "freefall_act",
            &w,
            &args_hash,
        )
        .unwrap();
        let receipt = v
            .issue(
                "alice",
                FenrirUserRole::TrustedUser,
                "task-1",
                "freefall_act",
                &args,
                &fp,
                &w,
                1_000,
                61_000,
                "nonce-0123456789abcdef",
            )
            .unwrap();
        let req = ReceiptVerificationRequest {
            user_id: "alice",
            user_role: FenrirUserRole::TrustedUser,
            task_id: "task-1",
            tool: "freefall_act",
            arguments: &args,
            plan_fingerprint: &fp,
            window_identity: &w,
            now_ms: 5_000,
        };
        assert!(v.verify_and_consume(&receipt, &req).is_ok());
        assert!(v.is_nonce_consumed("nonce-0123456789abcdef"));
        // Replay must fail.
        assert!(v.verify_and_consume(&receipt, &req).is_err());
    }

    #[test]
    fn tampered_signature_wrong_user_expired_and_changed_args_fail() {
        let v = verifier();
        let w = sample_window();
        let args = json!({"lines": ["click 10 20"]});
        let args_hash = canonical_json_sha256(&args).unwrap();
        let fp = PlanFingerprint::from_canonical_action(
            "alice",
            "task-1",
            "freefall_act",
            &w,
            &args_hash,
        )
        .unwrap();
        let receipt = v
            .issue(
                "alice",
                FenrirUserRole::Master,
                "task-1",
                "freefall_act",
                &args,
                &fp,
                &w,
                1_000,
                2_000,
                "nonce-abcdef0123456789",
            )
            .unwrap();

        // Wrong user
        assert!(v
            .verify_and_consume(
                &receipt,
                &ReceiptVerificationRequest {
                    user_id: "bob",
                    user_role: FenrirUserRole::Master,
                    task_id: "task-1",
                    tool: "freefall_act",
                    arguments: &args,
                    plan_fingerprint: &fp,
                    window_identity: &w,
                    now_ms: 1_500,
                }
            )
            .is_err());

        // Expired
        assert!(v
            .verify_and_consume(
                &receipt,
                &ReceiptVerificationRequest {
                    user_id: "alice",
                    user_role: FenrirUserRole::Master,
                    task_id: "task-1",
                    tool: "freefall_act",
                    arguments: &args,
                    plan_fingerprint: &fp,
                    window_identity: &w,
                    now_ms: 2_500,
                }
            )
            .is_err());

        // Changed arguments
        let tampered_args = json!({"lines": ["click 999 999"]});
        assert!(v
            .verify_and_consume(
                &receipt,
                &ReceiptVerificationRequest {
                    user_id: "alice",
                    user_role: FenrirUserRole::Master,
                    task_id: "task-1",
                    tool: "freefall_act",
                    arguments: &tampered_args,
                    plan_fingerprint: &fp,
                    window_identity: &w,
                    now_ms: 1_500,
                }
            )
            .is_err());

        // Forged HMAC
        let mut forged = receipt.clone();
        forged.hmac_sha256 = "0".repeat(64);
        assert!(v
            .verify_and_consume(
                &forged,
                &ReceiptVerificationRequest {
                    user_id: "alice",
                    user_role: FenrirUserRole::Master,
                    task_id: "task-1",
                    tool: "freefall_act",
                    arguments: &args,
                    plan_fingerprint: &fp,
                    window_identity: &w,
                    now_ms: 1_500,
                }
            )
            .is_err());

        assert!(!v.is_nonce_consumed("nonce-abcdef0123456789"));
    }

    #[test]
    fn secret_debug_is_redacted() {
        let secret = ApprovalReceiptSecret::from_bytes(core::array::from_fn(|i| {
            (i as u8).wrapping_mul(13).wrapping_add(0x11)
        }))
        .unwrap();
        let dbg = format!("{secret:?}");
        assert!(dbg.contains("REDACTED"));
        assert!(!dbg.contains("17"));
    }

    #[test]
    fn csprng_generate_produces_distinct_valid_keys() {
        let a = ApprovalReceiptSecret::generate().unwrap();
        let b = ApprovalReceiptSecret::generate().unwrap();
        assert_ne!(a.key, b.key);
    }

    #[test]
    fn persistent_nonce_store_blocks_replay_across_verifier_restart() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("fenrir-nonce-store-{unique}.sqlite3"));
        let secret = std::sync::Arc::new(ApprovalReceiptSecret::generate().unwrap());
        let w = sample_window();
        let args = json!({"lines": ["click 10 20"]});
        let args_hash = canonical_json_sha256(&args).unwrap();
        let fp = PlanFingerprint::from_canonical_action(
            "alice",
            "task-persist",
            "freefall_act",
            &w,
            &args_hash,
        )
        .unwrap();

        let v1 = ApprovalReceiptVerifier::new_persistent(
            std::sync::Arc::clone(&secret),
            &path,
            DEFAULT_MAX_RECEIPT_TTL_MS,
        )
        .unwrap();
        let receipt = v1
            .issue(
                "alice",
                FenrirUserRole::TrustedUser,
                "task-persist",
                "freefall_act",
                &args,
                &fp,
                &w,
                1_000,
                61_000,
                "nonce-persist-0123456789",
            )
            .unwrap();
        let req = ReceiptVerificationRequest {
            user_id: "alice",
            user_role: FenrirUserRole::TrustedUser,
            task_id: "task-persist",
            tool: "freefall_act",
            arguments: &args,
            plan_fingerprint: &fp,
            window_identity: &w,
            now_ms: 5_000,
        };
        assert!(v1.verify_and_consume(&receipt, &req).is_ok());
        drop(v1);

        let v2 = ApprovalReceiptVerifier::new_persistent(secret, &path, DEFAULT_MAX_RECEIPT_TTL_MS)
            .unwrap();
        assert!(v2.is_nonce_consumed("nonce-persist-0123456789"));
        assert!(v2.verify_and_consume(&receipt, &req).is_err());
        let _ = std::fs::remove_file(path);
    }
}
