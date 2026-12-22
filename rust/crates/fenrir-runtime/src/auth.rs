//! Backend-authoritative authentication, signed session management, and
//! extensible local-only biometric provider contracts (NO Windows Hello).
//!
//! Design invariants:
//! - Default role is always `FenrirUserRole::Unknown` (fail-closed).
//! - Frontend-supplied `role`, `user_id`, or `approved` booleans are never trusted.
//! - Sessions are backend-issued, HMAC-SHA256 signed with an OS-CSPRNG secret
//!   (`ApprovalReceiptSecret`, non-`Clone`, zeroized on drop), TTL-bounded,
//!   nonce-checked against replay, and explicitly revocable.
//! - Biometric templates are strictly local-only and encrypted at rest; this
//!   module deliberately provides NO fake biometric matcher. Until a real local
//!   anti-spoof voice/face engine is integrated, `UnconfiguredBiometricProvider`
//!   always fails closed.

use crate::approval_receipt::{
    constant_time_eq, hmac_sha256, os_csprng_fill, ApprovalReceiptSecret,
};
use crate::mcp_bridge::{FenrirUserRole, McpPrincipal};
use crate::untrusted_data::redact_sensitive_text;
use openjarvis_security::types::{SecurityEvent, SecurityEventType};
use openjarvis_security::AuditLogger;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Default session lifetime (30 minutes).
pub const DEFAULT_SESSION_TTL_MS: u64 = 30 * 60 * 1000;
/// Maximum allowed session lifetime (2 hours) to bound token exposure.
pub const MAX_SESSION_TTL_MS: u64 = 2 * 60 * 60 * 1000;
/// Minimum confidence thresholds for local biometric verification.
pub const MIN_TRUSTED_USER_CONFIDENCE: f32 = 0.85;
pub const MIN_MASTER_CONFIDENCE: f32 = 0.94;
/// Maximum spoof / synthetic-audio scores permitted.
pub const MAX_ALLOWED_SPOOF_SCORE: f32 = 0.10;
pub const MAX_ALLOWED_SYNTHETIC_AUDIO_SCORE: f32 = 0.08;
/// Caps on in-memory replay/revocation registries.
const MAX_REVOKED_SESSIONS: usize = 50_000;
const MAX_AUTH_AUDIT_EVENTS: usize = 10_000;
/// PBKDF2-HMAC-SHA256 parameters for local Master passphrase/PIN verification.
const MASTER_KDF_ITERATIONS: u32 = 210_000;
const MASTER_MAX_FAILED_ATTEMPTS: u32 = 5;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn length_prefixed(parts: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        let b = part.as_bytes();
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
        out.extend_from_slice(b);
    }
    out
}

fn role_label(role: FenrirUserRole) -> &'static str {
    match role {
        FenrirUserRole::Master => "master",
        FenrirUserRole::TrustedUser => "trusted_user",
        FenrirUserRole::Unknown => "unknown",
    }
}

/// Authentication method recorded in sessions and audit logs.
/// Note: Windows Hello is intentionally excluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    None,
    LocalVoiceBiometric,
    LocalFaceBiometric,
    LocalMultiFactorBiometric,
    LocalSecretPassphrase,
}

/// Signed backend session token.
#[derive(Clone, Serialize, Deserialize)]
pub struct SessionToken {
    pub session_id: String,
    pub user_id: String,
    pub role: FenrirUserRole,
    pub auth_method: AuthMethod,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub nonce: String,
    /// Hex-encoded HMAC-SHA256 over the length-prefixed canonical payload.
    pub signature_hex: String,
}

impl std::fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionToken")
            .field("session_id", &self.session_id)
            .field("user_id", &self.user_id)
            .field("role", &self.role)
            .field("auth_method", &self.auth_method)
            .field("issued_at_ms", &self.issued_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("nonce", &"[REDACTED]")
            .field("signature_hex", &"[REDACTED]")
            .finish()
    }
}

impl SessionToken {
    fn signing_payload(&self) -> Vec<u8> {
        let issued = self.issued_at_ms.to_string();
        let expires = self.expires_at_ms.to_string();
        let method = format!("{:?}", self.auth_method);
        length_prefixed(&[
            "fenrir-session-v1",
            &self.session_id,
            &self.user_id,
            role_label(self.role),
            &method,
            &issued,
            &expires,
            &self.nonce,
        ])
    }
}

/// Immutable security audit entry emitted on auth/role changes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthAuditEvent {
    pub timestamp_ms: u64,
    pub action: String,
    pub user_id: String,
    pub role: FenrirUserRole,
    pub session_id: Option<String>,
    pub detail: String,
}

/// Encrypted local-only biometric template container.
/// Templates must never leave the device or be sent to external services.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedBiometricTemplate {
    pub template_id: String,
    pub user_id: String,
    pub modality: BiometricModality,
    pub algorithm_version: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
    pub aad_hex: String,
    pub enrolled_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BiometricModality {
    LocalVoice,
    LocalFace,
}

/// Runtime sensor & anti-spoof metadata attached to a local biometric check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BiometricSampleMetadata {
    pub modality: BiometricModality,
    /// Must be true when capturing face samples (visible camera indicator).
    pub camera_indicator_active: bool,
    /// Must be true when capturing voice samples (visible mic indicator).
    pub microphone_indicator_active: bool,
    /// True only when local-only processing is guaranteed (zero cloud egress).
    pub local_only_verified: bool,
    /// Liveness check result (rejects static photos / replay videos).
    pub liveness_passed: bool,
    /// Spoof likelihood in `0.0..=1.0` (lower is safer).
    pub spoof_score: f32,
    /// Synthetic/cloned voice likelihood in `0.0..=1.0` (lower is safer).
    pub synthetic_audio_score: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BiometricVerificationOutcome {
    pub matched_user_id: String,
    pub resolved_role: FenrirUserRole,
    pub confidence: f32,
    pub method: AuthMethod,
    pub metadata: BiometricSampleMetadata,
}

/// Policy evaluator applied to ANY local biometric provider outcome.
pub fn validate_biometric_outcome(
    outcome: &BiometricVerificationOutcome,
    require_master_step_up: bool,
) -> Result<(), String> {
    if !outcome.metadata.local_only_verified {
        return Err("Biometric verification rejected: local-only guarantee missing".into());
    }
    match outcome.metadata.modality {
        BiometricModality::LocalFace if !outcome.metadata.camera_indicator_active => {
            return Err("Camera visibility indicator must be active during face auth".into());
        }
        BiometricModality::LocalVoice if !outcome.metadata.microphone_indicator_active => {
            return Err("Microphone visibility indicator must be active during voice auth".into());
        }
        _ => {}
    }
    if !outcome.metadata.liveness_passed {
        return Err("Biometric verification rejected: liveness/anti-spoof failed".into());
    }
    if outcome.metadata.spoof_score.is_nan()
        || outcome.metadata.spoof_score > MAX_ALLOWED_SPOOF_SCORE
    {
        return Err("Biometric verification rejected: spoof score exceeds threshold".into());
    }
    if outcome.metadata.synthetic_audio_score.is_nan()
        || outcome.metadata.synthetic_audio_score > MAX_ALLOWED_SYNTHETIC_AUDIO_SCORE
    {
        return Err("Biometric verification rejected: synthetic/cloned audio risk".into());
    }
    if outcome.matched_user_id.trim().is_empty()
        || outcome.matched_user_id.len() > 128
        || outcome.matched_user_id.chars().any(char::is_control)
    {
        return Err("Biometric verification rejected: invalid user_id".into());
    }
    let min_conf = if require_master_step_up || outcome.resolved_role == FenrirUserRole::Master {
        MIN_MASTER_CONFIDENCE
    } else {
        MIN_TRUSTED_USER_CONFIDENCE
    };
    if outcome.confidence.is_nan() || outcome.confidence < min_conf {
        return Err(format!(
            "Biometric confidence {:.3} below required threshold {:.3}",
            outcome.confidence, min_conf
        ));
    }
    if (outcome.resolved_role == FenrirUserRole::Master || require_master_step_up)
        && outcome.method != AuthMethod::LocalMultiFactorBiometric
    {
        return Err(
            "MASTER authentication requires local multi-factor biometric verification".into(),
        );
    }
    Ok(())
}

/// Public status returned to the desktop UI (read-only, honest).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BiometricProviderStatus {
    pub provider_name: String,
    pub configured: bool,
    pub local_only: bool,
    pub supports_voice: bool,
    pub supports_face: bool,
    pub windows_hello_enabled: bool,
    pub note: String,
}

/// Extensible trait for a REAL local-only voice/face biometric engine.
/// No Windows Hello implementation should be bound here.
pub trait LocalBiometricProvider: Send + Sync {
    fn status(&self) -> BiometricProviderStatus;

    fn verify_local(
        &self,
        expected_user_id: Option<&str>,
        require_master_step_up: bool,
    ) -> Result<BiometricVerificationOutcome, String>;

    fn enroll_encrypted(&self, template: EncryptedBiometricTemplate) -> Result<(), String>;
}

/// Fail-closed default provider used until a real local biometric engine is
/// installed and audited on the target Windows machine.
pub struct UnconfiguredBiometricProvider;

impl LocalBiometricProvider for UnconfiguredBiometricProvider {
    fn status(&self) -> BiometricProviderStatus {
        BiometricProviderStatus {
            provider_name: "unconfigured_fail_closed".into(),
            configured: false,
            local_only: true,
            supports_voice: false,
            supports_face: false,
            windows_hello_enabled: false,
            note: "Real local voice/face biometric engine is not configured; all biometric auth requests fail closed.".into(),
        }
    }

    fn verify_local(
        &self,
        _expected_user_id: Option<&str>,
        _require_master_step_up: bool,
    ) -> Result<BiometricVerificationOutcome, String> {
        Err("Local biometric provider is not configured (fail-closed)".into())
    }

    fn enroll_encrypted(&self, _template: EncryptedBiometricTemplate) -> Result<(), String> {
        Err(
            "Local biometric enrollment is unavailable until a real local provider is configured"
                .into(),
        )
    }
}

struct SessionState {
    active_token: Option<SessionToken>,
    revoked_session_ids: HashMap<String, u64>,
    used_nonces: HashMap<String, u64>,
    active_by_user: HashMap<String, HashSet<String>>,
    audit_log: Vec<AuthAuditEvent>,
    failed_master_attempts: u32,
    master_locked_until_ms: u64,
}

/// Central backend authentication & session manager.
pub struct SessionManager {
    secret: Arc<ApprovalReceiptSecret>,
    biometric_provider: Arc<dyn LocalBiometricProvider>,
    hash_audit: Mutex<Option<AuditLogger>>,
    state: Mutex<SessionState>,
}

impl SessionManager {
    pub fn new(
        secret: Arc<ApprovalReceiptSecret>,
        biometric_provider: Arc<dyn LocalBiometricProvider>,
    ) -> Self {
        Self {
            secret,
            biometric_provider,
            hash_audit: Mutex::new(None),
            state: Mutex::new(SessionState {
                active_token: None,
                revoked_session_ids: HashMap::new(),
                used_nonces: HashMap::new(),
                active_by_user: HashMap::new(),
                audit_log: Vec::new(),
                failed_master_attempts: 0,
                master_locked_until_ms: 0,
            }),
        }
    }

    /// Attaches a persistent SQLite V2 hash-chain `AuditLogger` for auth events.
    pub fn attach_hash_audit(&self, audit_path: &Path) -> Result<(), String> {
        let logger = AuditLogger::new(audit_path).map_err(|e| e.to_string())?;
        let mut slot = self
            .hash_audit
            .lock()
            .map_err(|_| "Auth audit logger lock poisoned".to_string())?;
        *slot = Some(logger);
        Ok(())
    }

    fn persist_hash_audit(&self, action: &str, user_id: &str, role: FenrirUserRole, detail: &str) {
        if let Ok(guard) = self.hash_audit.lock() {
            if let Some(logger) = guard.as_ref() {
                let is_blocked = action.contains("failed") || action.contains("rejected");
                let safe_user = redact_sensitive_text(user_id);
                let safe_detail = redact_sensitive_text(detail);
                let event = SecurityEvent {
                    event_type: if is_blocked {
                        SecurityEventType::ToolBlocked
                    } else {
                        SecurityEventType::McpToolDecision
                    },
                    timestamp: now_ms() as f64 / 1000.0,
                    findings: Vec::new(),
                    content_preview: format!(
                        "auth:{action} user={safe_user} role={role:?} {safe_detail}"
                    ),
                    action_taken: if is_blocked {
                        "blocked".into()
                    } else {
                        action.into()
                    },
                };
                let _ = logger.log(&event);
            }
        }
    }

    /// Creates a fail-closed manager using OS CSPRNG and the unconfigured
    /// biometric provider (no Windows Hello).
    pub fn new_default_fail_closed() -> Result<Self, String> {
        let secret = Arc::new(ApprovalReceiptSecret::generate()?);
        Ok(Self::new(secret, Arc::new(UnconfiguredBiometricProvider)))
    }

    pub fn biometric_status(&self) -> BiometricProviderStatus {
        self.biometric_provider.status()
    }

    fn next_id(&self, prefix: &str) -> Result<String, String> {
        let mut bytes = [0u8; 16];
        os_csprng_fill(&mut bytes)?;
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        Ok(format!("{prefix}-{hex}"))
    }

    fn record_audit(
        state: &mut SessionState,
        action: &str,
        user_id: &str,
        role: FenrirUserRole,
        session_id: Option<&str>,
        detail: &str,
    ) {
        if state.audit_log.len() >= MAX_AUTH_AUDIT_EVENTS {
            state.audit_log.remove(0);
        }
        state.audit_log.push(AuthAuditEvent {
            timestamp_ms: now_ms(),
            action: action.into(),
            user_id: user_id.into(),
            role,
            session_id: session_id.map(str::to_string),
            detail: detail.into(),
        });
    }

    /// Issues a signed, TTL-bounded backend session token ONLY after backend
    /// verification has already succeeded.
    pub fn issue_session(
        &self,
        user_id: &str,
        role: FenrirUserRole,
        auth_method: AuthMethod,
        ttl_ms: u64,
    ) -> Result<SessionToken, String> {
        if user_id.trim().is_empty() || user_id.len() > 128 || user_id.chars().any(char::is_control)
        {
            return Err("Invalid user_id for session issuance".into());
        }
        if role == FenrirUserRole::Unknown {
            return Err("Cannot issue privileged session for UNKNOWN role".into());
        }
        if auth_method == AuthMethod::None {
            return Err("Session issuance requires a verified authentication method".into());
        }
        let clamped_ttl = ttl_ms.clamp(1_000, MAX_SESSION_TTL_MS);
        let issued_at_ms = now_ms();
        let expires_at_ms = issued_at_ms.saturating_add(clamped_ttl);
        let session_id = self.next_id("sess")?;
        let nonce = self.next_id("nonce")?;

        let mut token = SessionToken {
            session_id: session_id.clone(),
            user_id: user_id.into(),
            role,
            auth_method,
            issued_at_ms,
            expires_at_ms,
            nonce: nonce.clone(),
            signature_hex: String::new(),
        };
        token.signature_hex = self.secret.hmac_sha256_hex(&token.signing_payload());

        let mut state = self
            .state
            .lock()
            .map_err(|_| "Session state lock poisoned".to_string())?;
        state.used_nonces.retain(|_, exp| *exp > issued_at_ms);
        if state.used_nonces.len() >= MAX_REVOKED_SESSIONS {
            return Err("Session nonce capacity exceeded (fail-closed)".into());
        }
        if state.used_nonces.contains_key(&nonce) {
            return Err("Session nonce collision detected (fail-closed)".into());
        }
        state.used_nonces.insert(nonce, expires_at_ms);
        state
            .active_by_user
            .entry(user_id.into())
            .or_default()
            .insert(session_id.clone());
        state.active_token = Some(token.clone());
        let detail = format!("method={auth_method:?} ttl_ms={clamped_ttl}");
        Self::record_audit(
            &mut state,
            "session_issued",
            user_id,
            role,
            Some(&session_id),
            &detail,
        );
        drop(state);
        self.persist_hash_audit("session_issued", user_id, role, &detail);
        Ok(token)
    }

    /// Verifies signature, expiration, and revocation status of a session token.
    pub fn verify_session(&self, token: &SessionToken) -> Result<McpPrincipal, String> {
        if token.role == FenrirUserRole::Unknown {
            return Err("UNKNOWN session carries no privileges".into());
        }
        let expected_sig = self.secret.hmac_sha256_hex(&token.signing_payload());
        if !constant_time_eq(expected_sig.as_bytes(), token.signature_hex.as_bytes()) {
            return Err("Invalid session signature".into());
        }
        let now = now_ms();
        if now < token.issued_at_ms
            || token.expires_at_ms.saturating_sub(token.issued_at_ms) > MAX_SESSION_TTL_MS
        {
            return Err("Invalid session timestamp bounds".into());
        }
        if now >= token.expires_at_ms {
            return Err("Session expired".into());
        }
        let state = self
            .state
            .lock()
            .map_err(|_| "Session state lock poisoned".to_string())?;
        if state.revoked_session_ids.contains_key(&token.session_id) {
            return Err("Session has been revoked".into());
        }
        let principal = McpPrincipal {
            user_id: token.user_id.clone(),
            role: token.role,
        };
        principal.validate()?;
        Ok(principal)
    }

    /// Authenticates via the configured local biometric provider and enforces
    /// all anti-spoof, liveness, indicator, and confidence gates before issuing
    /// a session.
    pub fn authenticate_local_biometric(
        &self,
        expected_user_id: Option<&str>,
        require_master_step_up: bool,
    ) -> Result<SessionToken, String> {
        let outcome = match self
            .biometric_provider
            .verify_local(expected_user_id, require_master_step_up)
        {
            Ok(o) => o,
            Err(e) => {
                let user = expected_user_id.unwrap_or("unknown");
                if let Ok(mut state) = self.state.lock() {
                    Self::record_audit(
                        &mut state,
                        "auth_failed",
                        user,
                        FenrirUserRole::Unknown,
                        None,
                        &e,
                    );
                }
                self.persist_hash_audit("auth_failed", user, FenrirUserRole::Unknown, &e);
                return Err(e);
            }
        };

        if let Err(e) = validate_biometric_outcome(&outcome, require_master_step_up) {
            if let Ok(mut state) = self.state.lock() {
                Self::record_audit(
                    &mut state,
                    "auth_rejected_policy",
                    &outcome.matched_user_id,
                    FenrirUserRole::Unknown,
                    None,
                    &e,
                );
            }
            self.persist_hash_audit(
                "auth_rejected_policy",
                &outcome.matched_user_id,
                FenrirUserRole::Unknown,
                &e,
            );
            return Err(e);
        }

        if let Some(expected) = expected_user_id {
            if outcome.matched_user_id != expected {
                return Err("Biometric identity mismatch".into());
            }
        }

        self.issue_session(
            &outcome.matched_user_id,
            outcome.resolved_role,
            outcome.method,
            DEFAULT_SESSION_TTL_MS,
        )
    }

    /// Returns the currently active backend-verified principal, or fail-closed
    /// `Unknown` if no valid, unexpired, non-revoked session exists.
    pub fn active_principal(&self) -> McpPrincipal {
        let token = match self.state.lock() {
            Ok(s) => s.active_token.clone(),
            Err(_) => {
                return McpPrincipal {
                    user_id: "lock-poisoned".into(),
                    role: FenrirUserRole::Unknown,
                };
            }
        };
        match token {
            Some(tok) => self.verify_session(&tok).unwrap_or(McpPrincipal {
                user_id: "unauthenticated".into(),
                role: FenrirUserRole::Unknown,
            }),
            None => McpPrincipal {
                user_id: "unauthenticated".into(),
                role: FenrirUserRole::Unknown,
            },
        }
    }

    /// Revokes a specific session immediately and clears it if active.
    pub fn revoke_session(&self, session_id: &str) -> Result<(), String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| "Session state lock poisoned".to_string())?;
        let now = now_ms();
        state.revoked_session_ids.retain(|_, exp| *exp > now);
        if state.revoked_session_ids.len() >= MAX_REVOKED_SESSIONS {
            return Err("Revocation list capacity exceeded (fail-closed)".into());
        }
        state.revoked_session_ids.insert(
            session_id.to_string(),
            now.saturating_add(MAX_SESSION_TTL_MS),
        );
        state.active_by_user.retain(|_, sessions| {
            sessions.remove(session_id);
            !sessions.is_empty()
        });
        if state
            .active_token
            .as_ref()
            .is_some_and(|t| t.session_id == session_id)
        {
            let prev = state.active_token.take();
            if let Some(p) = prev {
                Self::record_audit(
                    &mut state,
                    "session_revoked",
                    &p.user_id,
                    p.role,
                    Some(&p.session_id),
                    "explicit revocation",
                );
                drop(state);
                self.persist_hash_audit(
                    "session_revoked",
                    &p.user_id,
                    p.role,
                    "explicit revocation",
                );
                return Ok(());
            }
        }
        Ok(())
    }

    /// Logs out the active session immediately (reverts to `Unknown`).
    pub fn logout(&self) -> Result<(), String> {
        let active_id = self
            .state
            .lock()
            .map_err(|_| "Session state lock poisoned".to_string())?
            .active_token
            .as_ref()
            .map(|t| t.session_id.clone());
        if let Some(sid) = active_id {
            self.revoke_session(&sid)?;
        }
        Ok(())
    }

    pub fn audit_snapshot(&self) -> Result<Vec<AuthAuditEvent>, String> {
        self.state
            .lock()
            .map(|s| s.audit_log.clone())
            .map_err(|_| "Session state lock poisoned".into())
    }

    /// Returns whether a local Master credential is configured, the active
    /// fail-closed principal, and any active brute-force lockout seconds.
    pub fn master_auth_status(&self, cred_path: &Path) -> MasterAuthStatus {
        let now = now_ms();
        let locked_remaining_secs = self
            .state
            .lock()
            .map(|s| s.master_locked_until_ms.saturating_sub(now).div_ceil(1000))
            .unwrap_or(0);
        MasterAuthStatus {
            configured: cred_path.is_file(),
            principal: self.active_principal(),
            locked_remaining_secs,
            windows_hello_enabled: false,
        }
    }

    /// One-time local Master passphrase/PIN setup. Fails closed if a credential
    /// file already exists. Stores only OS-CSPRNG salt + PBKDF2-HMAC-SHA256 hash.
    pub fn setup_master_passphrase(
        &self,
        cred_path: &Path,
        user_id: &str,
        passphrase: &str,
    ) -> Result<SessionToken, String> {
        let user_id = user_id.trim();
        if user_id.is_empty() || user_id.len() > 64 || user_id.chars().any(char::is_control) {
            return Err("Invalid Master user_id".into());
        }
        validate_master_passphrase(passphrase)?;
        if cred_path.exists() {
            return Err("Master credential is already configured; sign in instead".into());
        }
        if let Some(parent) = cred_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|_| "Could not create credential directory".to_string())?;
        }

        let mut salt = [0u8; 16];
        os_csprng_fill(&mut salt)?;
        let derived = pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, MASTER_KDF_ITERATIONS);
        let record = MasterCredentialRecord {
            version: 1,
            user_id: user_id.to_string(),
            iterations: MASTER_KDF_ITERATIONS,
            salt_hex: bytes_to_hex(&salt),
            hash_hex: bytes_to_hex(&derived),
            created_at_ms: now_ms(),
        };
        let encoded = serde_json::to_vec_pretty(&record)
            .map_err(|_| "Could not serialize Master credential".to_string())?;

        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(cred_path)
            .map_err(|_| "Master credential already exists or could not be written".to_string())?;
        file.write_all(&encoded)
            .map_err(|_| "Could not write Master credential".to_string())?;

        if let Ok(mut state) = self.state.lock() {
            Self::record_audit(
                &mut state,
                "master_credential_configured",
                user_id,
                FenrirUserRole::Master,
                None,
                "pbkdf2_hmac_sha256",
            );
        }
        self.persist_hash_audit(
            "master_credential_configured",
            user_id,
            FenrirUserRole::Master,
            "pbkdf2_hmac_sha256",
        );

        self.issue_session(
            user_id,
            FenrirUserRole::Master,
            AuthMethod::LocalSecretPassphrase,
            DEFAULT_SESSION_TTL_MS,
        )
    }

    /// Verifies the local Master passphrase/PIN with constant-time comparison,
    /// rate-limit/lockout on failed attempts, and persistent hash-chain audit.
    pub fn login_master_passphrase(
        &self,
        cred_path: &Path,
        passphrase: &str,
    ) -> Result<SessionToken, String> {
        let now = now_ms();
        {
            let state = self
                .state
                .lock()
                .map_err(|_| "Session state lock poisoned".to_string())?;
            if now < state.master_locked_until_ms {
                let remaining = (state.master_locked_until_ms - now).div_ceil(1000);
                drop(state);
                self.persist_hash_audit(
                    "auth_failed",
                    "master",
                    FenrirUserRole::Unknown,
                    "master login blocked by lockout",
                );
                return Err(format!(
                    "Too many failed attempts; try again in {remaining}s"
                ));
            }
        }

        if passphrase.is_empty() || passphrase.len() > 256 {
            return Err("Invalid Master passphrase".into());
        }
        let raw = std::fs::read(cred_path)
            .map_err(|_| "Master credential is not configured".to_string())?;
        let record: MasterCredentialRecord = serde_json::from_slice(&raw)
            .map_err(|_| "Master credential file is corrupted (fail-closed)".to_string())?;
        if record.version != 1 || record.iterations < 100_000 {
            return Err("Master credential policy check failed (fail-closed)".into());
        }
        let salt = hex_to_bytes(&record.salt_hex)?;
        let expected_hash = hex_to_bytes(&record.hash_hex)?;
        if salt.len() < 16 || expected_hash.len() != 32 {
            return Err("Master credential format invalid (fail-closed)".into());
        }

        let mut derived = pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, record.iterations);
        let matched = constant_time_eq(&derived, &expected_hash);
        for b in &mut derived {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);

        if !matched {
            let mut state = self
                .state
                .lock()
                .map_err(|_| "Session state lock poisoned".to_string())?;
            state.failed_master_attempts = state.failed_master_attempts.saturating_add(1);
            let failures = state.failed_master_attempts;
            if failures >= MASTER_MAX_FAILED_ATTEMPTS {
                let shift = (failures - MASTER_MAX_FAILED_ATTEMPTS).min(5);
                let lock_ms = 30_000_u64.saturating_mul(1_u64 << shift).min(900_000);
                state.master_locked_until_ms = now.saturating_add(lock_ms);
            }
            Self::record_audit(
                &mut state,
                "auth_failed",
                &record.user_id,
                FenrirUserRole::Unknown,
                None,
                &format!("invalid master passphrase (attempts={failures})"),
            );
            drop(state);
            self.persist_hash_audit(
                "auth_failed",
                &record.user_id,
                FenrirUserRole::Unknown,
                &format!("invalid master passphrase (attempts={failures})"),
            );
            return Err("Invalid Master passphrase or PIN".into());
        }

        {
            let mut state = self
                .state
                .lock()
                .map_err(|_| "Session state lock poisoned".to_string())?;
            state.failed_master_attempts = 0;
            state.master_locked_until_ms = 0;
        }
        self.issue_session(
            &record.user_id,
            FenrirUserRole::Master,
            AuthMethod::LocalSecretPassphrase,
            DEFAULT_SESSION_TTL_MS,
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MasterAuthStatus {
    pub configured: bool,
    pub principal: McpPrincipal,
    pub locked_remaining_secs: u64,
    pub windows_hello_enabled: bool,
}

#[derive(Serialize, Deserialize)]
struct MasterCredentialRecord {
    version: u32,
    user_id: String,
    iterations: u32,
    salt_hex: String,
    hash_hex: String,
    created_at_ms: u64,
}

fn validate_master_passphrase(passphrase: &str) -> Result<(), String> {
    let char_count = passphrase.chars().count();
    if char_count < 6 || passphrase.len() > 256 {
        return Err("Master passphrase/PIN must be between 6 and 256 characters".into());
    }
    if passphrase.chars().any(char::is_control) {
        return Err("Master passphrase/PIN must not contain control characters".into());
    }
    Ok(())
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut block_input = Vec::with_capacity(salt.len() + 4);
    block_input.extend_from_slice(salt);
    block_input.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &block_input);
    let mut dk = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for i in 0..32 {
            dk[i] ^= u[i];
        }
    }
    for b in &mut u {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    dk
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, String> {
    if hex.len() % 2 != 0 {
        return Err("Invalid hex length".into());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for chunk in hex.as_bytes().chunks_exact(2) {
        let s = std::str::from_utf8(chunk).map_err(|_| "Invalid hex UTF-8".to_string())?;
        let byte = u8::from_str_radix(s, 16).map_err(|_| "Invalid hex digit".to_string())?;
        out.push(byte);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_manager() -> SessionManager {
        SessionManager::new_default_fail_closed().unwrap()
    }

    #[test]
    fn default_principal_is_unknown_and_no_windows_hello() {
        let mgr = test_manager();
        let p = mgr.active_principal();
        assert_eq!(p.role, FenrirUserRole::Unknown);
        assert!(!mgr.biometric_status().windows_hello_enabled);
        assert!(!mgr.biometric_status().configured);
    }

    #[test]
    fn forged_or_tampered_token_is_rejected() {
        let mgr = test_manager();
        let mut tok = mgr
            .issue_session(
                "trusted-alice",
                FenrirUserRole::TrustedUser,
                AuthMethod::LocalSecretPassphrase,
                60_000,
            )
            .unwrap();
        assert!(mgr.verify_session(&tok).is_ok());

        // Attempt role escalation from TrustedUser -> Master without re-signing.
        tok.role = FenrirUserRole::Master;
        assert!(mgr.verify_session(&tok).is_err());
    }

    #[test]
    fn revoked_session_loses_privileges_immediately() {
        let mgr = test_manager();
        let tok = mgr
            .issue_session(
                "master-root",
                FenrirUserRole::Master,
                AuthMethod::LocalMultiFactorBiometric,
                60_000,
            )
            .unwrap();
        assert_eq!(mgr.active_principal().role, FenrirUserRole::Master);
        mgr.revoke_session(&tok.session_id).unwrap();
        assert_eq!(mgr.active_principal().role, FenrirUserRole::Unknown);
        assert!(mgr.verify_session(&tok).is_err());
    }

    #[test]
    fn unconfigured_biometric_provider_fails_closed() {
        let mgr = test_manager();
        assert!(mgr
            .authenticate_local_biometric(Some("master-root"), true)
            .is_err());
        assert_eq!(mgr.active_principal().role, FenrirUserRole::Unknown);
    }

    #[test]
    fn biometric_policy_rejects_spoof_synthetic_and_hidden_indicators() {
        let mut outcome = BiometricVerificationOutcome {
            matched_user_id: "master-root".into(),
            resolved_role: FenrirUserRole::Master,
            confidence: 0.97,
            method: AuthMethod::LocalVoiceBiometric,
            metadata: BiometricSampleMetadata {
                modality: BiometricModality::LocalVoice,
                camera_indicator_active: false,
                microphone_indicator_active: false, // hidden mic -> reject
                local_only_verified: true,
                liveness_passed: true,
                spoof_score: 0.02,
                synthetic_audio_score: 0.01,
            },
        };
        assert!(validate_biometric_outcome(&outcome, false).is_err());

        outcome.metadata.microphone_indicator_active = true;
        outcome.metadata.synthetic_audio_score = 0.50; // cloned voice -> reject
        assert!(validate_biometric_outcome(&outcome, false).is_err());

        outcome.metadata.synthetic_audio_score = 0.01;
        outcome.metadata.local_only_verified = false; // cloud egress -> reject
        assert!(validate_biometric_outcome(&outcome, false).is_err());
    }

    #[test]
    fn master_passphrase_setup_runs_once_and_login_issues_master_session() {
        let mgr = test_manager();
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let cred_path = std::env::temp_dir().join(format!("fenrir-master-cred-{unique}.json"));

        assert!(!mgr.master_auth_status(&cred_path).configured);
        assert_eq!(mgr.active_principal().role, FenrirUserRole::Unknown);

        // Short passphrase must be rejected.
        assert!(mgr
            .setup_master_passphrase(&cred_path, "master", "12345")
            .is_err());
        assert!(!cred_path.exists());

        // First setup succeeds and issues MASTER session.
        let tok = mgr
            .setup_master_passphrase(&cred_path, "master", "fenrir-strong-pin-2026")
            .unwrap();
        assert_eq!(tok.role, FenrirUserRole::Master);
        assert_eq!(mgr.active_principal().role, FenrirUserRole::Master);
        assert!(mgr.master_auth_status(&cred_path).configured);

        // Stored file must NEVER contain plaintext passphrase.
        let raw = std::fs::read_to_string(&cred_path).unwrap();
        assert!(!raw.contains("fenrir-strong-pin-2026"));

        // Second setup must fail closed.
        assert!(mgr
            .setup_master_passphrase(&cred_path, "master", "another-secret-999")
            .is_err());

        // Logout reverts to UNKNOWN; login restores MASTER.
        mgr.logout().unwrap();
        assert_eq!(mgr.active_principal().role, FenrirUserRole::Unknown);

        let login_tok = mgr
            .login_master_passphrase(&cred_path, "fenrir-strong-pin-2026")
            .unwrap();
        assert_eq!(login_tok.role, FenrirUserRole::Master);
        assert_eq!(mgr.active_principal().role, FenrirUserRole::Master);

        let _ = std::fs::remove_file(cred_path);
    }

    #[test]
    fn master_login_rate_limits_and_locks_after_failed_attempts() {
        let mgr = test_manager();
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let cred_path = std::env::temp_dir().join(format!("fenrir-master-lock-{unique}.json"));

        mgr.setup_master_passphrase(&cred_path, "master", "correct-horse-99")
            .unwrap();
        mgr.logout().unwrap();

        for _ in 0..MASTER_MAX_FAILED_ATTEMPTS {
            assert!(mgr
                .login_master_passphrase(&cred_path, "wrong-pin")
                .is_err());
        }
        let status = mgr.master_auth_status(&cred_path);
        assert!(status.locked_remaining_secs > 0);

        // Even the correct passphrase is blocked while locked out.
        let err = mgr
            .login_master_passphrase(&cred_path, "correct-horse-99")
            .unwrap_err();
        assert!(err.contains("Too many failed attempts"));
        assert_eq!(mgr.active_principal().role, FenrirUserRole::Unknown);

        let _ = std::fs::remove_file(cred_path);
    }

    #[test]
    fn expired_or_foreign_signed_token_is_rejected_fail_closed() {
        let mgr_a = test_manager();
        let mgr_b = test_manager();
        let tok_b = mgr_b
            .issue_session(
                "foreign-master",
                FenrirUserRole::Master,
                AuthMethod::LocalSecretPassphrase,
                60_000,
            )
            .unwrap();
        // Token signed by another SessionManager instance (different CSPRNG secret) is rejected.
        assert!(mgr_a.verify_session(&tok_b).is_err());

        // Expired token is rejected.
        let mut expired = mgr_a
            .issue_session(
                "alice",
                FenrirUserRole::TrustedUser,
                AuthMethod::LocalSecretPassphrase,
                1_000,
            )
            .unwrap();
        expired.expires_at_ms = expired.issued_at_ms.saturating_sub(1);
        assert!(mgr_a.verify_session(&expired).is_err());
    }
}
