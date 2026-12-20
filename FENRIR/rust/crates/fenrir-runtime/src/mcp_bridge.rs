//! Fail-closed MCP bridge for the pinned Freefall protocol.
//!
//! This module validates Freefall tool names and arguments, maps tools to
//! one or more explicit capabilities, and requires FENRIR authorization.
//! It does not execute operating-system actions or expose raw adapter APIs.

use crate::computer_use::EmergencyStop;
use crate::fenrir_agent::{ActionKind, ActionRequest, FenrirAgentController};
use openjarvis_security::types::{SecurityEvent, SecurityEventType};
use openjarvis_security::AuditLogger;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_REQUEST_BYTES: usize = 256 * 1024;
const MAX_LINES: usize = 128;
const MAX_LINE_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpCapability {
    ScreenRead,
    WindowInspect,
    UiaRead,
    UiaInvoke,
    MouseInput,
    KeyboardInput,
    ApplicationLaunch,
}

impl McpCapability {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ScreenRead => "screen:read",
            Self::WindowInspect => "window:inspect",
            Self::UiaRead => "uia:read",
            Self::UiaInvoke => "uia:invoke",
            Self::MouseInput => "mouse:input",
            Self::KeyboardInput => "keyboard:input",
            Self::ApplicationLaunch => "application:launch",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FenrirUserRole {
    Master,
    TrustedUser,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpPrincipal {
    pub user_id: String,
    pub role: FenrirUserRole,
}

impl McpPrincipal {
    pub fn validate(&self) -> Result<(), String> {
        if self.user_id.trim().is_empty()
            || self.user_id.len() > 128
            || self.user_id.chars().any(char::is_control)
        {
            return Err("Invalid MCP user identity".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpRequest {
    pub idempotency_key: Option<String>,
    pub task_id: Option<String>,
    pub principal: McpPrincipal,
    pub tool: String,
    pub arguments: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpAuditRecord {
    pub timestamp_ms: u64,
    pub tool: String,
    pub task_id: Option<String>,
    pub user_id: String,
    pub capabilities: Vec<String>,
    pub policy_decision: String,
    pub approval_status: String,
    pub window_fingerprint: Option<String>,
    pub result: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpResult {
    pub accepted: bool,
    pub decision: String,
    pub result: Value,
}

#[derive(Debug)]
pub struct McpCapabilityPolicy {
    grants: HashMap<FenrirUserRole, HashSet<McpCapability>>,
}

impl McpCapabilityPolicy {
    pub fn default_policy() -> Self {
        let mut grants: HashMap<FenrirUserRole, HashSet<McpCapability>> = HashMap::new();
        grants.insert(
            FenrirUserRole::Master,
            [
                McpCapability::ScreenRead,
                McpCapability::WindowInspect,
                McpCapability::UiaRead,
                McpCapability::UiaInvoke,
                McpCapability::MouseInput,
                McpCapability::KeyboardInput,
                McpCapability::ApplicationLaunch,
            ]
            .into_iter()
            .collect(),
        );
        grants.insert(
            FenrirUserRole::TrustedUser,
            [
                McpCapability::ScreenRead,
                McpCapability::WindowInspect,
                McpCapability::UiaRead,
                McpCapability::UiaInvoke,
                McpCapability::MouseInput,
                McpCapability::KeyboardInput,
                McpCapability::ApplicationLaunch,
            ]
            .into_iter()
            .collect(),
        );
        grants.insert(FenrirUserRole::Unknown, HashSet::new());
        Self { grants }
    }

    pub fn check(&self, role: FenrirUserRole, capability: McpCapability, user_id: &str) -> bool {
        !user_id.trim().is_empty()
            && self
                .grants
                .get(&role)
                .is_some_and(|caps| caps.contains(&capability))
    }

    pub fn deny(&mut self, role: FenrirUserRole, capability: McpCapability) {
        if let Some(caps) = self.grants.get_mut(&role) {
            caps.remove(&capability);
        }
    }
}

pub struct McpBridge {
    controller: FenrirAgentController,
    emergency: EmergencyStop,
    policy: McpCapabilityPolicy,
    completed_keys: Mutex<HashSet<String>>,
    audit: Mutex<Vec<McpAuditRecord>>,
    hash_audit: Option<Mutex<AuditLogger>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fenrir_agent::{AgentMode, FenrirAgentController};

    fn bridge() -> McpBridge {
        let controller = FenrirAgentController::new();
        controller.set_mode(AgentMode::Background).unwrap();
        controller
            .begin_task_for_goal("MCP test".into(), "mcp-task-1".into())
            .unwrap();
        McpBridge::new(controller)
    }

    fn principal(role: FenrirUserRole) -> McpPrincipal {
        McpPrincipal {
            user_id: "test-user".into(),
            role,
        }
    }

    fn request(tool: &str, arguments: Value) -> McpRequest {
        McpRequest {
            idempotency_key: None,
            task_id: Some("mcp-task-1".into()),
            principal: principal(FenrirUserRole::TrustedUser),
            tool: tool.into(),
            arguments,
        }
    }

    #[test]
    fn unknown_tool_is_rejected() {
        let bridge = bridge();
        let result = bridge.handle(request("shell_execute", json!({})));
        assert!(!result.accepted);
        assert_eq!(result.decision, "blocked");
    }

    #[test]
    fn invalid_arguments_are_rejected() {
        let bridge = bridge();
        let result = bridge.handle(request("freefall_run_task", json!({"text": ""})));
        assert!(!result.accepted);
        let result = bridge.handle(request("freefall_tasks", json!({"extra": true})));
        assert!(!result.accepted);
    }

    #[test]
    fn unknown_user_is_blocked() {
        let bridge = bridge();
        let mut request = request("freefall_observe", json!({}));
        request.principal = principal(FenrirUserRole::Unknown);
        assert!(!bridge.handle(request).accepted);
    }

    #[test]
    fn repeated_request_is_duplicate() {
        let bridge = bridge();
        let mut request = request("freefall_observe", json!({}));
        request.idempotency_key = Some("key-1".into());
        assert!(bridge.handle(request.clone()).accepted);
        let result = bridge.handle(request);
        assert_eq!(result.decision, "duplicate");
    }

    #[test]
    fn emergency_stop_blocks_mcp_task() {
        let bridge = bridge();
        bridge.emergency_stop();
        let result = bridge.handle(request("freefall_observe", json!({})));
        assert!(!result.accepted);
    }

    #[test]
    fn stopped_task_ignores_new_actions() {
        let controller = FenrirAgentController::new();
        controller.set_mode(AgentMode::Background).unwrap();
        controller.begin_task("task-1".into()).unwrap();
        controller.stop().unwrap();
        let bridge = McpBridge::new(controller);
        let result = bridge.handle(request("freefall_stop", json!({})));
        assert!(!result.accepted);
    }

    #[test]
    fn audit_does_not_include_tokens_or_sensitive_values() {
        let bridge = bridge();
        let mut request = request("freefall_act", json!({"lines": ["click 1 1"]}));
        request.arguments["token"] = json!("secret-token");
        let _ = bridge.handle(request);
        let records = bridge.audit_records();
        assert!(records.iter().all(|record| !serde_json::to_string(record)
            .unwrap()
            .contains("secret-token")));
    }

    #[test]
    fn hash_chain_audit_accepts_mcp_decision() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("fenrir-mcp-audit-{unique}.sqlite3"));
        let controller = FenrirAgentController::new();
        controller.set_mode(AgentMode::Background).unwrap();
        controller.begin_task("mcp-audit-task".into()).unwrap();
        let bridge = McpBridge::new_with_hash_audit(controller, &path).unwrap();
        let mut request = request("freefall_observe", json!({}));
        request.task_id = Some("mcp-audit-task".into());
        let result = bridge.handle(request);
        assert!(result.accepted);
        drop(bridge);
        let logger = AuditLogger::new(&path).unwrap();
        assert_eq!(logger.verify_chain().unwrap(), (true, None));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn stdio_jsonrpc_tools_call_is_routed_through_bridge() {
        let bridge = bridge();
        let line = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"freefall_observe","arguments":{},"_fenrir_task_id":"mcp-task-1","_fenrir_idempotency_key":"stdio-key-1"}}"#;
        let output = bridge
            .handle_stdio_json_line(principal(FenrirUserRole::TrustedUser), line)
            .unwrap();
        let response: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(response["id"], 7);
        assert_eq!(response["result"]["isError"], false);
    }

    #[test]
    fn stdio_jsonrpc_unknown_method_is_rejected() {
        let bridge = bridge();
        let line = r#"{"jsonrpc":"2.0","id":1,"method":"resources/list","params":{}}"#;
        let error = bridge
            .handle_stdio_json_line(principal(FenrirUserRole::TrustedUser), line)
            .unwrap_err();
        assert!(error.contains("tools/call"));
    }

    #[test]
    fn task_identity_is_bound_to_the_active_fenrir_task() {
        let bridge = bridge();
        let mut request = request("freefall_tasks", json!({}));
        request.task_id = Some("different-task".into());
        let result = bridge.handle(request);
        assert!(!result.accepted);
        assert_eq!(result.decision, "blocked");
    }

    #[test]
    fn input_tools_require_unavailable_window_bound_approval() {
        let bridge = bridge();
        for (tool, arguments) in [
            ("freefall_run_task", json!({"text": "click a button"})),
            ("freefall_act", json!({"lines": ["click 1 1"]})),
            ("freefall_point", json!({"instruction": "click a button"})),
            ("freefall_set_mode", json!({"mode": "drive"})),
        ] {
            let result = bridge.handle(request(tool, arguments));
            assert!(!result.accepted, "{tool} unexpectedly reached Freefall");
            assert_eq!(result.decision, "needs_approval");
        }
    }
}

impl McpBridge {
    pub fn new(controller: FenrirAgentController) -> Self {
        Self {
            controller,
            emergency: EmergencyStop::new(),
            policy: McpCapabilityPolicy::default_policy(),
            completed_keys: Mutex::new(HashSet::new()),
            audit: Mutex::new(Vec::new()),
            hash_audit: None,
        }
    }

    pub fn new_with_hash_audit(
        controller: FenrirAgentController,
        audit_path: &Path,
    ) -> Result<Self, String> {
        let logger = AuditLogger::new(audit_path).map_err(|error| error.to_string())?;
        Ok(Self {
            controller,
            emergency: EmergencyStop::new(),
            policy: McpCapabilityPolicy::default_policy(),
            completed_keys: Mutex::new(HashSet::new()),
            audit: Mutex::new(Vec::new()),
            hash_audit: Some(Mutex::new(logger)),
        })
    }

    pub fn emergency_stop(&self) {
        self.emergency.trigger(0);
    }

    pub fn is_emergency_stopped(&self) -> bool {
        self.emergency.is_stopped()
    }

    pub fn reset_emergency_stop(&self) {
        self.emergency.reset();
    }

    pub fn audit_records(&self) -> Vec<McpAuditRecord> {
        self.audit
            .lock()
            .map(|records| records.clone())
            .unwrap_or_default()
    }

    pub fn has_hash_audit(&self) -> bool {
        self.hash_audit.is_some()
    }

    pub fn audit_execution_result(
        &self,
        request: &McpRequest,
        succeeded: bool,
    ) -> Result<(), String> {
        let capabilities = self
            .required_capabilities(&request.tool)
            .ok_or_else(|| "Cannot audit an unknown MCP tool".to_string())?;
        if !matches!(
            request.tool.as_str(),
            "freefall_observe" | "freefall_task_status" | "freefall_tasks"
        ) {
            return Err("MCP execution result is outside the read-only tool set".into());
        }
        if self.audit(
            request,
            &capabilities,
            "allowed",
            "not_required",
            None,
            if succeeded { "completed" } else { "failed" },
        ) {
            Ok(())
        } else {
            Err("MCP hash-chain audit persistence failed".into())
        }
    }

    /// Parse an MCP JSON-RPC tools/call line and route it through the
    /// fail-closed bridge. The supplied principal is an FENRIR-side
    /// authenticated principal; MCP arguments cannot create a principal.
    pub fn handle_stdio_json_line(
        &self,
        principal: McpPrincipal,
        line: &str,
    ) -> Result<String, String> {
        if line.len() > MAX_REQUEST_BYTES {
            return Err("MCP JSON-RPC line exceeds size limit".into());
        }
        let rpc: Value =
            serde_json::from_str(line).map_err(|error| format!("Invalid MCP JSON-RPC: {error}"))?;
        if rpc.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Err("MCP JSON-RPC version must be 2.0".into());
        }
        if rpc.get("method").and_then(Value::as_str) != Some("tools/call") {
            return Err("Only MCP tools/call is accepted".into());
        }
        let params = rpc
            .get("params")
            .and_then(Value::as_object)
            .ok_or_else(|| "MCP tools/call params missing".to_string())?;
        let tool = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| "MCP tool name missing".to_string())?;
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let task_id = self.controller.snapshot()?.active_task_id;
        let idempotency_key = params
            .get("_fenrir_idempotency_key")
            .and_then(Value::as_str)
            .map(str::to_string);
        let request = McpRequest {
            idempotency_key,
            task_id,
            principal,
            tool: tool.to_string(),
            arguments,
        };
        let result = self.handle(request);
        let response = json!({
            "jsonrpc": "2.0",
            "id": rpc.get("id").cloned().unwrap_or(Value::Null),
            "result": {
                "isError": !result.accepted,
                "decision": result.decision,
                "content": [{"type": "text", "text": result.result.to_string()}],
            }
        });
        serde_json::to_string(&response)
            .map_err(|error| format!("Could not serialize MCP response: {error}"))
    }

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(u64::MAX as u128) as u64
    }

    fn validate_request(&self, request: &McpRequest) -> Result<(), String> {
        request.principal.validate()?;
        if request.tool.is_empty() || request.tool.len() > 128 {
            return Err("Invalid MCP tool name".into());
        }
        if request
            .tool
            .chars()
            .any(|c| !c.is_ascii_alphanumeric() && c != '_')
        {
            return Err("MCP tool name contains invalid characters".into());
        }
        if let Some(task_id) = &request.task_id {
            if task_id.is_empty() || task_id.len() > 128 || task_id.chars().any(char::is_control) {
                return Err("Invalid MCP task id".into());
            }
        }
        if let Some(key) = &request.idempotency_key {
            if key.is_empty()
                || key.len() > 128
                || key
                    .chars()
                    .any(|c| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
            {
                return Err("Invalid MCP idempotency key".into());
            }
        }
        let serialized = serde_json::to_vec(&request.arguments)
            .map_err(|error| format!("Invalid MCP arguments: {error}"))?;
        if serialized.len() > MAX_REQUEST_BYTES {
            return Err("MCP request exceeds size limit".into());
        }
        Ok(())
    }

    fn required_capabilities(&self, tool: &str) -> Option<Vec<McpCapability>> {
        match tool {
            "freefall_observe" => Some(vec![McpCapability::ScreenRead]),
            "freefall_task_status" | "freefall_tasks" => Some(vec![McpCapability::WindowInspect]),
            "freefall_point" => Some(vec![McpCapability::ScreenRead, McpCapability::MouseInput]),
            "freefall_act" => Some(vec![
                McpCapability::MouseInput,
                McpCapability::KeyboardInput,
            ]),
            "freefall_decide" => Some(vec![McpCapability::UiaRead]),
            "freefall_stop" => Some(vec![McpCapability::WindowInspect]),
            "freefall_set_mode" => Some(vec![McpCapability::WindowInspect]),
            "freefall_run_task" => Some(vec![McpCapability::WindowInspect]),
            _ => None,
        }
    }

    fn validate_arguments(&self, tool: &str, args: &Value) -> Result<(), String> {
        let object = args
            .as_object()
            .ok_or_else(|| "MCP arguments must be a JSON object".to_string())?;
        let allowed_keys: &[&str] = match tool {
            "freefall_observe" | "freefall_tasks" | "freefall_stop" => &[],
            "freefall_task_status" => &["id"],
            "freefall_run_task" => &["text", "mode", "provider", "decider"],
            "freefall_act" => &["lines"],
            "freefall_point" => &["instruction"],
            "freefall_decide" => &["questions"],
            "freefall_set_mode" => &["mode"],
            _ => return Err("Unknown MCP tool".into()),
        };
        if object
            .keys()
            .any(|key| !allowed_keys.contains(&key.as_str()))
        {
            return Err("MCP arguments contain an unsupported property".into());
        }
        match tool {
            "freefall_observe" | "freefall_tasks" | "freefall_stop" => {
                if !object.is_empty() {
                    return Err(format!("{tool} does not accept arguments"));
                }
            }
            "freefall_task_status" => {
                if object.len() != 1
                    || object
                        .get("id")
                        .and_then(Value::as_i64)
                        .filter(|id| *id >= 0)
                        .is_none()
                {
                    return Err("freefall_task_status requires non-negative integer id".into());
                }
            }
            "freefall_run_task" => {
                let text = object
                    .get("text")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "freefall_run_task requires text".to_string())?;
                if text.trim().is_empty() || text.len() > 4000 {
                    return Err("freefall_run_task text must contain 1–4000 characters".into());
                }
                if let Some(mode) = object.get("mode") {
                    if !mode.is_null()
                        && !matches!(
                            mode.as_str(),
                            Some("dry-run" | "background" | "drive" | "guide")
                        )
                    {
                        return Err("Invalid Freefall mode".into());
                    }
                }
                for key in ["provider", "decider"] {
                    if let Some(value) = object.get(key) {
                        if !value.is_null()
                            && (!value.is_string()
                                || value.as_str().is_some_and(|text| text.len() > 128))
                        {
                            return Err(format!("{key} must be a short string"));
                        }
                    }
                }
            }
            "freefall_act" => {
                let lines = object
                    .get("lines")
                    .and_then(Value::as_array)
                    .ok_or_else(|| "freefall_act requires lines array".to_string())?;
                if lines.is_empty() || lines.len() > MAX_LINES {
                    return Err("freefall_act line count is outside limits".into());
                }
                for line in lines {
                    let line = line
                        .as_str()
                        .ok_or_else(|| "Freefall command line must be text".to_string())?;
                    if line.len() > MAX_LINE_BYTES
                        || crate::computer_use::parse_freefall_command(line).is_err()
                    {
                        return Err("Invalid or unsupported Freefall command line".into());
                    }
                }
            }
            "freefall_point" => {
                let instruction = object
                    .get("instruction")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "freefall_point requires instruction".to_string())?;
                if instruction.trim().is_empty() || instruction.len() > 1024 {
                    return Err("freefall_point instruction is outside limits".into());
                }
            }
            "freefall_decide" => {
                let questions = object
                    .get("questions")
                    .and_then(Value::as_array)
                    .ok_or_else(|| "freefall_decide requires questions array".to_string())?;
                if questions.is_empty() || questions.len() > 32 {
                    return Err("freefall_decide question count is outside limits".into());
                }
                for question in questions {
                    let question = question.as_object().ok_or_else(|| {
                        "Freefall decision question must be an object".to_string()
                    })?;
                    let allowed = ["name", "kind", "instructions", "options", "levels"];
                    if question.keys().any(|key| !allowed.contains(&key.as_str())) {
                        return Err("Freefall decision question has an unsupported property".into());
                    }
                    for (key, max_len) in [("name", 128), ("instructions", 1024)] {
                        let value = question
                            .get(key)
                            .and_then(Value::as_str)
                            .ok_or_else(|| format!("Freefall decision question requires {key}"))?;
                        if value.trim().is_empty() || value.len() > max_len {
                            return Err(format!(
                                "Freefall decision question {key} is outside limits"
                            ));
                        }
                    }
                    if !matches!(
                        question.get("kind").and_then(Value::as_str),
                        Some("predicate" | "choice" | "score")
                    ) {
                        return Err("Invalid Freefall decision kind".into());
                    }
                    if let Some(options) = question.get("options").filter(|value| !value.is_null())
                    {
                        let options = options.as_array().ok_or_else(|| {
                            "Freefall decision options must be a string array".to_string()
                        })?;
                        if options.is_empty()
                            || options.len() > 32
                            || options.iter().any(|value| {
                                value
                                    .as_str()
                                    .is_none_or(|text| text.is_empty() || text.len() > 256)
                            })
                        {
                            return Err("Freefall decision options are outside limits".into());
                        }
                    }
                    if let Some(levels) = question.get("levels").filter(|value| !value.is_null()) {
                        if !levels
                            .as_i64()
                            .is_some_and(|value| (2..=10).contains(&value))
                        {
                            return Err("Freefall decision levels must be between 2 and 10".into());
                        }
                    }
                }
            }
            "freefall_set_mode" => {
                let mode = object
                    .get("mode")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "freefall_set_mode requires mode".to_string())?;
                if !matches!(mode, "dry-run" | "background" | "drive" | "guide") {
                    return Err("Invalid Freefall mode".into());
                }
            }
            _ => return Err("Unknown MCP tool".into()),
        }
        Ok(())
    }

    fn audit(
        &self,
        request: &McpRequest,
        capabilities: &[McpCapability],
        policy_decision: &str,
        approval_status: &str,
        window_fingerprint: Option<String>,
        result: &str,
    ) -> bool {
        let mut persisted = true;
        let record = McpAuditRecord {
            timestamp_ms: Self::now_ms(),
            tool: request.tool.clone(),
            task_id: request.task_id.clone(),
            user_id: request.principal.user_id.clone(),
            capabilities: capabilities
                .iter()
                .map(|cap| cap.as_str().to_string())
                .collect(),
            policy_decision: policy_decision.to_string(),
            approval_status: approval_status.to_string(),
            window_fingerprint: window_fingerprint.clone(),
            result: result.to_string(),
        };
        match self.audit.lock() {
            Ok(mut records) => {
                records.push(record);
                if records.len() > 4096 {
                    let drain = records.len() - 4096;
                    records.drain(0..drain);
                }
            }
            Err(_) => persisted = false,
        }
        if let Some(logger) = &self.hash_audit {
            let action = serde_json::json!({
                "tool": request.tool,
                "task_id": request.task_id,
                "user_id": request.principal.user_id,
                "capabilities": capabilities,
                "policy_decision": policy_decision,
                "approval_status": approval_status,
                "window_fingerprint": window_fingerprint,
                "result": result,
            });
            let event = SecurityEvent {
                event_type: SecurityEventType::McpToolDecision,
                timestamp: (Self::now_ms() as f64) / 1000.0,
                findings: Vec::new(),
                content_preview: String::new(),
                action_taken: action.to_string(),
            };
            match logger.lock() {
                Ok(logger) => {
                    if logger.log(&event).is_err() {
                        persisted = false;
                    }
                }
                Err(_) => persisted = false,
            }
        }
        persisted
    }

    pub fn handle(&self, request: McpRequest) -> McpResult {
        if let Err(reason) = self.validate_request(&request) {
            self.audit(&request, &[], "blocked", "not_required", None, &reason);
            return McpResult {
                accepted: false,
                decision: "blocked".into(),
                result: json!({"error": reason}),
            };
        }

        let Some(capabilities) = self.required_capabilities(&request.tool) else {
            self.audit(
                &request,
                &[],
                "blocked",
                "not_required",
                None,
                "unknown tool",
            );
            return McpResult {
                accepted: false,
                decision: "blocked".into(),
                result: json!({"error": "Unknown MCP tool"}),
            };
        };

        if let Err(reason) = self.validate_arguments(&request.tool, &request.arguments) {
            self.audit(
                &request,
                &capabilities,
                "blocked",
                "not_required",
                None,
                &reason,
            );
            return McpResult {
                accepted: false,
                decision: "blocked".into(),
                result: json!({"error": reason}),
            };
        }

        for capability in &capabilities {
            if !self.policy.check(
                request.principal.role,
                *capability,
                &request.principal.user_id,
            ) {
                self.audit(
                    &request,
                    &capabilities,
                    "blocked",
                    "not_required",
                    None,
                    "required capability denied",
                );
                return McpResult {
                    accepted: false,
                    decision: "blocked".into(),
                    result: json!({"error": "Required MCP capability denied"}),
                };
            }
        }

        if request.principal.role == FenrirUserRole::Unknown || self.emergency.is_stopped() {
            self.audit(
                &request,
                &capabilities,
                "blocked",
                "not_required",
                None,
                "unknown user or emergency stop",
            );
            return McpResult {
                accepted: false,
                decision: "blocked".into(),
                result: json!({"error": "MCP request blocked"}),
            };
        }

        if let Some(key) = &request.idempotency_key {
            if let Ok(mut completed) = self.completed_keys.lock() {
                if !completed.insert(key.clone()) {
                    self.audit(
                        &request,
                        &capabilities,
                        "allowed",
                        "duplicate",
                        None,
                        "idempotent duplicate ignored",
                    );
                    return McpResult {
                        accepted: false,
                        decision: "duplicate".into(),
                        result: json!({"status": "duplicate ignored"}),
                    };
                }
            }
        }

        let snapshot = match self.controller.snapshot() {
            Ok(snapshot) => snapshot,
            Err(reason) => {
                self.audit(
                    &request,
                    &capabilities,
                    "blocked",
                    "not_required",
                    None,
                    &reason,
                );
                return McpResult {
                    accepted: false,
                    decision: "blocked".into(),
                    result: json!({"error": reason}),
                };
            }
        };
        if request.task_id.as_deref() != snapshot.active_task_id.as_deref() {
            self.audit(
                &request,
                &capabilities,
                "blocked",
                "not_required",
                None,
                "MCP task does not match the active FENRIR task",
            );
            return McpResult {
                accepted: false,
                decision: "blocked".into(),
                result: json!({"error": "MCP task does not match the active FENRIR task"}),
            };
        }
        if snapshot.stop_requested
            || snapshot.paused
            || !snapshot.running
                && !matches!(request.tool.as_str(), "freefall_stop" | "freefall_set_mode")
        {
            self.audit(
                &request,
                &capabilities,
                "blocked",
                "not_required",
                None,
                "task is stopped, paused or not active",
            );
            return McpResult {
                accepted: false,
                decision: "blocked".into(),
                result: json!({"error": "Task is stopped, paused or not active"}),
            };
        }

        if !matches!(
            request.tool.as_str(),
            "freefall_observe" | "freefall_task_status" | "freefall_tasks"
        ) {
            self.audit(
                &request,
                &capabilities,
                "blocked",
                "required",
                None,
                "no window-bound approval receipt is available",
            );
            return McpResult {
                accepted: false,
                decision: "needs_approval".into(),
                result: json!({"status": "approval_required"}),
            };
        }

        let action_kind = match request.tool.as_str() {
            "freefall_observe" | "freefall_task_status" | "freefall_tasks" | "freefall_decide" => {
                ActionKind::Observe
            }
            "freefall_point" | "freefall_act" => ActionKind::Click,
            "freefall_run_task" | "freefall_set_mode" => ActionKind::RunCommand,
            "freefall_stop" => ActionKind::Observe,
            _ => {
                self.audit(
                    &request,
                    &capabilities,
                    "blocked",
                    "not_required",
                    None,
                    "unknown action",
                );
                return McpResult {
                    accepted: false,
                    decision: "blocked".into(),
                    result: json!({"error": "Unknown MCP action"}),
                };
            }
        };
        let action_request = ActionRequest {
            kind: action_kind,
            target: format!("Freefall MCP tool {}", request.tool),
            app_scope: None,
            rationale: Some("FENRIR MCP bridge".into()),
        };
        let policy = match self.controller.evaluate_action(&action_request, false) {
            Ok(decision) => decision,
            Err(reason) => {
                self.audit(
                    &request,
                    &capabilities,
                    "blocked",
                    "not_required",
                    None,
                    &reason,
                );
                return McpResult {
                    accepted: false,
                    decision: "blocked".into(),
                    result: json!({"error": reason}),
                };
            }
        };
        let decision = format!("{:?}", policy.decision);
        if policy.requires_approval {
            self.audit(
                &request,
                &capabilities,
                &decision,
                "required",
                None,
                "approval required",
            );
            return McpResult {
                accepted: false,
                decision: "needs_approval".into(),
                result: json!({"status": "approval_required"}),
            };
        }

        if !self.audit(
            &request,
            &capabilities,
            &decision,
            "not_required",
            None,
            "validated",
        ) {
            return McpResult {
                accepted: false,
                decision: "blocked".into(),
                result: json!({"error": "MCP hash-chain audit persistence failed"}),
            };
        }
        McpResult {
            accepted: true,
            decision: "allowed".into(),
            result: json!({"status": "accepted", "tool": request.tool}),
        }
    }
}
