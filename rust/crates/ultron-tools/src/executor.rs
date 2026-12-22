//! ToolExecutor — central dispatch with RBAC, taint, timeout.

use crate::builtin::BuiltinTool;
use crate::traits::BaseTool;
use openjarvis_core::error::{ToolError, UltronError};
use openjarvis_core::{EventBus, EventType, ToolResult};
use openjarvis_security::capabilities::CapabilityPolicy;
use openjarvis_security::taint::{check_taint, TaintSet};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

pub struct ToolExecutor {
    tools: HashMap<String, Arc<BuiltinTool>>,
    capability_policy: Option<CapabilityPolicy>,
    bus: Option<Arc<EventBus>>,
    default_timeout: Duration,
}

impl ToolExecutor {
    pub fn new(capability_policy: Option<CapabilityPolicy>, bus: Option<Arc<EventBus>>) -> Self {
        Self {
            tools: HashMap::new(),
            capability_policy,
            bus,
            default_timeout: Duration::from_secs(30),
        }
    }

    pub fn register(&mut self, tool: BuiltinTool) {
        let id = tool.tool_id().to_string();
        self.tools.insert(id, Arc::new(tool));
    }

    pub fn get_tool(&self, name: &str) -> Option<&BuiltinTool> {
        self.tools.get(name).map(|arc| arc.as_ref())
    }

    pub fn list_tools(&self) -> Vec<String> {
        self.tools.keys().cloned().collect()
    }

    pub fn tool_specs(&self) -> Vec<Value> {
        self.tools
            .values()
            .map(|t| t.to_openai_function())
            .collect()
    }

    pub fn execute(
        &self,
        tool_name: &str,
        params: &Value,
        agent_id: Option<&str>,
        taint: Option<&TaintSet>,
    ) -> Result<ToolResult, UltronError> {
        let tool = self
            .tools
            .get(tool_name)
            .ok_or_else(|| UltronError::Tool(ToolError::NotFound(tool_name.to_string())))?;

        // RBAC check (fail-closed: when a capability policy is configured,
        // anonymous callers without agent_id cannot invoke capability-gated tools)
        if let Some(policy) = &self.capability_policy {
            let spec = tool.spec();
            if !spec.required_capabilities.is_empty() {
                let aid = agent_id.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                    UltronError::Tool(ToolError::CapabilityDenied(
                        "<anonymous>".to_string(),
                        format!("missing agent_id (tool: {tool_name})"),
                    ))
                })?;
                for cap in &spec.required_capabilities {
                    if !policy.check(aid, cap, "") {
                        return Err(UltronError::Tool(ToolError::CapabilityDenied(
                            aid.to_string(),
                            format!("{cap} (tool: {tool_name})"),
                        )));
                    }
                }
            }
        }

        // Taint check
        if let Some(taint_set) = taint {
            if let Some(violation) = check_taint(tool_name, taint_set) {
                return Err(UltronError::Tool(ToolError::TaintViolation(
                    tool_name.to_string(),
                    violation,
                )));
            }
        }

        if tool.spec().requires_confirmation
            && params.get("confirmed").and_then(|v| v.as_bool()) != Some(true)
        {
            return Err(UltronError::Tool(ToolError::CapabilityDenied(
                tool_name.to_string(),
                "tool requires explicit confirmation (confirmed: true)".to_string(),
            )));
        }

        // Emit start event
        if let Some(ref bus) = self.bus {
            let mut data = HashMap::new();
            data.insert(
                "tool_name".to_string(),
                Value::String(tool_name.to_string()),
            );
            bus.publish(EventType::ToolCallStart, data);
        }

        let start = std::time::Instant::now();
        let timeout_secs = tool.spec().timeout_seconds;
        let timeout = if timeout_secs.is_finite() && timeout_secs > 0.0 {
            Duration::from_secs_f64(timeout_secs)
        } else {
            self.default_timeout
        };

        let tool_clone = Arc::clone(tool);
        let params_clone = params.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let res = tool_clone.execute(&params_clone);
            let _ = tx.send(res);
        });

        let result = match rx.recv_timeout(timeout) {
            Ok(res) => res,
            Err(_) => {
                if let Some(ref bus) = self.bus {
                    let mut data = HashMap::new();
                    data.insert(
                        "tool_name".to_string(),
                        Value::String(tool_name.to_string()),
                    );
                    bus.publish(EventType::ToolTimeout, data);
                }
                return Err(UltronError::Tool(ToolError::Timeout(
                    timeout.as_secs_f64(),
                    tool_name.to_string(),
                )));
            }
        };
        let elapsed = start.elapsed();

        // Emit end event
        if let Some(ref bus) = self.bus {
            let mut data = HashMap::new();
            data.insert(
                "tool_name".to_string(),
                Value::String(tool_name.to_string()),
            );
            data.insert(
                "duration_seconds".to_string(),
                Value::Number(
                    serde_json::Number::from_f64(elapsed.as_secs_f64())
                        .unwrap_or_else(|| serde_json::Number::from(0)),
                ),
            );
            bus.publish(EventType::ToolCallEnd, data);
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_executor_register_and_execute() {
        let mut exec = ToolExecutor::new(None, None);
        exec.register(BuiltinTool::Calculator(
            crate::builtin::calculator::CalculatorTool,
        ));
        let result = exec
            .execute(
                "calculator",
                &serde_json::json!({"expression": "2+2"}),
                None,
                None,
            )
            .unwrap();
        assert!(result.success);
    }

    #[test]
    fn test_executor_tool_not_found() {
        let exec = ToolExecutor::new(None, None);
        let err = exec
            .execute("nonexistent", &serde_json::json!({}), None, None)
            .unwrap_err();
        assert!(matches!(err, UltronError::Tool(ToolError::NotFound(_))));
    }

    #[test]
    fn test_executor_policy_fails_closed_without_agent_id() {
        let policy = CapabilityPolicy::default();
        let mut exec = ToolExecutor::new(Some(policy), None);
        exec.register(BuiltinTool::FileRead(
            crate::builtin::file_tools::FileReadTool,
        ));
        let err = exec
            .execute(
                "file_read",
                &serde_json::json!({"path": "README.md"}),
                None,
                None,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            UltronError::Tool(ToolError::CapabilityDenied(_, _))
        ));
    }
}
