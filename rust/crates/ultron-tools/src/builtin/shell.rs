//! Shell execution tool.

use crate::traits::BaseTool;
use once_cell::sync::Lazy;
use openjarvis_core::{ToolResult, ToolSpec, UltronError};
use serde_json::Value;
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn kill_process_tree(child: &mut std::process::Child) {
    #[cfg(windows)]
    {
        let pid = child.id();
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

const DEFAULT_SHELL_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_SHELL_OUTPUT_BYTES: usize = 64 * 1024;

fn read_capped<R: Read>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = reader.by_ref().take(max_bytes as u64).read_to_end(&mut buf);
    buf
}

static SPEC: Lazy<ToolSpec> = Lazy::new(|| ToolSpec {
    name: "shell_exec".into(),
    description: "Execute a shell command and return its output".into(),
    parameters: serde_json::json!({
        "type": "object",
        "properties": {
            "command": { "type": "string", "description": "Shell command to execute" },
            "cwd": { "type": "string", "description": "Working directory (optional)" }
        },
        "required": ["command"]
    }),
    category: "system".into(),
    cost_estimate: 0.0,
    latency_estimate: 0.0,
    requires_confirmation: true,
    timeout_seconds: 30.0,
    required_capabilities: vec!["code:execute".into()],
    metadata: HashMap::new(),
});

pub struct ShellExecTool;

impl BaseTool for ShellExecTool {
    fn tool_id(&self) -> &str {
        "shell_exec"
    }
    fn spec(&self) -> &ToolSpec {
        &SPEC
    }
    fn execute(&self, params: &Value) -> Result<ToolResult, UltronError> {
        let command = params["command"].as_str().unwrap_or("");
        if command.trim().is_empty() || command.contains('\0') {
            return Ok(ToolResult::failure(
                "shell_exec",
                "Invalid command: must be non-empty and contain no NUL bytes",
            ));
        }
        let cwd = params["cwd"].as_str();
        if let Some(dir) = cwd {
            if dir.trim().is_empty() || dir.contains('\0') || !Path::new(dir).is_dir() {
                return Ok(ToolResult::failure(
                    "shell_exec",
                    format!("Invalid working directory: '{dir}'"),
                ));
            }
        }

        let mut cmd = if cfg!(target_os = "windows") {
            let mut c = Command::new("cmd");
            c.args(["/C", command]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", command]);
            c
        };
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }

        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(e) => {
                return Ok(ToolResult::failure(
                    "shell_exec",
                    format!("Failed to execute: {e}"),
                ));
            }
        };

        // Drain stdout/stderr concurrently to avoid OS pipe-buffer deadlock
        // when a child writes more than the pipe capacity before exiting.
        let stdout_handle = child
            .stdout
            .take()
            .map(|r| std::thread::spawn(move || read_capped(r, MAX_SHELL_OUTPUT_BYTES)));
        let stderr_handle = child
            .stderr
            .take()
            .map(|r| std::thread::spawn(move || read_capped(r, MAX_SHELL_OUTPUT_BYTES)));

        let start = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if start.elapsed() >= DEFAULT_SHELL_TIMEOUT {
                        kill_process_tree(&mut child);
                        let _ = stdout_handle.map(|h| h.join());
                        let _ = stderr_handle.map(|h| h.join());
                        return Ok(ToolResult::failure(
                            "shell_exec",
                            format!(
                                "Command timed out after {}s and was terminated",
                                DEFAULT_SHELL_TIMEOUT.as_secs()
                            ),
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(e) => {
                    kill_process_tree(&mut child);
                    let _ = stdout_handle.map(|h| h.join());
                    let _ = stderr_handle.map(|h| h.join());
                    return Ok(ToolResult::failure(
                        "shell_exec",
                        format!("Failed waiting for command: {e}"),
                    ));
                }
            }
        };

        let stdout_bytes = stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let stderr_bytes = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let stdout = String::from_utf8_lossy(&stdout_bytes);
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        let exit_code = status.code().unwrap_or(-1);

        let content =
            format!("Exit code: {exit_code}\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}");

        if status.success() {
            Ok(ToolResult::success("shell_exec", content))
        } else {
            Ok(ToolResult::failure("shell_exec", content))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shell_rejects_empty_and_nul() {
        let tool = ShellExecTool;
        let r1 = tool
            .execute(&serde_json::json!({"command": "   "}))
            .unwrap();
        assert!(!r1.success);
        let r2 = tool
            .execute(&serde_json::json!({"command": "echo hi\0id"}))
            .unwrap();
        assert!(!r2.success);
    }

    #[test]
    fn test_shell_rejects_invalid_cwd() {
        let tool = ShellExecTool;
        let r = tool
            .execute(
                &serde_json::json!({"command": "echo ok", "cwd": "/nonexistent_fenrir_dir_12345"}),
            )
            .unwrap();
        assert!(!r.success);
    }
}
