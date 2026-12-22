//! Git tools — status, diff, log.

use crate::traits::BaseTool;
use once_cell::sync::Lazy;
use openjarvis_core::{ToolResult, ToolSpec, UltronError};
use serde_json::Value;
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MAX_GIT_OUTPUT_BYTES: usize = 128 * 1024;
const MAX_GIT_LOG_COUNT: i64 = 500;
const GIT_TIMEOUT: Duration = Duration::from_secs(10);

fn read_capped_git<R: Read>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = reader.by_ref().take(max_bytes as u64).read_to_end(&mut buf);
    buf
}

fn run_git(args: &[&str], cwd: Option<&str>) -> Result<String, String> {
    let mut cmd = Command::new("git");
    cmd.args(args);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(dir) = cwd {
        if dir.trim().is_empty() || dir.contains('\0') {
            return Err(format!("Invalid repository directory: '{dir}'"));
        }
        let dir_path = Path::new(dir);
        if let Ok(meta) = std::fs::symlink_metadata(dir_path) {
            if meta.file_type().is_symlink() {
                return Err(format!("Invalid repository directory (symlink): '{dir}'"));
            }
        }
        let canonical = std::fs::canonicalize(dir_path)
            .map_err(|_| format!("Invalid repository directory: '{dir}'"))?;
        if !canonical.is_dir() {
            return Err(format!("Invalid repository directory: '{dir}'"));
        }
        cmd.current_dir(canonical);
    }

    let mut child = cmd.spawn().map_err(|e| format!("Failed to run git: {e}"))?;

    let stdout_handle = child
        .stdout
        .take()
        .map(|r| std::thread::spawn(move || read_capped_git(r, MAX_GIT_OUTPUT_BYTES)));
    let stderr_handle = child
        .stderr
        .take()
        .map(|r| std::thread::spawn(move || read_capped_git(r, MAX_GIT_OUTPUT_BYTES)));

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start.elapsed() >= GIT_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.map(|h| h.join());
                    let _ = stderr_handle.map(|h| h.join());
                    return Err(format!(
                        "git command timed out after {}s",
                        GIT_TIMEOUT.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.map(|h| h.join());
                let _ = stderr_handle.map(|h| h.join());
                return Err(format!("Failed waiting for git: {e}"));
            }
        }
    };

    let stdout_bytes = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    if status.success() {
        Ok(String::from_utf8_lossy(&stdout_bytes).to_string())
    } else {
        Err(String::from_utf8_lossy(&stderr_bytes).to_string())
    }
}

macro_rules! git_tool {
    ($struct_name:ident, $tool_id:expr, $desc:expr, $git_cmd:expr) => {
        static $struct_name: Lazy<ToolSpec> = Lazy::new(|| ToolSpec {
            name: $tool_id.into(),
            description: $desc.into(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "cwd": { "type": "string", "description": "Repository directory (optional)" }
                }
            }),
            category: "git".into(),
            cost_estimate: 0.0,
            latency_estimate: 0.0,
            requires_confirmation: false,
            timeout_seconds: 10.0,
            required_capabilities: vec!["file:read".into()],
            metadata: HashMap::new(),
        });
    };
}

git_tool!(GIT_STATUS_SPEC, "git_status", "Show git status", "status");
git_tool!(GIT_DIFF_SPEC, "git_diff", "Show git diff", "diff");
git_tool!(GIT_LOG_SPEC, "git_log", "Show git log", "log");

pub struct GitStatusTool;
impl BaseTool for GitStatusTool {
    fn tool_id(&self) -> &str {
        "git_status"
    }
    fn spec(&self) -> &ToolSpec {
        &GIT_STATUS_SPEC
    }
    fn execute(&self, params: &Value) -> Result<ToolResult, UltronError> {
        let cwd = params["cwd"].as_str();
        match run_git(&["status", "--short"], cwd) {
            Ok(output) => Ok(ToolResult::success("git_status", output)),
            Err(e) => Ok(ToolResult::failure("git_status", e)),
        }
    }
}

pub struct GitDiffTool;
impl BaseTool for GitDiffTool {
    fn tool_id(&self) -> &str {
        "git_diff"
    }
    fn spec(&self) -> &ToolSpec {
        &GIT_DIFF_SPEC
    }
    fn execute(&self, params: &Value) -> Result<ToolResult, UltronError> {
        let cwd = params["cwd"].as_str();
        match run_git(&["diff", "--no-ext-diff", "--no-textconv"], cwd) {
            Ok(output) => Ok(ToolResult::success("git_diff", output)),
            Err(e) => Ok(ToolResult::failure("git_diff", e)),
        }
    }
}

pub struct GitLogTool;
impl BaseTool for GitLogTool {
    fn tool_id(&self) -> &str {
        "git_log"
    }
    fn spec(&self) -> &ToolSpec {
        &GIT_LOG_SPEC
    }
    fn execute(&self, params: &Value) -> Result<ToolResult, UltronError> {
        let cwd = params["cwd"].as_str();
        let n = params["n"]
            .as_i64()
            .unwrap_or(10)
            .clamp(1, MAX_GIT_LOG_COUNT);
        match run_git(&["log", "--oneline", &format!("-{n}")], cwd) {
            Ok(output) => Ok(ToolResult::success("git_log", output)),
            Err(e) => Ok(ToolResult::failure("git_log", e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_git_log_clamps_count_and_rejects_bad_cwd() {
        let err = run_git(&["status"], Some("/nonexistent_fenrir_repo_12345")).unwrap_err();
        assert!(err.contains("Invalid repository directory"));
        let clamped_neg = (-5_i64).clamp(1, MAX_GIT_LOG_COUNT);
        let clamped_big = (999_999_i64).clamp(1, MAX_GIT_LOG_COUNT);
        assert_eq!(clamped_neg, 1);
        assert_eq!(clamped_big, MAX_GIT_LOG_COUNT);
    }
}
