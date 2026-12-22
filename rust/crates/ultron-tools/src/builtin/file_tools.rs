//! File read/write tools.

use crate::traits::BaseTool;
use once_cell::sync::Lazy;
use openjarvis_core::{ToolResult, ToolSpec, UltronError};
use openjarvis_security::file_policy::is_sensitive_file;
use serde_json::Value;
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;

const MAX_FILE_READ_BYTES: u64 = 10 * 1024 * 1024;
const MAX_FILE_WRITE_BYTES: usize = 10 * 1024 * 1024;

fn validate_path_str(path_str: &str) -> Result<(), String> {
    if path_str.trim().is_empty() || path_str.contains('\0') {
        return Err("Invalid path: must be non-empty and contain no NUL bytes".into());
    }
    Ok(())
}

static READ_SPEC: Lazy<ToolSpec> = Lazy::new(|| ToolSpec {
    name: "file_read".into(),
    description: "Read the contents of a file".into(),
    parameters: serde_json::json!({
        "type": "object",
        "properties": {
            "path": { "type": "string", "description": "File path to read" }
        },
        "required": ["path"]
    }),
    category: "filesystem".into(),
    cost_estimate: 0.0,
    latency_estimate: 0.0,
    requires_confirmation: false,
    timeout_seconds: 10.0,
    required_capabilities: vec!["file:read".into()],
    metadata: HashMap::new(),
});

static WRITE_SPEC: Lazy<ToolSpec> = Lazy::new(|| ToolSpec {
    name: "file_write".into(),
    description: "Write content to a file".into(),
    parameters: serde_json::json!({
        "type": "object",
        "properties": {
            "path": { "type": "string", "description": "File path to write" },
            "content": { "type": "string", "description": "Content to write" }
        },
        "required": ["path", "content"]
    }),
    category: "filesystem".into(),
    cost_estimate: 0.0,
    latency_estimate: 0.0,
    requires_confirmation: true,
    timeout_seconds: 10.0,
    required_capabilities: vec!["file:write".into()],
    metadata: HashMap::new(),
});

pub struct FileReadTool;

impl BaseTool for FileReadTool {
    fn tool_id(&self) -> &str {
        "file_read"
    }
    fn spec(&self) -> &ToolSpec {
        &READ_SPEC
    }
    fn execute(&self, params: &Value) -> Result<ToolResult, UltronError> {
        let path_str = params["path"].as_str().unwrap_or("");
        if let Err(msg) = validate_path_str(path_str) {
            return Ok(ToolResult::failure("file_read", msg));
        }
        let path = Path::new(path_str);

        if is_sensitive_file(path) {
            return Ok(ToolResult::failure(
                "file_read",
                format!("Access denied: '{path_str}' is a sensitive file"),
            ));
        }
        if let Ok(sym_meta) = std::fs::symlink_metadata(path) {
            if sym_meta.file_type().is_symlink() {
                return Ok(ToolResult::failure(
                    "file_read",
                    format!("Access denied: '{path_str}' is a symbolic link"),
                ));
            }
        }
        let canonical = match std::fs::canonicalize(path) {
            Ok(c) => c,
            Err(e) => {
                return Ok(ToolResult::failure(
                    "file_read",
                    format!("Error reading '{path_str}': {e}"),
                ));
            }
        };
        if is_sensitive_file(&canonical) {
            return Ok(ToolResult::failure(
                "file_read",
                format!("Access denied: '{path_str}' is a sensitive file"),
            ));
        }

        let file = match std::fs::File::open(&canonical) {
            Ok(f) => f,
            Err(e) => {
                return Ok(ToolResult::failure(
                    "file_read",
                    format!("Error reading '{path_str}': {e}"),
                ));
            }
        };
        if let Ok(meta) = file.metadata() {
            if !meta.is_file() {
                return Ok(ToolResult::failure(
                    "file_read",
                    format!("Access denied: '{path_str}' is not a regular file"),
                ));
            }
            if meta.len() > MAX_FILE_READ_BYTES {
                return Ok(ToolResult::failure(
                    "file_read",
                    format!(
                        "Access denied: '{path_str}' exceeds {MAX_FILE_READ_BYTES} bytes limit"
                    ),
                ));
            }
        }
        let mut buf = Vec::new();
        if let Err(e) = file.take(MAX_FILE_READ_BYTES).read_to_end(&mut buf) {
            return Ok(ToolResult::failure(
                "file_read",
                format!("Error reading '{path_str}': {e}"),
            ));
        }
        match String::from_utf8(buf) {
            Ok(content) => Ok(ToolResult::success("file_read", content)),
            Err(e) => Ok(ToolResult::failure(
                "file_read",
                format!("Error decoding '{path_str}' as UTF-8: {e}"),
            )),
        }
    }
}

pub struct FileWriteTool;

impl BaseTool for FileWriteTool {
    fn tool_id(&self) -> &str {
        "file_write"
    }
    fn spec(&self) -> &ToolSpec {
        &WRITE_SPEC
    }
    fn execute(&self, params: &Value) -> Result<ToolResult, UltronError> {
        let path_str = params["path"].as_str().unwrap_or("");
        let content = params["content"].as_str().unwrap_or("");
        if let Err(msg) = validate_path_str(path_str) {
            return Ok(ToolResult::failure("file_write", msg));
        }
        if content.len() > MAX_FILE_WRITE_BYTES {
            return Ok(ToolResult::failure(
                "file_write",
                format!("Content exceeds {MAX_FILE_WRITE_BYTES} bytes write limit"),
            ));
        }
        let path = Path::new(path_str);

        if is_sensitive_file(path) {
            return Ok(ToolResult::failure(
                "file_write",
                format!("Access denied: '{path_str}' is a sensitive file"),
            ));
        }
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Ok(ToolResult::failure(
                "file_write",
                "Access denied: parent directory traversal ('..') is not permitted",
            ));
        }
        if let Ok(sym_meta) = std::fs::symlink_metadata(path) {
            if sym_meta.file_type().is_symlink() {
                return Ok(ToolResult::failure(
                    "file_write",
                    format!("Access denied: '{path_str}' is a symbolic link"),
                ));
            }
            if let Ok(canonical) = std::fs::canonicalize(path) {
                if is_sensitive_file(&canonical) {
                    return Ok(ToolResult::failure(
                        "file_write",
                        format!("Access denied: '{path_str}' is a sensitive file"),
                    ));
                }
            }
        }

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                if let Ok(sym_parent) = std::fs::symlink_metadata(parent) {
                    if sym_parent.file_type().is_symlink() {
                        return Ok(ToolResult::failure(
                            "file_write",
                            "Access denied: parent directory is a symbolic link",
                        ));
                    }
                }
                if !parent.exists() {
                    if let Err(e) = std::fs::create_dir_all(parent) {
                        return Ok(ToolResult::failure(
                            "file_write",
                            format!("Error creating directory: {e}"),
                        ));
                    }
                }
                let canonical_parent = match std::fs::canonicalize(parent) {
                    Ok(c) => c,
                    Err(e) => {
                        return Ok(ToolResult::failure(
                            "file_write",
                            format!("Error resolving parent directory: {e}"),
                        ));
                    }
                };
                if let Some(file_name) = path.file_name() {
                    if is_sensitive_file(&canonical_parent.join(file_name)) {
                        return Ok(ToolResult::failure(
                            "file_write",
                            format!("Access denied: '{path_str}' is a sensitive file"),
                        ));
                    }
                }
            }
        }

        use std::io::Write;
        let write_result = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .and_then(|mut f| f.write_all(content.as_bytes()));
        match write_result {
            Ok(()) => Ok(ToolResult::success(
                "file_write",
                format!("Written {} bytes to {}", content.len(), path_str),
            )),
            Err(e) => Ok(ToolResult::failure(
                "file_write",
                format!("Error writing '{path_str}': {e}"),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_file_read_sensitive_blocked() {
        let tool = FileReadTool;
        let result = tool.execute(&serde_json::json!({"path": ".env"})).unwrap();
        assert!(!result.success);
        assert!(result.content.contains("sensitive"));
    }

    #[test]
    fn test_file_write_sensitive_blocked() {
        let tool = FileWriteTool;
        let result = tool
            .execute(&serde_json::json!({"path": "id_rsa", "content": "secret"}))
            .unwrap();
        assert!(!result.success);
    }

    #[test]
    fn test_file_rejects_empty_and_nul_path() {
        assert!(validate_path_str("").is_err());
        assert!(validate_path_str("foo\0bar").is_err());
        assert!(validate_path_str("README.md").is_ok());
    }
}
