//! Restricted STDIO client for the pinned Freefall MCP server.
//!
//! The process is started with the fixed `freefall mcp` command, never through
//! a shell. Only read-only Freefall tools can be forwarded until FENRIR has a
//! per-action approval receipt and a bound WindowIdentity/plan fingerprint.

use crate::mcp_bridge::{McpBridge, McpRequest};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::watch;

const FREEFALL_VERSION: &str = "0.3.0";
const PROTOCOL_VERSION: &str = "2025-11-25";
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_VERSION_BYTES: usize = 512;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
const READ_ONLY_TOOLS: [&str; 3] = ["freefall_observe", "freefall_task_status", "freefall_tasks"];
const FREEFALL_TOOLS: [&str; 9] = [
    "freefall_observe",
    "freefall_run_task",
    "freefall_task_status",
    "freefall_tasks",
    "freefall_act",
    "freefall_point",
    "freefall_decide",
    "freefall_stop",
    "freefall_set_mode",
];

#[derive(Debug, Clone)]
pub struct FreefallMcpConfig {
    executable: PathBuf,
}

impl FreefallMcpConfig {
    pub fn new(executable: impl AsRef<Path>) -> Result<Self, String> {
        let executable = executable.as_ref();
        if !executable.is_absolute() {
            return Err("Freefall executable must be an absolute path".into());
        }
        let executable = executable
            .canonicalize()
            .map_err(|_| "Freefall executable path is unavailable".to_string())?;
        if !executable.is_file() {
            return Err("Freefall executable must be a file".into());
        }
        Ok(Self { executable })
    }
}

pub struct FreefallMcpProcess {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    stderr_drain: tokio::task::JoinHandle<()>,
    next_id: u64,
    tools: HashSet<String>,
    request_timeout: Duration,
    terminated: bool,
}

impl FreefallMcpProcess {
    /// Starts only Freefall 0.3.0's STDIO MCP server. HTTP is intentionally
    /// not launched or used as a fallback.
    pub async fn connect(config: FreefallMcpConfig) -> Result<Self, String> {
        verify_version(&config.executable).await?;

        let mut command = Command::new(&config.executable);
        command.arg("mcp");
        apply_child_environment(&mut command)?;
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        Self::spawn_stdio(command).await
    }

    async fn spawn_stdio(command: Command) -> Result<Self, String> {
        Self::spawn_stdio_with_timeout(command, REQUEST_TIMEOUT).await
    }

    async fn spawn_stdio_with_timeout(
        mut command: Command,
        request_timeout: Duration,
    ) -> Result<Self, String> {
        let mut child = command
            .spawn()
            .map_err(|_| "Could not start the Freefall MCP process".to_string())?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "Freefall MCP stdin was not available".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "Freefall MCP stdout was not available".to_string())?;
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| "Freefall MCP stderr was not available".to_string())?;
        let stderr_drain = tokio::spawn(async move {
            let mut sink = tokio::io::sink();
            let _ = tokio::io::copy(&mut stderr, &mut sink).await;
        });

        let mut process = Self {
            child,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
            stderr_drain,
            next_id: 1,
            tools: HashSet::new(),
            request_timeout,
            terminated: false,
        };
        let initialized = tokio::time::timeout(STARTUP_TIMEOUT, async {
            process.initialize().await?;
            process.load_and_validate_tools().await
        })
        .await;

        match initialized {
            Ok(Ok(())) => Ok(process),
            Ok(Err(error)) => {
                process.terminate().await;
                Err(error)
            }
            Err(_) => {
                process.terminate().await;
                Err("Freefall MCP initialization timed out".into())
            }
        }
    }

    pub fn tool_names(&self) -> Vec<String> {
        let mut names: Vec<_> = self.tools.iter().cloned().collect();
        names.sort();
        names
    }

    /// Forwards an allow-listed, read-only request only after FENRIR policy,
    /// active-task binding, and hash-chain audit authorization succeed.
    pub async fn call(
        &mut self,
        bridge: &McpBridge,
        request: McpRequest,
        mut cancellation: watch::Receiver<bool>,
    ) -> Result<Value, String> {
        if !READ_ONLY_TOOLS.contains(&request.tool.as_str()) {
            return Err("This Freefall tool requires an approval and window-bound execution path that is not available".into());
        }
        if !bridge.has_hash_audit() {
            return Err("Live Freefall calls require the hash-chain audit logger".into());
        }
        if *cancellation.borrow() {
            self.terminate().await;
            return Err("Freefall MCP request was cancelled".into());
        }

        let authorization = bridge.handle(request.clone());
        if !authorization.accepted {
            return Err(format!(
                "FENRIR blocked the Freefall request: {}",
                authorization.decision
            ));
        }

        let call_result = self
            .call_tool(bridge, &request.tool, &request.arguments, &mut cancellation)
            .await;
        bridge.audit_execution_result(&request, call_result.is_ok())?;
        call_result
    }

    pub async fn shutdown(&mut self) -> Result<(), String> {
        if self.terminated {
            self.stderr_drain.abort();
            return Ok(());
        }
        self.stdin.take();
        match tokio::time::timeout(SHUTDOWN_TIMEOUT, self.child.wait()).await {
            Ok(Ok(_)) => {
                self.terminated = true;
                self.stderr_drain.abort();
                Ok(())
            }
            Ok(Err(_)) => {
                self.stderr_drain.abort();
                Err("Could not wait for the Freefall MCP process to exit".into())
            }
            Err(_) => {
                let _ = self.child.kill().await;
                let _ = self.child.wait().await;
                self.terminated = true;
                self.stderr_drain.abort();
                Err("Freefall MCP process did not stop in time and was terminated".into())
            }
        }
    }

    async fn initialize(&mut self) -> Result<(), String> {
        let response = self
            .rpc(
                "initialize",
                json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "FENRIR", "version": env!("CARGO_PKG_VERSION")}
                }),
            )
            .await?;
        let version = response
            .get("protocolVersion")
            .and_then(Value::as_str)
            .ok_or_else(|| "Freefall MCP did not negotiate a protocol version".to_string())?;
        if !matches!(
            version,
            "2024-11-05" | "2025-03-26" | "2025-06-18" | "2025-11-25"
        ) {
            return Err("Freefall MCP negotiated an unsupported protocol version".into());
        }
        if response
            .get("serverInfo")
            .and_then(|info| info.get("name"))
            .and_then(Value::as_str)
            != Some("freefall")
        {
            return Err("MCP server identity is not Freefall".into());
        }
        self.notify("notifications/initialized", json!({})).await
    }

    async fn load_and_validate_tools(&mut self) -> Result<(), String> {
        let response = self.rpc("tools/list", json!({})).await?;
        let announced = response
            .get("tools")
            .and_then(Value::as_array)
            .ok_or_else(|| "Freefall tools/list response is malformed".to_string())?;
        let mut names = HashSet::new();
        for tool in announced {
            let name = tool
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| "Freefall announced a tool without a name".to_string())?;
            if !FREEFALL_TOOLS.contains(&name) || !names.insert(name.to_string()) {
                return Err("Freefall announced an unknown or duplicate MCP tool".into());
            }
            validate_tool_schema(name, tool.get("inputSchema").unwrap_or(&Value::Null))?;
        }
        if names.len() != FREEFALL_TOOLS.len()
            || FREEFALL_TOOLS.iter().any(|name| !names.contains(*name))
        {
            return Err("Freefall MCP tool set does not match the pinned 0.3.0 protocol".into());
        }
        self.tools = names;
        Ok(())
    }

    async fn call_tool(
        &mut self,
        bridge: &McpBridge,
        name: &str,
        arguments: &Value,
        cancellation: &mut watch::Receiver<bool>,
    ) -> Result<Value, String> {
        if !self.tools.contains(name) || !READ_ONLY_TOOLS.contains(&name) {
            return Err("Freefall MCP tool is not available through this bridge".into());
        }
        let id = self.allocate_id()?;
        let request = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments}
        });
        let response = self
            .exchange_cancellable(id, request, cancellation, bridge)
            .await?;
        if response.get("isError").and_then(Value::as_bool) == Some(true) {
            return Err("Freefall MCP reported a tool error".into());
        }
        Ok(response)
    }

    async fn rpc(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.allocate_id()?;
        let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let result = tokio::time::timeout(self.request_timeout, self.exchange(id, request)).await;
        match result {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(error)) => {
                self.terminate().await;
                Err(error)
            }
            Err(_) => {
                self.terminate().await;
                Err("Freefall MCP request timed out".into())
            }
        }
    }

    async fn notify(&mut self, method: &str, params: Value) -> Result<(), String> {
        let request = json!({"jsonrpc": "2.0", "method": method, "params": params});
        let mut bytes =
            serde_json::to_vec(&request).map_err(|_| "Could not encode MCP notification")?;
        bytes.push(b'\n');
        let Some(stdin) = self.stdin.as_mut() else {
            return Err("Freefall MCP stdin is closed".into());
        };
        stdin
            .write_all(&bytes)
            .await
            .map_err(|_| "Could not write MCP notification".to_string())?;
        stdin
            .flush()
            .await
            .map_err(|_| "Could not flush MCP notification".to_string())
    }

    async fn exchange_cancellable(
        &mut self,
        id: u64,
        request: Value,
        cancellation: &mut watch::Receiver<bool>,
        bridge: &McpBridge,
    ) -> Result<Value, String> {
        if *cancellation.borrow() || bridge.is_emergency_stopped() {
            self.terminate().await;
            return Err("Freefall MCP request was cancelled or emergency-stopped".into());
        }
        let timeout = tokio::time::sleep(self.request_timeout);
        tokio::pin!(timeout);
        let result = {
            let exchange = self.exchange(id, request);
            tokio::pin!(exchange);
            loop {
                tokio::select! {
                    response = &mut exchange => break response,
                    _ = &mut timeout => break Err("Freefall MCP request timed out".into()),
                    changed = cancellation.changed() => {
                        if changed.is_err() || *cancellation.borrow() {
                            break Err("Freefall MCP request was cancelled".into());
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {
                        if bridge.is_emergency_stopped() {
                            break Err("Freefall MCP request was emergency-stopped".into());
                        }
                    }
                }
            }
        };
        if result.is_err() {
            self.terminate().await;
        }
        result
    }

    async fn exchange(&mut self, id: u64, request: Value) -> Result<Value, String> {
        let mut bytes =
            serde_json::to_vec(&request).map_err(|_| "Could not encode MCP request".to_string())?;
        if bytes.len() + 1 > MAX_FRAME_BYTES {
            return Err("MCP request exceeds the frame size limit".into());
        }
        bytes.push(b'\n');

        let Some(stdin) = self.stdin.as_mut() else {
            return Err("Freefall MCP process has stopped".into());
        };
        stdin
            .write_all(&bytes)
            .await
            .map_err(|_| "Could not write to Freefall MCP stdin".to_string())?;
        stdin
            .flush()
            .await
            .map_err(|_| "Could not flush Freefall MCP stdin".to_string())?;

        let response = read_json_line(&mut self.stdout).await?;
        if response.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
            || response.get("id") != Some(&json!(id))
        {
            return Err("Freefall MCP returned an unexpected JSON-RPC response".into());
        }
        if response.get("error").is_some() {
            return Err("Freefall MCP returned a JSON-RPC error".into());
        }
        response
            .get("result")
            .cloned()
            .ok_or_else(|| "Freefall MCP response did not contain a result".into())
    }

    fn allocate_id(&mut self) -> Result<u64, String> {
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| "MCP request id space exhausted".to_string())?;
        Ok(id)
    }

    async fn terminate(&mut self) {
        if self.terminated {
            return;
        }
        self.stdin.take();
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
        self.terminated = true;
        self.stderr_drain.abort();
    }
}

fn validate_tool_schema(name: &str, schema: &Value) -> Result<(), String> {
    let properties = schema
        .get("properties")
        .and_then(Value::as_object)
        .ok_or_else(|| "Freefall tool input schema is malformed".to_string())?;
    if schema.get("type").and_then(Value::as_str) != Some("object") {
        return Err("Freefall tool input schema must be an object".into());
    }

    let (expected, required): (&[(&str, &str)], &[&str]) = match name {
        "freefall_observe" | "freefall_tasks" | "freefall_stop" => (&[], &[]),
        "freefall_task_status" => (&[("id", "integer")], &["id"]),
        "freefall_run_task" => (
            &[
                ("text", "string"),
                ("mode", "string"),
                ("provider", "string"),
                ("decider", "string"),
            ],
            &["text"],
        ),
        "freefall_act" => (&[("lines", "array")], &["lines"]),
        "freefall_point" => (&[("instruction", "string")], &["instruction"]),
        "freefall_decide" => (&[("questions", "array")], &["questions"]),
        "freefall_set_mode" => (&[("mode", "string")], &["mode"]),
        _ => return Err("Unknown Freefall MCP tool".into()),
    };

    let expected_names: HashSet<_> = expected.iter().map(|(key, _)| *key).collect();
    if properties.len() != expected.len()
        || properties
            .keys()
            .any(|key| !expected_names.contains(key.as_str()))
    {
        return Err("Freefall tool arguments do not match the pinned schema".into());
    }
    for (property, expected_type) in expected {
        if !schema_contains_type(&properties[*property], expected_type) {
            return Err("Freefall tool argument type does not match the pinned schema".into());
        }
    }

    let actual_required: HashSet<_> = schema
        .get("required")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let expected_required: HashSet<_> = required.iter().copied().collect();
    if actual_required != expected_required {
        return Err("Freefall tool required arguments do not match the pinned schema".into());
    }

    if name == "freefall_act"
        && !schema_contains_type(
            properties["lines"].get("items").unwrap_or(&Value::Null),
            "string",
        )
    {
        return Err("Freefall act lines must be strings".into());
    }
    if matches!(name, "freefall_run_task" | "freefall_set_mode")
        && !schema_contains_enum(
            properties["mode"]
                .get("anyOf")
                .and_then(Value::as_array)
                .and_then(|variants| variants.first())
                .unwrap_or(&properties["mode"]),
            &["dry-run", "background", "drive", "guide"],
        )
    {
        return Err("Freefall mode values do not match the pinned schema".into());
    }
    if name == "freefall_decide" {
        let item = properties["questions"]
            .get("items")
            .ok_or_else(|| "Freefall decision question schema is missing".to_string())?;
        if !schema_contains_type(item, "object") {
            return Err("Freefall decision questions must be objects".into());
        }
        let fields = item
            .get("properties")
            .and_then(Value::as_object)
            .ok_or_else(|| "Freefall decision question fields are malformed".to_string())?;
        let expected_fields = ["name", "kind", "instructions", "options", "levels"];
        if fields.len() != expected_fields.len()
            || expected_fields
                .iter()
                .any(|field| !fields.contains_key(*field))
        {
            return Err("Freefall decision question fields do not match the pinned schema".into());
        }
        for (field, expected_type) in [
            ("name", "string"),
            ("kind", "string"),
            ("instructions", "string"),
            ("options", "array"),
            ("levels", "integer"),
        ] {
            if !schema_contains_type(&fields[field], expected_type) {
                return Err(
                    "Freefall decision question field type does not match the pinned schema".into(),
                );
            }
        }
        if !schema_contains_enum(&fields["kind"], &["predicate", "choice", "score"]) {
            return Err("Freefall decision kinds do not match the pinned schema".into());
        }
        let question_required: HashSet<_> = item
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if question_required != HashSet::from(["name", "kind", "instructions"]) {
            return Err("Freefall decision required fields do not match the pinned schema".into());
        }
    }
    Ok(())
}

fn schema_contains_enum(schema: &Value, expected: &[&str]) -> bool {
    if let Some(values) = schema.get("enum").and_then(Value::as_array) {
        let values: HashSet<_> = values.iter().filter_map(Value::as_str).collect();
        let expected: HashSet<_> = expected.iter().copied().collect();
        if values == expected {
            return true;
        }
    }
    ["anyOf", "oneOf", "allOf"]
        .iter()
        .filter_map(|key| schema.get(*key).and_then(Value::as_array))
        .flatten()
        .any(|variant| schema_contains_enum(variant, expected))
}

fn schema_contains_type(schema: &Value, expected: &str) -> bool {
    match schema.get("type") {
        Some(Value::String(kind)) if kind == expected => return true,
        Some(Value::Array(kinds)) if kinds.iter().any(|kind| kind.as_str() == Some(expected)) => {
            return true
        }
        _ => {}
    }
    ["anyOf", "oneOf", "allOf"]
        .iter()
        .filter_map(|key| schema.get(*key).and_then(Value::as_array))
        .flatten()
        .any(|variant| schema_contains_type(variant, expected))
}

async fn read_json_line<R: AsyncRead + Unpin>(reader: &mut BufReader<R>) -> Result<Value, String> {
    let mut line = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|_| "Could not read Freefall MCP stdout".to_string())?;
        if available.is_empty() {
            return Err("Freefall MCP process exited before responding".into());
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let take = newline.unwrap_or(available.len());
        if line.len().saturating_add(take) > MAX_FRAME_BYTES {
            return Err("Freefall MCP response exceeds the frame size limit".into());
        }
        line.extend_from_slice(&available[..take]);
        reader.consume(take + usize::from(newline.is_some()));
        if newline.is_some() {
            break;
        }
    }
    serde_json::from_slice(&line).map_err(|_| "Freefall MCP returned invalid JSON".into())
}

async fn verify_version(executable: &Path) -> Result<(), String> {
    let mut command = Command::new(executable);
    command.arg("--version");
    apply_child_environment(&mut command)?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = command
        .spawn()
        .map_err(|_| "Could not verify the Freefall executable".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Freefall version output was unavailable".to_string())?;
    let check = async {
        let mut output = Vec::new();
        stdout
            .take((MAX_VERSION_BYTES + 1) as u64)
            .read_to_end(&mut output)
            .await
            .map_err(|_| "Could not read the Freefall version".to_string())?;
        let status = child
            .wait()
            .await
            .map_err(|_| "Could not wait for the Freefall version check".to_string())?;
        if !status.success() || validate_version_output(&output).is_err() {
            return Err("Freefall executable must report the pinned version 0.3.0".into());
        }
        Ok(())
    };
    match tokio::time::timeout(STARTUP_TIMEOUT, check).await {
        Ok(result) => result,
        Err(_) => {
            let _ = child.kill().await;
            Err("Freefall version check timed out".into())
        }
    }
}

fn validate_version_output(output: &[u8]) -> Result<(), String> {
    if output.len() > MAX_VERSION_BYTES
        || String::from_utf8_lossy(output).trim() != format!("freefall {FREEFALL_VERSION}")
    {
        return Err("Freefall executable version does not match the pinned release".into());
    }
    Ok(())
}

fn apply_child_environment(command: &mut Command) -> Result<(), String> {
    command.env_clear();
    for key in [
        "PATH",
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "SYSTEMROOT",
        "TEMP",
        "TMP",
    ] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    if let Some(port) = std::env::var_os("FREEFALL_PORT") {
        let port = port
            .to_str()
            .filter(|value| {
                !value.is_empty()
                    && value.bytes().all(|byte| byte.is_ascii_digit())
                    && value.parse::<u16>().is_ok_and(|port| port != 0)
            })
            .ok_or_else(|| "FREEFALL_PORT must be a valid TCP port".to_string())?;
        command.env("FREEFALL_PORT", port);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fenrir_agent::{AgentMode, FenrirAgentController};
    use crate::mcp_bridge::{FenrirUserRole, McpPrincipal};
    use serde_json::json;

    fn fixture_tool(name: &str, properties: Value, required: &[&str]) -> Value {
        json!({
            "name": name,
            "inputSchema": {
                "type": "object",
                "properties": properties,
                "required": required
            }
        })
    }

    fn fixture_tools() -> Vec<Value> {
        vec![
            fixture_tool("freefall_observe", json!({}), &[]),
            fixture_tool(
                "freefall_run_task",
                json!({
                    "text": {"type": "string"},
                    "mode": {"anyOf": [{"type": "string", "enum": ["dry-run", "background", "drive", "guide"]}, {"type": "null"}]},
                    "provider": {"anyOf": [{"type": "string"}, {"type": "null"}]},
                    "decider": {"anyOf": [{"type": "string"}, {"type": "null"}]}
                }),
                &["text"],
            ),
            fixture_tool(
                "freefall_task_status",
                json!({"id": {"type": "integer"}}),
                &["id"],
            ),
            fixture_tool("freefall_tasks", json!({}), &[]),
            fixture_tool(
                "freefall_act",
                json!({"lines": {"type": "array", "items": {"type": "string"}}}),
                &["lines"],
            ),
            fixture_tool(
                "freefall_point",
                json!({"instruction": {"type": "string"}}),
                &["instruction"],
            ),
            fixture_tool(
                "freefall_decide",
                json!({"questions": {
                    "type": "array",
                    "items": {"type": "object", "properties": {
                        "name": {"type": "string"},
                        "kind": {"type": "string", "enum": ["predicate", "choice", "score"]},
                        "instructions": {"type": "string"},
                        "options": {"anyOf": [{"type": "array"}, {"type": "null"}]},
                        "levels": {"anyOf": [{"type": "integer"}, {"type": "null"}]}
                    }, "required": ["name", "kind", "instructions"]}
                }}),
                &["questions"],
            ),
            fixture_tool("freefall_stop", json!({}), &[]),
            fixture_tool(
                "freefall_set_mode",
                json!({"mode": {"type": "string", "enum": ["dry-run", "background", "drive", "guide"]}}),
                &["mode"],
            ),
        ]
    }

    fn fixture_command(mode: &str) -> Command {
        #[cfg(windows)]
        let python = "python";
        #[cfg(not(windows))]
        let python = "python3";
        let mut command = Command::new(python);
        command
            .arg("-u")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/freefall_mcp_stdio.py"
            ))
            .arg(mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command
    }

    #[tokio::test]
    async fn process_initializes_lists_tools_and_calls_through_bridge() {
        let mut process = FreefallMcpProcess::spawn_stdio(fixture_command("normal"))
            .await
            .expect("Python MCP fixture should start");
        assert_eq!(process.tool_names().len(), FREEFALL_TOOLS.len());

        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("fenrir-mcp-process-{unique}.sqlite3"));
        let controller = FenrirAgentController::new();
        controller.set_mode(AgentMode::Background).unwrap();
        controller
            .begin_task_for_goal("Inspect Freefall status".into(), "task-process-1".into())
            .unwrap();
        let bridge = McpBridge::new_with_hash_audit(controller, &path).unwrap();
        let request = McpRequest {
            idempotency_key: Some("process-call-1".into()),
            task_id: Some("task-process-1".into()),
            principal: McpPrincipal {
                user_id: "process-test-user".into(),
                role: FenrirUserRole::TrustedUser,
            },
            tool: "freefall_tasks".into(),
            arguments: json!({}),
        };
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let result = process
            .call(&bridge, request.clone(), cancel_rx)
            .await
            .unwrap();
        assert_eq!(result["content"][0]["text"], "fixture result");
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        assert!(process.call(&bridge, request, cancel_rx).await.is_err());
        assert!(bridge
            .audit_records()
            .iter()
            .all(|record| !serde_json::to_string(record)
                .unwrap()
                .contains("fixture result")));
        process.shutdown().await.unwrap();
        drop(bridge);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn unsafe_tool_is_rejected_before_it_reaches_the_child() {
        let mut process = FreefallMcpProcess::spawn_stdio(fixture_command("normal"))
            .await
            .expect("Python MCP fixture should start");
        let controller = FenrirAgentController::new();
        controller.set_mode(AgentMode::Background).unwrap();
        controller.begin_task("unsafe-task".into()).unwrap();
        let path =
            std::env::temp_dir().join(format!("fenrir-mcp-deny-{}.sqlite3", std::process::id()));
        let bridge = McpBridge::new_with_hash_audit(controller, &path).unwrap();
        let request = McpRequest {
            idempotency_key: None,
            task_id: Some("unsafe-task".into()),
            principal: McpPrincipal {
                user_id: "process-test-user".into(),
                role: FenrirUserRole::TrustedUser,
            },
            tool: "freefall_act".into(),
            arguments: json!({"lines": ["click 1 1"]}),
        };
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        assert!(process.call(&bridge, request, cancel_rx).await.is_err());
        assert!(!process.child.try_wait().unwrap().is_some());
        process.shutdown().await.unwrap();
        drop(bridge);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn malformed_response_terminates_the_process() {
        let result = FreefallMcpProcess::spawn_stdio(fixture_command("malformed")).await;
        assert!(result.is_err());
    }

    #[test]
    fn unsupported_tool_schema_is_rejected() {
        let mut tool = fixture_tools().remove(0);
        tool["inputSchema"]["properties"] = json!({"unknown": {"type": "string"}});
        assert!(validate_tool_schema("freefall_observe", &tool["inputSchema"]).is_err());
    }

    #[test]
    fn mode_schema_must_match_freefall_enum() {
        let mut tool = fixture_tools().remove(1);
        tool["inputSchema"]["properties"]["mode"]["anyOf"][0]["enum"] = json!(["dry-run", "drive"]);
        assert!(validate_tool_schema("freefall_run_task", &tool["inputSchema"]).is_err());
    }

    #[test]
    fn freefall_release_version_is_checked_exactly() {
        assert!(validate_version_output(b"freefall 0.3.0\n").is_ok());
        assert!(validate_version_output(b"freefall 0.3.1\n").is_err());
    }

    #[tokio::test]
    async fn cancellation_kills_the_child_instead_of_restarting_it() {
        let mut process = FreefallMcpProcess::spawn_stdio(fixture_command("hang"))
            .await
            .expect("Python MCP fixture should start");
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        cancel_tx.send(true).unwrap();
        let controller = FenrirAgentController::new();
        controller.set_mode(AgentMode::Background).unwrap();
        controller.begin_task("cancel-task".into()).unwrap();
        let path =
            std::env::temp_dir().join(format!("fenrir-mcp-cancel-{}.sqlite3", std::process::id()));
        let bridge = McpBridge::new_with_hash_audit(controller, &path).unwrap();
        let result = process
            .exchange_cancellable(
                100,
                json!({"jsonrpc":"2.0","id":100,"method":"tools/call","params":{}}),
                &mut cancel_rx,
                &bridge,
            )
            .await;
        assert!(result.is_err());
        assert!(process.child.try_wait().unwrap().is_some());
        drop(bridge);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn emergency_stop_terminates_an_in_flight_tool_request() {
        let mut process = FreefallMcpProcess::spawn_stdio(fixture_command("hang"))
            .await
            .expect("Python MCP fixture should start");
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("fenrir-mcp-stop-{unique}.sqlite3"));
        let controller = FenrirAgentController::new();
        controller.set_mode(AgentMode::Background).unwrap();
        controller
            .begin_task_for_goal("Read Freefall task list".into(), "stop-task".into())
            .unwrap();
        let bridge = McpBridge::new_with_hash_audit(controller, &path).unwrap();
        let request = McpRequest {
            idempotency_key: None,
            task_id: Some("stop-task".into()),
            principal: McpPrincipal {
                user_id: "process-test-user".into(),
                role: FenrirUserRole::TrustedUser,
            },
            tool: "freefall_tasks".into(),
            arguments: json!({}),
        };
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let (result, ()) = tokio::join!(process.call(&bridge, request, cancel_rx), async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            bridge.emergency_stop();
        });
        assert!(result.is_err());
        assert!(process.child.try_wait().unwrap().is_some());
        drop(bridge);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn timed_out_request_terminates_the_process() {
        let mut process = FreefallMcpProcess::spawn_stdio_with_timeout(
            fixture_command("hang"),
            Duration::from_millis(100),
        )
        .await
        .expect("Python MCP fixture should start");
        let bridge = McpBridge::new(FenrirAgentController::new());
        let (_cancel_tx, mut cancel_rx) = watch::channel(false);
        let result = process
            .exchange_cancellable(
                100,
                json!({"jsonrpc":"2.0","id":100,"method":"tools/call","params":{}}),
                &mut cancel_rx,
                &bridge,
            )
            .await;
        assert_eq!(result.unwrap_err(), "Freefall MCP request timed out");
        assert!(process.child.try_wait().unwrap().is_some());
    }

    #[tokio::test]
    async fn crashed_process_fails_without_restarting() {
        let mut process = FreefallMcpProcess::spawn_stdio(fixture_command("crash"))
            .await
            .expect("Python MCP fixture should start");
        let bridge = McpBridge::new(FenrirAgentController::new());
        let (_cancel_tx, mut cancel_rx) = watch::channel(false);
        let result = process
            .exchange_cancellable(
                100,
                json!({"jsonrpc":"2.0","id":100,"method":"tools/call","params":{}}),
                &mut cancel_rx,
                &bridge,
            )
            .await;
        assert!(result.is_err());
        assert!(process.child.try_wait().unwrap().is_some());
    }
}
