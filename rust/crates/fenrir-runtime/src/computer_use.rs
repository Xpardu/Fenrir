//! FENRIR Windows computer-use adapter core.
//!
//! This module is platform-neutral. It validates and fingerprints commands
//! before a platform backend receives anything. It deliberately contains no
//! operating-system input or screen-capture implementation.

#[cfg(windows)]
pub mod windows_adapter;

use crate::fenrir_agent::{ActionKind, ActionRequest, AgentMode, FenrirAgentController};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowIdentity {
    pub hwnd: Option<u64>,
    pub pid: Option<u32>,
    pub process_creation_time: Option<u64>,
    pub app_id: Option<String>,
    pub session_id: Option<String>,
    pub title: Option<String>,
}

impl WindowIdentity {
    pub fn is_complete(&self) -> bool {
        self.hwnd.is_some()
            && self.pid.is_some()
            && self.process_creation_time.is_some()
            && self
                .app_id
                .as_deref()
                .is_some_and(|value| !value.trim().is_empty())
    }

    pub fn fingerprint(&self) -> String {
        fn update_lp(hasher: &mut Sha256, bytes: &[u8]) {
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        }
        let mut hasher = Sha256::new();
        hasher.update(b"FENRIR_WIN_ID_V2");
        update_lp(&mut hasher, &self.hwnd.unwrap_or_default().to_le_bytes());
        update_lp(&mut hasher, &self.pid.unwrap_or_default().to_le_bytes());
        update_lp(
            &mut hasher,
            &self.process_creation_time.unwrap_or_default().to_le_bytes(),
        );
        update_lp(
            &mut hasher,
            self.app_id.as_deref().unwrap_or_default().as_bytes(),
        );
        update_lp(
            &mut hasher,
            self.session_id.as_deref().unwrap_or_default().as_bytes(),
        );
        update_lp(
            &mut hasher,
            self.title.as_deref().unwrap_or_default().as_bytes(),
        );
        hex_sha256(&hasher.finalize())
    }
}

pub type ComputerUseMode = AgentMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhysicalPresence {
    Verified,
    NotVerified,
}

impl Default for PhysicalPresence {
    fn default() -> Self {
        Self::NotVerified
    }
}

/// Physical-owner presence is supplied only by a later face/voice presence
/// service. A Windows SID or active-session name is intentionally not proof.
#[derive(Debug, Clone, Default)]
pub struct OwnerPresenceGuard {
    presence: PhysicalPresence,
}

impl OwnerPresenceGuard {
    pub fn not_verified() -> Self {
        Self {
            presence: PhysicalPresence::NotVerified,
        }
    }

    pub fn verified() -> Self {
        Self {
            presence: PhysicalPresence::Verified,
        }
    }

    pub fn allows(&self) -> bool {
        self.presence == PhysicalPresence::Verified
    }
}

#[derive(Debug)]
pub struct EmergencyStop {
    stopped: AtomicBool,
    pending_cancelled: AtomicU64,
    tx: tokio::sync::watch::Sender<bool>,
}

impl EmergencyStop {
    pub fn new() -> Self {
        let (tx, _rx) = tokio::sync::watch::channel(false);
        Self {
            stopped: AtomicBool::new(false),
            pending_cancelled: AtomicU64::new(0),
            tx,
        }
    }

    pub fn trigger(&self, pending_count: u64) {
        self.pending_cancelled
            .fetch_add(pending_count, Ordering::SeqCst);
        self.stopped.store(true, Ordering::SeqCst);
        let _ = self.tx.send(true);
    }

    pub fn reset(&self) {
        self.stopped.store(false, Ordering::SeqCst);
        let _ = self.tx.send(false);
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    pub fn pending_cancelled(&self) -> u64 {
        self.pending_cancelled.load(Ordering::SeqCst)
    }

    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<bool> {
        self.tx.subscribe()
    }
}

impl Default for EmergencyStop {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FreefallCommand {
    MoveMouse {
        x: i32,
        y: i32,
    },
    Click {
        x: i32,
        y: i32,
        button: String,
    },
    DoubleClick {
        x: i32,
        y: i32,
    },
    RightClick {
        x: i32,
        y: i32,
    },
    Drag {
        from_x: i32,
        from_y: i32,
        to_x: i32,
        to_y: i32,
    },
    Scroll {
        x: i32,
        y: i32,
        delta: i32,
    },
    TypeText {
        text: String,
    },
    PressKey {
        keys: String,
    },
    HoldMouse {
        button: String,
    },
    ReleaseMouse {
        button: String,
    },
    HoldKey {
        key: String,
    },
    ReleaseKey {
        key: String,
    },
    Wait {
        milliseconds: u32,
    },
    InspectRegion {
        x: i32,
        y: i32,
        width: u32,
        height: u32,
    },
    OpenTarget {
        target: String,
    },
    FindElement {
        instruction: String,
    },
    GuideMark {
        x: i32,
        y: i32,
        label: String,
    },
    TaskStatus,
}

impl FreefallCommand {
    pub fn action_kind(&self) -> ActionKind {
        match self {
            Self::MoveMouse { .. }
            | Self::Click { .. }
            | Self::DoubleClick { .. }
            | Self::RightClick { .. }
            | Self::Drag { .. }
            | Self::Scroll { .. }
            | Self::HoldMouse { .. }
            | Self::ReleaseMouse { .. }
            | Self::HoldKey { .. }
            | Self::ReleaseKey { .. } => ActionKind::Click,
            Self::TypeText { .. } => ActionKind::TypeText,
            Self::PressKey { .. } => ActionKind::PressKey,
            Self::Wait { .. }
            | Self::InspectRegion { .. }
            | Self::FindElement { .. }
            | Self::TaskStatus => ActionKind::Observe,
            Self::OpenTarget { .. } => ActionKind::RunCommand,
            Self::GuideMark { .. } => ActionKind::Observe,
        }
    }

    pub fn target_description(&self) -> String {
        match self {
            Self::MoveMouse { x, y } => format!("move mouse to {x},{y}"),
            Self::Click { x, y, button } => format!("{button} click at {x},{y}"),
            Self::DoubleClick { x, y } => format!("double click at {x},{y}"),
            Self::RightClick { x, y } => format!("right click at {x},{y}"),
            Self::Drag {
                from_x,
                from_y,
                to_x,
                to_y,
            } => format!("drag {from_x},{from_y} to {to_x},{to_y}"),
            Self::Scroll { x, y, delta } => format!("scroll {delta} at {x},{y}"),
            Self::TypeText { text } => format!("type {} characters", text.chars().count()),
            Self::PressKey { keys } => format!("press key combination {keys}"),
            Self::HoldMouse { button } => format!("hold {button} mouse button"),
            Self::ReleaseMouse { button } => format!("release {button} mouse button"),
            Self::HoldKey { key } => format!("hold key {key}"),
            Self::ReleaseKey { key } => format!("release key {key}"),
            Self::Wait { milliseconds } => format!("wait {milliseconds} ms"),
            Self::InspectRegion {
                x,
                y,
                width,
                height,
            } => format!("inspect region {x},{y} {width}x{height}"),
            Self::OpenTarget { target } => format!("open target {target}"),
            Self::FindElement { instruction } => format!("find element: {instruction}"),
            Self::GuideMark { x, y, label } => format!("guide mark {x},{y}: {label}"),
            Self::TaskStatus => String::from("query task status"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PlanFingerprint {
    pub sha256: String,
}

impl PlanFingerprint {
    pub fn from_plan(task_id: &str, window: &WindowIdentity, plan: &str) -> Result<Self, String> {
        if task_id.is_empty() || task_id.len() > 128 {
            return Err("Invalid task id".into());
        }
        if plan.is_empty() || plan.len() > 1_000_000 {
            return Err("Plan is empty or too large".into());
        }
        let mut hasher = Sha256::new();
        hasher.update(task_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(window.fingerprint().as_bytes());
        hasher.update(b"\0");
        hasher.update(plan.as_bytes());
        Ok(Self {
            sha256: hex_sha256(&hasher.finalize()),
        })
    }

    /// Computes a canonical action fingerprint bound to user, task, tool,
    /// WindowIdentity, and canonicalized arguments digest.
    pub fn from_canonical_action(
        user_id: &str,
        task_id: &str,
        tool: &str,
        window: &WindowIdentity,
        canonical_args_sha256: &str,
    ) -> Result<Self, String> {
        if user_id.trim().is_empty() || user_id.len() > 128 {
            return Err("Invalid user id for plan fingerprint".into());
        }
        if task_id.trim().is_empty() || task_id.len() > 128 {
            return Err("Invalid task id for plan fingerprint".into());
        }
        if tool.trim().is_empty() || tool.len() > 128 {
            return Err("Invalid tool name for plan fingerprint".into());
        }
        if !window.is_complete() {
            return Err("WindowIdentity must be complete for plan fingerprint".into());
        }
        fn update_lp(hasher: &mut Sha256, bytes: &[u8]) {
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        }
        let mut hasher = Sha256::new();
        hasher.update(b"FENRIR_PLAN_FP_V2");
        update_lp(&mut hasher, user_id.as_bytes());
        update_lp(&mut hasher, task_id.as_bytes());
        update_lp(&mut hasher, tool.as_bytes());
        update_lp(&mut hasher, window.fingerprint().as_bytes());
        update_lp(&mut hasher, canonical_args_sha256.as_bytes());
        Ok(Self {
            sha256: hex_sha256(&hasher.finalize()),
        })
    }

    pub fn matches(&self, task_id: &str, window: &WindowIdentity, plan: &str) -> bool {
        Self::from_plan(task_id, window, plan)
            .map(|current| {
                crate::approval_receipt::constant_time_eq(
                    current.sha256.as_bytes(),
                    self.sha256.as_bytes(),
                )
            })
            .unwrap_or(false)
    }

    pub fn matches_canonical_action(
        &self,
        user_id: &str,
        task_id: &str,
        tool: &str,
        window: &WindowIdentity,
        canonical_args_sha256: &str,
    ) -> bool {
        Self::from_canonical_action(user_id, task_id, tool, window, canonical_args_sha256)
            .map(|current| {
                crate::approval_receipt::constant_time_eq(
                    current.sha256.as_bytes(),
                    self.sha256.as_bytes(),
                )
            })
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FrameIdentity {
    pub sequence: u64,
    pub timestamp_ms: u64,
    pub width: u32,
    pub height: u32,
    pub window: Option<WindowIdentity>,
    pub dpi_x: u32,
    pub dpi_y: u32,
    pub monitor_x: i32,
    pub monitor_y: i32,
    pub private_mode: bool,
    pub capture_backend: CaptureBackend,
    pub capture_status: CaptureStatus,
    pub capture_session_id: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureBackend {
    #[default]
    None,
    Wgc,
    PrintWindow,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureStatus {
    #[default]
    Failed,
    Capturing,
    Stopped,
}

impl FrameIdentity {
    pub fn validate(
        &self,
        pinned_window: &WindowIdentity,
        now_ms: u64,
        max_age_ms: u64,
    ) -> Result<(), String> {
        if now_ms.saturating_sub(self.timestamp_ms) > max_age_ms {
            return Err("Frame is stale".into());
        }
        if self.width == 0 || self.height == 0 {
            return Err("Frame dimensions are invalid".into());
        }
        if self.dpi_x == 0 || self.dpi_y == 0 {
            return Err("Frame DPI is invalid".into());
        }
        match &self.window {
            Some(window) if window == pinned_window => Ok(()),
            Some(_) => Err("Frame belongs to a different window".into()),
            None => Err("Frame has no pinned window identity".into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authorization {
    Allowed,
    PreviewOnly,
    NeedsApproval,
    Blocked(String),
}

#[derive(Debug, Clone)]
pub struct AuthorizationContext {
    pub task_id: String,
    pub app_scope: Option<String>,
    pub window: WindowIdentity,
    pub frame: FrameIdentity,
    pub now_ms: u64,
    pub plan_fingerprint: PlanFingerprint,
    pub plan_text: String,
    pub approved: bool,
    pub owner_presence: OwnerPresenceGuard,
    pub private_mode: bool,
}

fn hex_sha256(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

pub(crate) fn secure_text(text: &str) -> bool {
    let lower = text.to_lowercase();
    let forbidden = [
        "password",
        "passwort",
        "credential",
        "pin ",
        "security code",
        "verification code",
        "cvv",
        "secret key",
    ];
    !forbidden.iter().any(|needle| lower.contains(needle))
}

pub fn authorize_input(
    controller: &FenrirAgentController,
    emergency: &EmergencyStop,
    context: &AuthorizationContext,
    command: &FreefallCommand,
) -> Authorization {
    if emergency.is_stopped() {
        return Authorization::Blocked("Emergency stop is active".into());
    }
    let snapshot = match controller.snapshot() {
        Ok(snapshot) => snapshot,
        Err(error) => return Authorization::Blocked(error),
    };
    if snapshot.stop_requested || !snapshot.running {
        return Authorization::Blocked("No active task or task was stopped".into());
    }
    if snapshot.paused {
        return Authorization::Blocked("Task is paused".into());
    }
    if !context.window.is_complete() {
        return Authorization::Blocked("Window identity is incomplete; fail closed".into());
    }
    if context
        .plan_fingerprint
        .matches(&context.task_id, &context.window, &context.plan_text)
        == false
    {
        return Authorization::Blocked("Plan fingerprint or target changed".into());
    }
    if let Err(reason) = context.frame.validate(&context.window, context.now_ms, 500) {
        return Authorization::Blocked(reason);
    }
    if context.frame.capture_status != CaptureStatus::Capturing {
        return Authorization::Blocked("Capture frame is stopped or failed".into());
    }
    if context.frame.capture_backend == CaptureBackend::None {
        return Authorization::Blocked("Capture backend is unspecified".into());
    }

    match snapshot.mode {
        AgentMode::Guide => {
            if matches!(command, FreefallCommand::GuideMark { .. }) {
                let request = ActionRequest {
                    kind: ActionKind::Observe,
                    target: command.target_description(),
                    app_scope: context.app_scope.clone(),
                    rationale: Some("Guide-only visual marker".into()),
                };
                return match controller.evaluate_action(&request, false) {
                    Ok(decision)
                        if matches!(
                            decision.decision,
                            crate::fenrir_agent::DecisionKind::Blocked
                        ) =>
                    {
                        Authorization::Blocked(decision.reason)
                    }
                    Ok(_) => Authorization::PreviewOnly,
                    Err(error) => Authorization::Blocked(error),
                };
            }
            return Authorization::Blocked("Guide mode never sends input".into());
        }
        AgentMode::DryRun => return Authorization::PreviewOnly,
        AgentMode::Background => {
            if context.app_scope.as_deref().unwrap_or("").trim().is_empty() {
                return Authorization::Blocked("Background mode requires app scope".into());
            }
            if context.private_mode
                && context.window.app_id.as_deref() != context.app_scope.as_deref()
            {
                return Authorization::Blocked("Private mode target mismatch".into());
            }
        }
        AgentMode::Drive => {
            if !snapshot.drive_enabled {
                return Authorization::Blocked("Drive mode is not enabled".into());
            }
            if !context.owner_presence.allows() {
                return Authorization::Blocked(
                    "Drive mode requires verified owner presence".into(),
                );
            }
        }
    }

    if matches!(command, FreefallCommand::TypeText { text } if !secure_text(text)) {
        return Authorization::Blocked("Sensitive or credential-like text is prohibited".into());
    }
    if matches!(command, FreefallCommand::OpenTarget { target } if !secure_text(target)) {
        return Authorization::Blocked("Untrusted open-target text is prohibited".into());
    }

    let request = ActionRequest {
        kind: command.action_kind(),
        target: command.target_description(),
        app_scope: context.app_scope.clone(),
        rationale: Some(format!(
            "Freefall command under FENRIR task {}",
            context.task_id
        )),
    };
    match controller.evaluate_action(&request, context.approved) {
        Ok(decision) => match decision.decision {
            crate::fenrir_agent::DecisionKind::Allowed => Authorization::Allowed,
            crate::fenrir_agent::DecisionKind::PreviewOnly => Authorization::PreviewOnly,
            crate::fenrir_agent::DecisionKind::NeedsApproval => Authorization::NeedsApproval,
            crate::fenrir_agent::DecisionKind::Blocked => Authorization::Blocked(decision.reason),
        },
        Err(error) => Authorization::Blocked(error),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum BackendResult {
    Executed { command: String },
    Preview { command: String },
    Rejected { reason: String },
}

pub trait ComputerUseBackend: Send + Sync {
    fn dispatch(&mut self, command: &FreefallCommand) -> Result<BackendResult, String>;
    fn release_all(&mut self) -> Result<(), String>;
}

#[derive(Debug, Default)]
pub struct MockComputerUseBackend {
    pub dispatched: Vec<FreefallCommand>,
    pub released: bool,
}

impl ComputerUseBackend for MockComputerUseBackend {
    fn dispatch(&mut self, command: &FreefallCommand) -> Result<BackendResult, String> {
        self.dispatched.push(command.clone());
        Ok(BackendResult::Executed {
            command: command.target_description(),
        })
    }

    fn release_all(&mut self) -> Result<(), String> {
        self.released = true;
        self.dispatched.clear();
        Ok(())
    }
}

pub fn execute_authorized(
    controller: &FenrirAgentController,
    emergency: &EmergencyStop,
    context: &AuthorizationContext,
    command: &FreefallCommand,
    backend: &mut dyn ComputerUseBackend,
) -> Result<BackendResult, String> {
    match authorize_input(&controller, &emergency, context, command) {
        Authorization::Allowed => backend.dispatch(command).map_err(|error| error),
        Authorization::PreviewOnly => Ok(BackendResult::Preview {
            command: command.target_description(),
        }),
        Authorization::NeedsApproval => Ok(BackendResult::Rejected {
            reason: "User approval is required".into(),
        }),
        Authorization::Blocked(reason) => Ok(BackendResult::Rejected { reason }),
    }
}

pub fn parse_freefall_command(line: &str) -> Result<FreefallCommand, String> {
    let line = line.trim();
    if line.is_empty() || line.len() > 4096 {
        return Err("Invalid Freefall command length".into());
    }

    let mut parts = line.split_whitespace();
    let op = parts.next().unwrap_or_default();
    match op {
        "wait" => {
            let ms = parts
                .next()
                .ok_or("wait requires milliseconds")?
                .parse::<u32>()
                .map_err(|_| "wait milliseconds must be numeric")?;
            if ms > 300_000 {
                return Err("wait exceeds 5 minute limit".into());
            }
            Ok(FreefallCommand::Wait { milliseconds: ms })
        }
        "click" => {
            let x = parts
                .next()
                .ok_or("click requires x")?
                .parse::<i32>()
                .map_err(|_| "invalid x")?;
            let y = parts
                .next()
                .ok_or("click requires y")?
                .parse::<i32>()
                .map_err(|_| "invalid y")?;
            Ok(FreefallCommand::Click {
                x,
                y,
                button: "left".into(),
            })
        }
        "double_click" => {
            let x = parts
                .next()
                .ok_or("double_click requires x")?
                .parse::<i32>()
                .map_err(|_| "invalid x")?;
            let y = parts
                .next()
                .ok_or("double_click requires y")?
                .parse::<i32>()
                .map_err(|_| "invalid y")?;
            Ok(FreefallCommand::DoubleClick { x, y })
        }
        "right_click" => {
            let x = parts
                .next()
                .ok_or("right_click requires x")?
                .parse::<i32>()
                .map_err(|_| "invalid x")?;
            let y = parts
                .next()
                .ok_or("right_click requires y")?
                .parse::<i32>()
                .map_err(|_| "invalid y")?;
            Ok(FreefallCommand::RightClick { x, y })
        }
        "type" => {
            let rest = line.strip_prefix("type").unwrap_or("").trim();
            let text = rest
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(rest)
                .trim();
            if text.is_empty() || text.chars().count() > 1000 {
                return Err("text must contain 1–1000 characters".into());
            }
            Ok(FreefallCommand::TypeText {
                text: text.to_string(),
            })
        }
        "press" => {
            let keys = line.strip_prefix("press").unwrap_or("").trim();
            if keys.is_empty() || keys.len() > 128 {
                return Err("press requires a 1–128 character key combination".into());
            }
            Ok(FreefallCommand::PressKey {
                keys: keys.to_string(),
            })
        }
        "task_status" => Ok(FreefallCommand::TaskStatus),
        _ => Err(format!("Unsupported Freefall command: {op}")),
    }
}

pub fn is_blocked_windows_key_combo(keys: &str) -> bool {
    let tokens: std::collections::BTreeSet<String> = keys
        .split(['+', ' ', '_'])
        .map(|part| part.trim().to_ascii_lowercase())
        .filter(|part| !part.is_empty())
        .map(|part| match part.as_str() {
            "control" | "lcontrol" | "rcontrol" | "lctrl" | "rctrl" => "ctrl".to_string(),
            "windows" | "super" | "meta" | "lwin" | "rwin" => "win".to_string(),
            "menu" | "lalt" | "ralt" => "alt".to_string(),
            "del" => "delete".to_string(),
            "escape" => "esc".to_string(),
            _ => part,
        })
        .collect();

    if tokens.is_empty() {
        let compact = keys
            .trim()
            .to_ascii_lowercase()
            .replace([' ', '_', '+'], "");
        return matches!(
            compact.as_str(),
            "ctrlaltdelete"
                | "winl"
                | "winr"
                | "altf4"
                | "ctrlshiftesc"
                | "winx"
                | "winu"
                | "ctrlshiftdelete"
        );
    }

    let blocked_sets: &[&[&str]] = &[
        &["ctrl", "alt", "delete"],
        &["win", "l"],
        &["win", "r"],
        &["alt", "f4"],
        &["ctrl", "shift", "esc"],
        &["win", "x"],
        &["win", "u"],
        &["ctrl", "shift", "delete"],
    ];

    blocked_sets
        .iter()
        .any(|combo| combo.len() == tokens.len() && combo.iter().all(|k| tokens.contains(*k)))
}

#[derive(Debug, Clone, Default)]
pub struct HeldSyntheticInput {
    pub keys: Vec<String>,
    pub mouse_buttons: Vec<String>,
}

impl HeldSyntheticInput {
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.mouse_buttons.is_empty()
    }

    pub fn hold_key(&mut self, key: impl Into<String>) {
        let key = key.into();
        if !self.keys.iter().any(|held| held == &key) {
            self.keys.push(key);
        }
    }

    pub fn hold_mouse(&mut self, button: impl Into<String>) {
        let button = button.into();
        if !self.mouse_buttons.iter().any(|held| held == &button) {
            self.mouse_buttons.push(button);
        }
    }

    pub fn release_all(&mut self) {
        self.keys.clear();
        self.mouse_buttons.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(mode: AgentMode, approved: bool) -> (FenrirAgentController, AuthorizationContext) {
        let controller = FenrirAgentController::new();
        if mode == AgentMode::Drive {
            controller.set_drive_enabled(true).unwrap();
        }
        controller.set_mode(mode).unwrap();
        let task_id = "task-1".to_string();
        controller
            .begin_task_for_goal("test".into(), task_id.clone())
            .unwrap();
        let window = WindowIdentity {
            hwnd: Some(42),
            pid: Some(100),
            process_creation_time: Some(500),
            app_id: Some("notepad".into()),
            session_id: Some("session-1".into()),
            title: Some("Notepad".into()),
        };
        let plan = "click 100 100";
        let fingerprint = PlanFingerprint::from_plan(&task_id, &window, plan).unwrap();
        let context = AuthorizationContext {
            task_id,
            app_scope: Some("notepad".into()),
            window: window.clone(),
            frame: FrameIdentity {
                sequence: 7,
                timestamp_ms: 1000,
                width: 1920,
                height: 1080,
                window: Some(window),
                dpi_x: 96,
                dpi_y: 96,
                monitor_x: 0,
                monitor_y: 0,
                private_mode: true,
                capture_backend: CaptureBackend::PrintWindow,
                capture_status: CaptureStatus::Capturing,
                capture_session_id: "test-session".into(),
            },
            now_ms: 1001,
            plan_fingerprint: fingerprint,
            plan_text: plan.into(),
            approved,
            owner_presence: OwnerPresenceGuard::verified(),
            private_mode: true,
        };
        (controller, context)
    }

    #[test]
    fn dry_run_never_dispatches() {
        let (controller, context) = context(AgentMode::DryRun, false);
        let emergency = EmergencyStop::new();
        assert_eq!(
            authorize_input(
                &controller,
                &emergency,
                &context,
                &FreefallCommand::Click {
                    x: 100,
                    y: 100,
                    button: "left".into()
                }
            ),
            Authorization::PreviewOnly
        );
    }

    #[test]
    fn guide_blocks_click() {
        let (controller, context) = context(AgentMode::Guide, true);
        let emergency = EmergencyStop::new();
        assert!(matches!(
            authorize_input(
                &controller,
                &emergency,
                &context,
                &FreefallCommand::Click {
                    x: 100,
                    y: 100,
                    button: "left".into()
                }
            ),
            Authorization::Blocked(_)
        ));
    }

    #[test]
    fn emergency_stop_cancels_pending_commands() {
        let (controller, context) = context(AgentMode::Background, true);
        let emergency = EmergencyStop::new();
        emergency.trigger(3);
        assert!(matches!(
            authorize_input(
                &controller,
                &emergency,
                &context,
                &FreefallCommand::Click {
                    x: 100,
                    y: 100,
                    button: "left".into()
                }
            ),
            Authorization::Blocked(_)
        ));
        assert_eq!(emergency.pending_cancelled(), 3);
    }

    #[test]
    fn stale_frame_is_rejected() {
        let (controller, mut context) = context(AgentMode::Background, true);
        context.frame.window.as_mut().unwrap().hwnd = Some(99);
        let emergency = EmergencyStop::new();
        assert!(matches!(
            authorize_input(
                &controller,
                &emergency,
                &context,
                &FreefallCommand::Click {
                    x: 100,
                    y: 100,
                    button: "left".into()
                }
            ),
            Authorization::Blocked(_)
        ));
    }

    #[test]
    fn stale_timestamp_is_rejected() {
        let (controller, mut context) = context(AgentMode::Background, true);
        context.now_ms = context.frame.timestamp_ms + 501;
        let emergency = EmergencyStop::new();
        assert!(matches!(
            authorize_input(
                &controller,
                &emergency,
                &context,
                &FreefallCommand::Click {
                    x: 100,
                    y: 100,
                    button: "left".into()
                }
            ),
            Authorization::Blocked(_)
        ));
    }

    #[test]
    fn process_identity_changes_are_rejected() {
        let (controller, mut context) = context(AgentMode::Background, true);
        context.window.process_creation_time = Some(501);
        context.frame.window.as_mut().unwrap().process_creation_time = Some(501);
        context.frame.window.as_mut().unwrap().pid = Some(101);
        let emergency = EmergencyStop::new();
        assert_eq!(context.window.pid, Some(100));
        assert!(matches!(
            authorize_input(
                &controller,
                &emergency,
                &context,
                &FreefallCommand::TaskStatus
            ),
            Authorization::Blocked(_)
        ));
    }

    #[test]
    fn destructive_windows_key_combos_are_blocked() {
        assert!(is_blocked_windows_key_combo("Ctrl+Alt+Delete"));
        assert!(is_blocked_windows_key_combo("Win + L"));
        assert!(is_blocked_windows_key_combo("ALT F4"));
        assert!(!is_blocked_windows_key_combo("Ctrl+C"));
    }

    #[test]
    fn capture_frame_metadata_is_fail_closed() {
        let (controller, mut context) = context(AgentMode::Background, true);
        context.frame.capture_backend = CaptureBackend::Wgc;
        context.frame.capture_status = CaptureStatus::Capturing;
        context.frame.capture_session_id = "wgc-session-1".into();
        let emergency = EmergencyStop::new();
        assert!(matches!(
            authorize_input(
                &controller,
                &emergency,
                &context,
                &FreefallCommand::TaskStatus
            ),
            Authorization::Allowed
        ));
        context.frame.capture_status = CaptureStatus::Failed;
        assert!(matches!(
            authorize_input(
                &controller,
                &emergency,
                &context,
                &FreefallCommand::TaskStatus
            ),
            Authorization::Blocked(_)
        ));
    }

    #[test]
    fn private_mode_rejects_app_scope_mismatch() {
        let (controller, mut context) = context(AgentMode::Background, true);
        context.app_scope = Some("other-app".into());
        context.private_mode = true;
        let emergency = EmergencyStop::new();
        assert!(matches!(
            authorize_input(
                &controller,
                &emergency,
                &context,
                &FreefallCommand::TaskStatus
            ),
            Authorization::Blocked(_)
        ));
    }

    #[test]
    fn held_synthetic_input_tracks_only_agent_inputs() {
        let mut held = HeldSyntheticInput::default();
        held.hold_key("Ctrl");
        held.hold_mouse("left");
        assert_eq!(held.keys.len(), 1);
        assert_eq!(held.mouse_buttons.len(), 1);
        held.release_all();
        assert!(held.is_empty());
    }

    #[test]
    fn password_text_is_rejected() {
        let (controller, context) = context(AgentMode::Drive, true);
        let emergency = EmergencyStop::new();
        assert!(matches!(
            authorize_input(
                &controller,
                &emergency,
                &context,
                &FreefallCommand::TypeText {
                    text: "password=secret".into()
                }
            ),
            Authorization::Blocked(_)
        ));
    }

    #[test]
    fn mock_backend_only_records_commands() {
        let mut backend = MockComputerUseBackend::default();
        assert!(backend.dispatch(&FreefallCommand::TaskStatus).is_ok());
        assert_eq!(backend.dispatched.len(), 1);
        backend.release_all().unwrap();
        assert!(backend.released);
        assert!(backend.dispatched.is_empty());
    }

    #[test]
    fn parser_rejects_unknown_and_accepts_single_line() {
        assert!(parse_freefall_command("rm -rf /").is_err());
        assert!(matches!(
            parse_freefall_command("click 10 20"),
            Ok(FreefallCommand::Click { .. })
        ));
    }
}
