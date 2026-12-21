# FENRIR — Freefall computer-use integration

## Reference

This work is based on the publicly released Freefall v0.3.0 design and Windows client documentation (MIT). Upstream: https://github.com/walidboulanouar/freefall/tree/v0.3.0. The upstream license is retained at `THIRD_PARTY_LICENSES/FREEFALL-MIT.txt`.

## Design adopted

- **Dry-run first:** planning must not dispatch operating-system input.
- **Background mode:** app-scoped operation only; no silent fallback to the entire desktop.
- **Drive mode:** separately disabled until the user opts in.
- **Guide mode:** explanation/visual guidance only; the policy layer blocks input actions.
- **Per-action approval:** close, delete, send, submit, purchase, run-command and download actions require explicit approval.
- **Emergency stop:** a stop request blocks subsequent actions.
- **Typed action policy:** action kinds and decisions are structured values, not free-form shell strings.

## Implemented in this package

1. Product-facing name migration from MORTEX to FENRIR across the first-party desktop source, Tauri product identity, deep-link scheme, crate name, chat wake-word/prompt labels and documentation. Upstream `third_party/` sources and their license/attribution records are not rewritten.
2. Rust policy controller in `rust/crates/fenrir-runtime/src/fenrir_agent.rs`. It implements modes, explicit Drive opt-in, app-scope checks, Guide blocking, destructive-action approval, task stop state and unit tests.
3. Tauri commands expose policy state, mode selection, Drive opt-in, action evaluation and emergency stop.
4. Dashboard panel exposes the mode and permission controls plus a read-only Freefall v0.3.0 screen-observation bridge.
5. Shared FENRIR personality prompt now carries the Android personality across Chat and Agent use: cheerful, warm, witty, natural, detailed when useful, with Normal/Jarvis/Ultron/Dark Fenrir/Tactical profile overlays and serious-topic tone adjustment. Voice mode uses the same personality principles.
6. Added a persistent task-session lifecycle to the policy controller and UI: start with a goal, pause, resume, and emergency stop. A session has no built-in short turn-count cutoff; it remains active until stopped or a blocker occurs. Paused sessions reject action evaluations.
7. Fenrir accent palette is shifted to a dark crimson/red identity.

## Not yet ported — do not treat as implemented

Important distinction: the persistent task-session controls are lifecycle/state management and may use read-only Freefall MCP observation. They do not yet execute arbitrary desktop work. The vendored Freefall v0.3.0 executable is discovered at `third_party\freefall-v0.3.0\.venv\Scripts\freefall.exe` under the FENRIR repository; explicit environment configuration remains available. Read-only observation is active-task, task-owner, EmergencyStop and hash-audit guarded. Full UI Automation, mouse/keyboard dispatch and approval-bound action execution remain pending.

The upstream v0.3.0 Windows client is still a preview; its headless Windows runner refuses Drive mode because it lacks the app consent UI. FENRIR therefore does not claim full Freefall parity or real desktop control in this integration stage.

## Required next engineering stages

1. Implement a Windows adapter crate with process identity pinned to PID + process creation time; fail closed when the target window disappears or changes owner.
2. Add Windows.Graphics.Capture with explicit pre-capture disclosure, per-app/private capture, and a visible capture indicator. Never stream frames before consent.
3. Add UI Automation with password/secure subtree exclusion and target-process verification on every read/action.
4. Implement background actions through UIA patterns; keep pointer and keyboard untouched.
5. Implement Drive only after a native consent screen, takeover detection, Esc-twice stop, and reliable release-all logic are covered by tests.
6. Connect the planner to a typed command protocol. Validate each streamed command independently; a failed or denied step cancels the rest of the batch.
7. Add a local JSONL audit trail with secret redaction and timing spans for capture, inference, dispatch, app response and verification.
8. Add fake-backend unit tests and real Windows CI/E2E tests using a fixture app.

## Verification commands

```powershell
cd frontend
npm ci
npm run build
npm test

cargo test --manifest-path rust/Cargo.toml -p fenrir-runtime
```

A successful frontend build and runtime test run are required before calling this integration stage verified. A full desktop-control claim additionally requires the Windows adapter and real Windows E2E tests above.


## Persistent task-loop integration update

The desktop panel is now connected to the Rust Ollama runtime: starting a task launches a multi-turn model loop, streams progress events, retains bounded task context, and supports pause/resume/stop. The loop remains alive while the main window is hidden in the tray. It currently requires the confirmed local Ollama provider and the selected installed model.

This does not complete Freefall's computer-use stack. The loop can reason and read the current screen through the restricted Freefall MCP observation tool, but UI Automation, mouse/keyboard dispatch and approval-bound action execution remain pending. No desktop action is represented as completed.
