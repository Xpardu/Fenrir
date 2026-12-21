# FENRIR

**FENRIR is a Windows-first local AI desktop assistant foundation** built on a Tauri 2 + React + TypeScript shell and a Rust runtime. The project keeps its OpenUltron/NOVA upstream attribution while moving the product identity and native runtime to FENRIR.

## Current capabilities

- Local Ollama chat with streaming and cancellation through Rust.
- Local SQLite conversation persistence and model discovery.
- Dark crimson FENRIR identity and dashboard controls.
- Freefall-inspired computer-use policy modes: Dry-run, Background, Drive opt-in and Guide.
- App-scope enforcement for Background, Guide-mode input blocking, explicit approvals for sensitive action classes, and emergency stop state.

**Important:** the Freefall policy controller and the read-only Freefall v0.3.0 MCP observation bridge are integrated. Windows UI Automation, real mouse/keyboard dispatch, approval-bound action execution and a full task planner are not yet complete. This ZIP is an integration build, not a finished autonomous desktop-control release. See [FENRIR-FREEFALL-INTEGRATION.md](FENRIR-FREEFALL-INTEGRATION.md).

## Architecture

- **Desktop/UI:** Tauri 2 + React + TypeScript.
- **Native chat:** `rust/crates/fenrir-runtime` connects to local Ollama over HTTP streaming.
- **Memory:** completed turns are stored in SQLite under Tauri application data.
- **Computer-use policy:** `fenrir_agent` provides typed mode/action policy and is exposed through Tauri commands. It does not execute OS input.
- **Legacy compatibility:** the existing OpenUltron host backend remains for features not yet migrated; this is not a Python-free build.

## FENRIR persistent agent session

The desktop agent panel now starts a real multi-turn task loop against the explicitly selected local Ollama model. It streams model progress into the UI and supports pause, resume, and emergency stop while the Tauri app remains running (including when its main window is hidden to the system tray). The loop keeps a bounded rolling conversation history and retries transient provider errors.

This is persistent model-driven planning/reasoning with read-only Freefall v0.3.0 screen observation. **It is not yet full computer-use execution.** The UI Automation, mouse/keyboard adapter and approval-bound tool-execution planner are not complete. The policy controller deliberately reports `executable_here = false`; the app must not claim that it clicked, typed, or changed files. The continuous loop currently requires confirmed local Ollama and the selected model to be installed.

## Development

Requirements: Windows 10/11, Rust toolchain from `rust/rust-toolchain.toml`, Node.js 22.22+ and npm 11.19+, plus Ollama for local inference. Existing host-backend features may also require Python/uv dependencies.

```powershell
cd frontend
npm ci
npm run tauri dev
```

Run checks:

```powershell
cd frontend
npm run build
npm test
cd ..
cargo test --manifest-path rust/Cargo.toml -p fenrir-runtime
```

## Upstream and licenses

- OpenUltron host project: original `LICENSE`, `NOTICE` and attribution retained.
- NOVA feature reference: original license and README retained in `third_party/nova-ai/`.
- Freefall v0.3.0: MIT license notice retained in `THIRD_PARTY_LICENSES/FREEFALL-MIT.txt`. This stage ports selected design concepts; it does not vendor or claim ownership of Freefall's implementation.
