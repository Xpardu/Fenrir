# FENRIR — Rust-first integration status

## Product architecture

FENRIR keeps the OpenUltron React/WebGL2 interface and Tauri desktop shell as its host. The native desktop chat path is implemented in Rust in `rust/crates/fenrir-runtime` and is registered directly as Tauri commands in `frontend/src-tauri/src/lib.rs`.

The design deliberately avoids starting a second NOVA server. The Rust runtime talks directly to the selected local Ollama instance over HTTP streaming, emits token deltas through Tauri events, and stores completed chat turns in a local SQLite database under Tauri's application-data directory.

## Rust-native path in this build

- Ollama health and model discovery use `reqwest` from the Rust runtime.
- Chat generation uses Ollama's `/api/chat` streaming endpoint; user-visible token deltas are emitted over the Tauri event bus.
- Thinking-only/internal fields are not forwarded to the UI.
- Chat cancellation is wired from the frontend `AbortSignal` to a Rust `watch` cancellation channel.
- Completed user/assistant turn pairs are stored transactionally in SQLite with WAL enabled.
- Request counts, model identifiers, conversation identifiers, stream-line size, and response size are bounded.
- A conservative command-risk classifier is exposed for review. It does **not** execute commands and never marks a command executable.

The native route is enabled only after the user explicitly selects and confirms local Ollama in the existing inference setup. A custom inference endpoint is not silently redirected to local Ollama.

## NOVA feature-port status

This package is a real Rust-first foundation, not a claim that every NOVA Python feature has already been ported.

| NOVA area | FENRIR status |
|---|---|
| Local Ollama provider, streaming and cancellation | Implemented in `fenrir-runtime` |
| Conversation persistence | Implemented in Rust SQLite; currently writes completed turns |
| Provider/model discovery | Local Ollama path implemented; cloud-provider parity is not yet wired into the native path |
| Agent planner and multi-step orchestrator | Not yet ported to the FENRIR runtime |
| Tool router and tool execution | Not exposed through native chat yet |
| Command approval receipts and execution audit chain | Not yet ported into the native command path; native path does not execute commands |
| Workspace-scoped file tools | Not yet ported into the native runtime |
| MCP client/manager | Existing OpenUltron Rust MCP crate is present; not yet connected to the FENRIR runtime |
| Skills catalogue and signature verification | Existing OpenUltron Rust skills crate is present; NOVA Markdown skills are not yet wired into it |
| RSS, automation and desktop-control tools | Not yet ported to Rust-native runtime |
| CPU/GPU telemetry | Existing host telemetry remains; the new runtime does not fabricate hardware readings |

OpenUltron already contains Rust crates for inference engines, agents, tools, security, telemetry, MCP and skills. These are retained as the intended native implementation base. They require feature-by-feature wiring, permission tests and end-to-end validation before their NOVA equivalents can be considered migrated.

The legacy host server remains part of desktop startup and remains available for existing screens and features not yet ported. Therefore this release does not claim that Python has been completely removed or that the Python service can be omitted. The normal chat token stream can use the native Rust route when local Ollama has been confirmed and is healthy, avoiding the Python API as the per-token chat transport.

## Security boundaries

- No arbitrary shell/file operation is started by `fenrir-runtime`.
- Risk assessment is advisory classification, not an authorization decision.
- Every assessment requires approval and has `executable = false`.
- Unknown or compound commands remain non-executable.
- The native chat endpoint accepts only `user` and `assistant` history roles; the system prompt is supplied by the Rust runtime.
- Do not enable the existing generic shell tool for this runtime until scoped workspace validation, approval receipts, command-hash verification, emergency stop, and audit logging are wired and tested together.

## Build and verification

From the repository root:

```powershell
cd frontend
npm ci
npm run build
```

Then build the Tauri application using the Tauri CLI:

```powershell
npm run tauri build
```

The Rust runtime can be tested from the Rust workspace:

```powershell
cargo test --manifest-path rust/Cargo.toml -p fenrir-runtime
```

The Tauri crate depends on the new workspace crate by path. Cargo must refresh the Tauri lockfile when resolving this new local dependency; run a normal Cargo build once with a Rust toolchain installed, then commit the updated lockfile.

## Upstream attribution

- OpenUltron source tree, original `LICENSE` and `NOTICE` are retained.
- NOVA's upstream `LICENSE` and README reference are retained in `third_party/nova-ai/`.
- The NOVA Python backend is not started as a second server by the new Rust chat path.
