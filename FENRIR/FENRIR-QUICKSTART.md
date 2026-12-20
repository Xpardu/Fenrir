# FENRIR Quick Start (development build)

## Requirements

- Windows 10/11 (or a supported Tauri platform)
- Rust stable toolchain matching the repository's `rust-toolchain.toml`
- Node.js 22.22+ and npm 11.19+
- Ollama installed and running for the native local-chat path
- At least one Ollama model already pulled

## Run the frontend and desktop shell

```powershell
cd frontend
npm ci
npm run tauri dev
```

On first launch, choose **Ollama** in FENRIR inference setup and confirm it. If a local Ollama instance is healthy and a model is installed, normal chat can stream directly through the Rust runtime instead of routing each token through the Python API. The current desktop still starts its legacy host service for screens and functions that have not yet been migrated, so this is not a Python-free build.

Set `OLLAMA_HOST` only when your Ollama instance is intentionally listening at a non-default address. The default is `http://127.0.0.1:11434`.

## Important current limits

The Rust-native chat runtime, local model discovery, cancellation, SQLite turn persistence and conservative command-risk assessment are included. NOVA's autonomous tool execution, command-approval workflow, workspace tools, MCP runtime and external-provider adapters have not yet been fully migrated to Rust. Existing legacy host functionality remains available through the retained backend; see `FENRIR-RUST-ARCHITECTURE.md` for the exact feature status.

