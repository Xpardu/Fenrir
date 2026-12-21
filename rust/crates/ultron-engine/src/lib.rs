//! Inference Engine primitive — LLM runtime management.
//!
//! Provides the `InferenceEngine` trait and concrete backends (Ollama,
//! cloud providers, OpenAI-compatible servers).

pub mod discovery;
pub mod engine_enum;
pub mod llamacpp;
pub mod ollama;
pub mod openai_compat;
pub mod rig_adapter;
pub mod sglang;
pub mod traits;
pub mod vllm;

pub use discovery::{discover_engines, get_engine_static};
pub use engine_enum::Engine;
pub use llamacpp::LlamaCppEngine;
pub use ollama::OllamaEngine;
pub use openai_compat::OpenAICompatEngine;
pub use sglang::SGLangEngine;
pub use traits::{InferenceEngine, messages_to_dicts};
pub use vllm::VLLMEngine;

pub(crate) const MAX_ENGINE_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_ENGINE_ERROR_BYTES: usize = 64 * 1024;

pub(crate) fn safe_timeout(timeout_secs: f64) -> std::time::Duration {
    let clamped = if timeout_secs.is_finite() && timeout_secs > 0.0 {
        timeout_secs.clamp(0.1, 3600.0)
    } else {
        120.0
    };
    std::time::Duration::from_secs_f64(clamped)
}

pub(crate) fn read_capped_blocking_bytes(
    resp: reqwest::blocking::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, openjarvis_core::error::UltronError> {
    use std::io::Read;
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(openjarvis_core::error::UltronError::Engine(
                openjarvis_core::error::EngineError::Deserialization(format!(
                    "Engine response exceeds {max_bytes} bytes limit"
                )),
            ));
        }
    }
    let mut buf = Vec::new();
    resp.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| {
            openjarvis_core::error::UltronError::Engine(
                openjarvis_core::error::EngineError::Deserialization(e.to_string()),
            )
        })?;
    if buf.len() > max_bytes {
        return Err(openjarvis_core::error::UltronError::Engine(
            openjarvis_core::error::EngineError::Deserialization(format!(
                "Engine response exceeds {max_bytes} bytes limit"
            )),
        ));
    }
    Ok(buf)
}

pub(crate) fn read_capped_blocking_json(
    resp: reqwest::blocking::Response,
    max_bytes: usize,
) -> Result<serde_json::Value, openjarvis_core::error::UltronError> {
    let bytes = read_capped_blocking_bytes(resp, max_bytes)?;
    serde_json::from_slice(&bytes).map_err(|e| {
        openjarvis_core::error::UltronError::Engine(
            openjarvis_core::error::EngineError::Deserialization(e.to_string()),
        )
    })
}

pub(crate) fn read_capped_blocking_text(
    resp: reqwest::blocking::Response,
    max_bytes: usize,
) -> String {
    use std::io::Read;
    let mut buf = Vec::new();
    let _ = resp.take(max_bytes as u64).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}
