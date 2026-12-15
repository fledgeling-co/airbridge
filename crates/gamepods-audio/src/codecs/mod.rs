//! Clean-room Bluetooth A2DP audio codecs (pure-Rust SBC + optional runtime-loaded AAC-ELD).

pub mod eld;
pub mod sbc;

use thiserror::Error;

/// Unified codec error type.
#[derive(Debug, Error)]
pub enum CodecError {
    #[error("invalid codec configuration: {0}")]
    InvalidConfig(String),

    #[error("unexpected PCM sample count: expected {expected}, got {actual}")]
    InvalidFrameLength { expected: usize, actual: usize },

    #[error("FDK-AAC shared library not available: {0}")]
    LibraryUnavailable(String),

    #[error("FDK-AAC encoder call `{func}` failed with status code {code}")]
    FdkError { func: &'static str, code: i32 },
}

/// Active Bluetooth A2DP audio codec selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodecKind {
    Sbc,
    AacEld,
}
