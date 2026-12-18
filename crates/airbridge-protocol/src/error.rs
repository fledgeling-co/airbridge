use thiserror::Error;

/// Errors produced by `airbridge-protocol` codecs and parsers.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    /// Input buffer had fewer bytes than required.
    #[error("frame too short: expected at least {expected} bytes, got {actual}")]
    FrameTooShort { expected: usize, actual: usize },

    /// Input buffer did not match the exact expected size.
    #[error("invalid frame length: expected {expected} bytes, got {actual}")]
    InvalidLength { expected: usize, actual: usize },

    /// Magic bytes or protocol header did not match.
    #[error("invalid header: expected {expected}")]
    InvalidHeader { expected: &'static str },

    /// HID report ID did not match the expected report type.
    #[error("invalid report id: expected 0x{expected:02X}, got 0x{actual:02X}")]
    InvalidReportId { expected: u8, actual: u8 },

    /// CRC or integrity check failed.
    #[error("checksum mismatch: expected 0x{expected:04X}, got 0x{actual:04X}")]
    ChecksumMismatch { expected: u16, actual: u16 },

    /// Wire enum value was out of range or unsupported.
    #[error("unknown {field} value: 0x{value:04X}")]
    UnknownValue { field: &'static str, value: u16 },

    /// Semantic validation failure on a decoded payload.
    #[error("invalid payload: {0}")]
    InvalidPayload(&'static str),

    /// UTF-8 string field was invalid.
    #[error("malformed UTF-8 string in protocol field")]
    MalformedUtf8,
}
