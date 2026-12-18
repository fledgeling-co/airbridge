//! Error types for the `airbridge-bt` Bluetooth host stack.

use thiserror::Error;

/// Unified result alias for Bluetooth stack operations.
pub type BtResult<T> = Result<T, BtError>;

/// Errors produced by `airbridge-bt`.
#[derive(Debug, Error)]
pub enum BtError {
    /// Underlying HCI transport failure.
    #[error("HCI transport error: {0}")]
    Transport(String),

    /// USB enumeration, opening, interface claim, or transfer error.
    #[error("USB error: {0}")]
    Usb(String),

    /// Controller returned a non-zero HCI status for a command.
    #[error("HCI command 0x{opcode:04X} failed with status 0x{status:02X} ({description})")]
    HciCommandFailed {
        opcode: u16,
        status: u8,
        description: &'static str,
    },

    /// Operation timed out waiting for a controller or peer response.
    #[error("operation timed out: {0}")]
    Timeout(String),

    /// Wire protocol decoding or framing error.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// L2CAP signaling or channel error.
    #[error("L2CAP error: {0}")]
    L2cap(String),

    /// AVDTP signaling, codec negotiation, or streaming error.
    #[error("AVDTP error: {0}")]
    Avdtp(String),

    /// AVRCP / AVCTP error.
    #[error("AVRCP error: {0}")]
    Avrcp(String),

    /// Link-key store persistence or parsing error.
    #[error("keystore error: {0}")]
    Keystore(String),

    /// Invalid Bluetooth address format.
    #[error("invalid Bluetooth address: {0}")]
    InvalidAddress(String),

    /// Operation disallowed in the current state machine state (e.g. BLE scan while Classic active).
    #[error("invalid state: {0}")]
    InvalidState(String),

    /// Internal async channel or remote connection closed.
    #[error("channel closed: {0}")]
    ChannelClosed(String),

    /// Filesystem or OS I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl BtError {
    /// Construct an `HciCommandFailed` error with a human-readable Bluetooth Core Spec description.
    pub fn hci_status(opcode: u16, status: u8) -> Self {
        Self::HciCommandFailed {
            opcode,
            status,
            description: hci_status_description(status),
        }
    }
}

/// Standard Bluetooth Core Spec Vol 1 Part F HCI error code descriptions.
pub fn hci_status_description(status: u8) -> &'static str {
    match status {
        0x00 => "Success",
        0x01 => "Unknown HCI Command",
        0x02 => "Unknown Connection Identifier",
        0x03 => "Hardware Failure",
        0x04 => "Page Timeout",
        0x05 => "Authentication Failure",
        0x06 => "PIN or Key Missing",
        0x07 => "Memory Capacity Exceeded",
        0x08 => "Connection Timeout",
        0x09 => "Connection Limit Exceeded",
        0x0B => "Connection Already Exists",
        0x0C => "Command Disallowed",
        0x0D => "Connection Rejected Due To Limited Resources",
        0x0E => "Connection Rejected Due To Security Reasons",
        0x0F => "Connection Rejected Due To Unacceptable BD_ADDR",
        0x10 => "Connection Accept Timeout Exceeded",
        0x11 => "Unsupported Feature or Parameter Value",
        0x12 => "Invalid HCI Command Parameters",
        0x13 => "Remote User Terminated Connection",
        0x14 => "Remote Device Terminated Connection Due To Low Resources",
        0x15 => "Remote Device Terminated Connection Due To Power Off",
        0x16 => "Connection Terminated By Local Host",
        0x18 => "Pairing Not Allowed",
        0x1A => "Unsupported Remote Feature",
        0x22 => "LMP/LL Response Timeout",
        0x2A => "Different Transaction Collision",
        0x3A => "Controller Busy",
        0x3B => "Unacceptable Connection Parameters",
        0x3C => "Advertising Timeout",
        0x3D => "Connection Terminated Due To MIC Failure",
        0x3E => "Connection Failed to be Established",
        0x44 => "Unknown Connection Identifier / Packet Too Long",
        _ => "Unknown HCI Error",
    }
}
