//! Shared hardware, DSP, and host-OS leaf primitives used across `airbridge-protocol`,
//! `airbridge-bt`, `airbridge-audio`, and `airbridge-engine`.
//!
//! Kept strictly pure-Rust and zero-OS so downstream mobile bridges can depend on
//! `airbridge-protocol` without pulling desktop USB, audio, or HID dependencies.

use serde::{Deserialize, Serialize};

/// Built-in binaural spatial audio mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpatialAudioMode {
    #[default]
    Off,
    Fixed,
    HeadTracked,
}

/// Host Windows Spatial Sound engine detected/selected on the PC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsSpatialEngine {
    #[default]
    Off,
    WindowsSonic,
    DolbyAtmos,
    DtsHeadphoneX,
}

/// Channel target for "Ping My Bud" locate chimes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PingBudTarget {
    Left,
    Right,
    Both,
}

/// Reversible USB driver / udev setup status surfaced by host platform helpers.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DriverSetupStatus {
    pub platform: String,
    #[serde(default)]
    pub winusb_bound: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_name: Option<String>,
    #[serde(default)]
    pub install_hint: String,
    #[serde(default)]
    pub rollback_hint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udev_rule: Option<String>,
    /// Windows: whether Steam is installed (its Steam Streaming Speakers can serve as a virtual loopback sink).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steam_installed: Option<bool>,
    /// Windows: detected virtual output endpoint name (for example "Speakers (Steam Streaming Speakers)").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_output: Option<String>,
    /// Windows: guidance when a virtual output is missing; empty when ready.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub virtual_output_hint: String,
}

/// Snapshot of a currently running OS process returned by `ProcessEnumerator`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningProcessInfo {
    pub pid: u32,
    pub process_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_title: Option<String>,
}

/// Decoded Apple Continuity Type `0x07` BLE proximity observation emitted during idle USB scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BleProximityObservation {
    pub address: String,
    pub rssi_dbm: i8,
    pub packet: crate::ble_proximity::ProximityPairingPacket,
}

/// Normalizes a process or executable name for case-insensitive cross-platform matching.
///
/// Strips directory prefixes (`\` or `/`), trims whitespace, lowercases ASCII characters,
/// and removes a trailing `.exe` suffix.
#[must_use]
pub fn normalize_process_name(name: &str) -> String {
    let trimmed = name.trim();
    let base = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    let lower = base.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_process_names_across_platforms() {
        assert_eq!(normalize_process_name("C:\\Games\\WARDOGS.EXE"), "wardogs");
        assert_eq!(normalize_process_name("  /usr/bin/cs2  "), "cs2");
        assert_eq!(normalize_process_name("Discord.exe"), "discord");
    }
}
