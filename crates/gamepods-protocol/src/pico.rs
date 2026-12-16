//! Raspberry Pi Pico 2 W (`CAFE:4015` / `CAFE:4005`) 64-byte USB HID
//! Feature Report 2 (control/status) and Report 3 (extended telemetry) binary RPC codec.

use serde::{Deserialize, Serialize};

use crate::aacp::{EarState, ListeningMode};
use crate::error::ProtocolError;
use crate::latency::{AudioCodec, LatencyMode};

/// USB Vendor ID used by GamePods Pico 2 W USB audio + HID firmware.
pub const PICO_USB_VID: u16 = 0xCAFE;

/// Primary USB Product ID (legacy v0.8/0.9 USB Audio + HID RPC composite device).
pub const PICO_PID_STANDARD: u16 = 0x4015;

/// Legacy / alternate USB Product ID for Pico 2 W dongle firmware (without audio interface).
pub const PICO_PID_LEGACY: u16 = 0x4005;

/// USBPods v1.0+ Full firmware PIDs (UAC2 / UAC1, with or without WebUSB vendor interface).
pub const PICO_PID_FULL_UAC2: u16 = 0x5015;
pub const PICO_PID_FULL_UAC2_VENDOR: u16 = 0x5035;
pub const PICO_PID_FULL_UAC1: u16 = 0x5115;
pub const PICO_PID_FULL_UAC1_VENDOR: u16 = 0x5135;

/// USBPods v1.0+ Lite (`USBPods_Pico2W_Lite.uf2`) firmware PIDs (UAC2 / UAC1).
pub const PICO_PID_LITE_UAC2: u16 = 0x6015;
pub const PICO_PID_LITE_UAC2_VENDOR: u16 = 0x6035;
pub const PICO_PID_LITE_UAC1: u16 = 0x6115;
pub const PICO_PID_LITE_UAC1_VENDOR: u16 = 0x6135;

/// Fixed USB HID Feature Report packet size in bytes.
pub const PICO_REPORT_SIZE: usize = 64;

/// HID Feature Report ID 2: RPC control commands & live status snapshot.
pub const REPORT_ID_CONTROL: u8 = 0x02;

/// HID Feature Report ID 3: Extended telemetry (performance, firmware version, cached model/ear).
pub const REPORT_ID_TELEMETRY: u8 = 0x03;

/// Returns `true` if `(vid, pid)` matches a supported Pico 2 W GamePods / USBPods dongle
/// across v0.8/0.9 (`0x4005`/`0x4015`), v1.0+ Full (`0x5015`/`0x5035`/`0x5115`/`0x5135`),
/// and v1.0+ Lite (`0x6015`/`0x6035`/`0x6115`/`0x6135`).
#[must_use]
pub const fn is_pico_device(vid: u16, pid: u16) -> bool {
    vid == PICO_USB_VID
        && matches!(
            pid,
            PICO_PID_STANDARD
                | PICO_PID_LEGACY
                | 0x4035
                | PICO_PID_FULL_UAC2
                | PICO_PID_FULL_UAC2_VENDOR
                | PICO_PID_FULL_UAC1
                | PICO_PID_FULL_UAC1_VENDOR
                | PICO_PID_LITE_UAC2
                | PICO_PID_LITE_UAC2_VENDOR
                | PICO_PID_LITE_UAC1
                | PICO_PID_LITE_UAC1_VENDOR
        )
}

/// RPC execution status byte carried in Report 2 responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PicoRpcStatus {
    #[default]
    Ok,
    Busy,
    InvalidParam,
    NotConnected,
    Unsupported,
    Error(u8),
}

impl PicoRpcStatus {
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Ok => 0x00,
            Self::Busy => 0x01,
            Self::InvalidParam => 0x02,
            Self::NotConnected => 0x03,
            Self::Unsupported => 0x04,
            Self::Error(code) => code,
        }
    }

    #[must_use]
    pub const fn from_wire(value: u8) -> Self {
        match value {
            0x00 => Self::Ok,
            0x01 => Self::Busy,
            0x02 => Self::InvalidParam,
            0x03 => Self::NotConnected,
            0x04 => Self::Unsupported,
            other => Self::Error(other),
        }
    }
}

/// Connection state reported by the Pico 2 W bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PicoLinkState {
    #[default]
    Disconnected,
    Scanning,
    Connecting,
    Connected,
    Streaming,
    Suspended,
    Error,
}

impl PicoLinkState {
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Disconnected => 0x00,
            Self::Scanning => 0x01,
            Self::Connecting => 0x02,
            Self::Connected => 0x03,
            Self::Streaming => 0x04,
            Self::Suspended => 0x05,
            Self::Error => 0x06,
        }
    }

    pub fn from_wire(value: u8) -> Result<Self, ProtocolError> {
        match value {
            0x00 => Ok(Self::Disconnected),
            0x01 => Ok(Self::Scanning),
            0x02 => Ok(Self::Connecting),
            0x03 => Ok(Self::Connected),
            0x04 => Ok(Self::Streaming),
            0x05 => Ok(Self::Suspended),
            0x06 => Ok(Self::Error),
            other => Err(ProtocolError::UnknownValue {
                field: "pico_link_state",
                value: u16::from(other),
            }),
        }
    }
}

/// Audio profile settings transmitted via Report 2 (`SetAudioProfile`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PicoAudioProfile {
    pub codec: AudioCodec,
    pub latency_mode: LatencyMode,
    pub target_ms: u8,
    pub eld_bitrate_kbps: u16,
}

/// Host -> Pico 2 W RPC command encoded in Feature Report 2 (`0x02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PicoCommand {
    /// Request latest [`PicoStatusReport`].
    GetStatus,
    /// Connect to `address` (all zeros connects to the last paired device).
    Connect { address: [u8; 6] },
    /// Disconnect current AirPods link.
    Disconnect,
    /// Enable or disable discovery/pairing mode.
    SetPairing { enabled: bool },
    /// Change AirPods ANC / Transparency / Adaptive / Off listening mode.
    SetListeningMode(ListeningMode),
    /// Configure codec, latency mode, target buffer, and AAC-ELD bitrate.
    SetAudioProfile(PicoAudioProfile),
    /// Set AVRCP volume (`0..=127`) and mute state.
    SetVolume { volume_127: u8, muted: bool },
    /// Claim (`true`) or release (`false`) AirPods audio ownership.
    SetAudioOwnership { claim: bool },
    /// Restart active AVDTP media stream.
    RestartStream,
    /// Enable or disable AirPods Pro 3 heart-rate telemetry.
    SetHeartRate { enabled: bool },
    /// Request a specific Report 3 telemetry page on the next Report 3 read.
    SelectTelemetryPage(PicoTelemetryPage),
    /// Reset bridge or reboot into UF2 bootloader (`bootloader = true`).
    Reset { bootloader: bool },
}

/// Pico 2 W -> Host status payload returned in Feature Report 2 (`0x02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PicoStatusReport {
    pub rpc_status: PicoRpcStatus,
    pub link_state: PicoLinkState,
    pub profile: PicoAudioProfile,
    pub listening_mode: ListeningMode,
    pub left_battery: Option<u8>,
    pub right_battery: Option<u8>,
    pub case_battery: Option<u8>,
    pub left_charging: bool,
    pub right_charging: bool,
    pub case_charging: bool,
    pub primary_ear: EarState,
    pub secondary_ear: EarState,
    pub audio_owned: bool,
    pub muted: bool,
    pub volume_127: u8,
    pub rssi_dbm: i8,
    pub paired_address: [u8; 6],
}

/// Sub-page selector for Feature Report 3 (`0x03`) extended telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PicoTelemetryPage {
    Performance,
    FirmwareVersion,
    CachedModelAndEar,
}

impl PicoTelemetryPage {
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Performance => 0x01,
            Self::FirmwareVersion => 0x02,
            Self::CachedModelAndEar => 0x03,
        }
    }

    pub fn from_wire(value: u8) -> Result<Self, ProtocolError> {
        match value {
            0x01 => Ok(Self::Performance),
            0x02 => Ok(Self::FirmwareVersion),
            0x03 => Ok(Self::CachedModelAndEar),
            other => Err(ProtocolError::UnknownValue {
                field: "pico_telemetry_page",
                value: u16::from(other),
            }),
        }
    }
}

/// Real-time link and audio streaming performance counters (Report 3, Page `0x01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PicoPerformanceReport {
    /// Median ACL latency in tenths of a millisecond (`55` = `5.5 ms`).
    pub acl_p50_tenths_ms: u16,
    /// 95th-percentile ACL latency in tenths of a millisecond.
    pub acl_p95_tenths_ms: u16,
    /// Max ACL latency in tenths of a millisecond.
    pub acl_max_tenths_ms: u16,
    /// Reported AVDTP bud delay in tenths of a millisecond.
    pub bud_delay_tenths_ms: u16,
    pub tx_packets: u32,
    pub tx_drops: u32,
    pub underruns: u32,
    pub overruns: u32,
    pub usb_iso_errors: u16,
    pub rssi_dbm: i8,
    pub link_quality: u8,
    pub active_bitrate_kbps: u16,
    pub ring_fill_tenths_ms: u16,
}

/// Pico 2 W firmware version & capability metadata (Report 3, Page `0x02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PicoFirmwareVersion {
    pub major: u8,
    pub minor: u8,
    pub patch: u8,
    pub protocol_version: u8,
    pub capabilities: u32,
    /// Short git revision string (up to 16 UTF-8 bytes on wire).
    pub git_hash: String,
    /// Board identifier string (up to 24 UTF-8 bytes on wire, e.g., `"pico2w-cyw43"`).
    pub board_name: String,
}

/// Cached model metadata, ear-detection, battery, and heart-rate report (Report 3, Page `0x03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PicoCachedModelEarReport {
    pub model_pid: u16,
    /// Apple A-number string (up to 12 bytes, e.g., `"A3063"`).
    pub model_number: String,
    /// Friendly device name (up to 32 bytes).
    pub device_name: String,
    pub primary_ear: EarState,
    pub secondary_ear: EarState,
    pub lid_open: bool,
    pub left_battery: Option<u8>,
    pub right_battery: Option<u8>,
    pub case_battery: Option<u8>,
    pub charging_mask: u8,
    pub heart_rate_bpm: Option<u8>,
    pub heart_rate_confidence: u8,
}

/// Decoded Report 3 (`0x03`) telemetry payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PicoTelemetryReport {
    Performance(PicoPerformanceReport),
    FirmwareVersion(PicoFirmwareVersion),
    CachedModelAndEar(PicoCachedModelEarReport),
}

mod r2_opcode {
    pub const GET_STATUS: u8 = 0x01;
    pub const CONNECT: u8 = 0x02;
    pub const DISCONNECT: u8 = 0x03;
    pub const SET_PAIRING: u8 = 0x04;
    pub const SET_LISTENING_MODE: u8 = 0x05;
    pub const SET_AUDIO_PROFILE: u8 = 0x06;
    pub const SET_VOLUME: u8 = 0x07;
    pub const SET_AUDIO_OWNERSHIP: u8 = 0x08;
    pub const RESTART_STREAM: u8 = 0x09;
    pub const SET_HEART_RATE: u8 = 0x0A;
    pub const SELECT_TELEMETRY_PAGE: u8 = 0x0B;
    pub const RESET: u8 = 0x0C;
    pub const STATUS_REPLY: u8 = 0x81;
}

/// Computes CRC-16/CCITT-FALSE (polynomial `0x1021`, initial `0xFFFF`) over `data`.
#[must_use]
pub fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn finalize_report(buf: &mut [u8; PICO_REPORT_SIZE]) {
    let crc = crc16_ccitt(&buf[..62]);
    buf[62..64].copy_from_slice(&crc.to_le_bytes());
}

fn verify_report(buf: &[u8], expected_id: u8) -> Result<&[u8; PICO_REPORT_SIZE], ProtocolError> {
    if buf.len() != PICO_REPORT_SIZE {
        return Err(ProtocolError::InvalidLength {
            expected: PICO_REPORT_SIZE,
            actual: buf.len(),
        });
    }
    if buf[0] != expected_id {
        return Err(ProtocolError::InvalidReportId {
            expected: expected_id,
            actual: buf[0],
        });
    }
    let expected_crc = crc16_ccitt(&buf[..62]);
    let actual_crc = u16::from_le_bytes([buf[62], buf[63]]);
    if expected_crc != actual_crc {
        return Err(ProtocolError::ChecksumMismatch {
            expected: expected_crc,
            actual: actual_crc,
        });
    }
    buf.try_into().map_err(|_| ProtocolError::InvalidLength {
        expected: PICO_REPORT_SIZE,
        actual: buf.len(),
    })
}

fn opt_battery_to_wire(pct: Option<u8>) -> u8 {
    pct.map_or(0xFF, |v| v.min(100))
}

fn opt_battery_from_wire(v: u8) -> Option<u8> {
    (v <= 100).then_some(v)
}

fn write_padded_utf8(dst: &mut [u8], text: &str) {
    dst.fill(0);
    let mut len = 0;
    for ch in text.chars() {
        let ch_len = ch.len_utf8();
        if len + ch_len > dst.len() {
            break;
        }
        len += ch_len;
    }
    dst[..len].copy_from_slice(&text.as_bytes()[..len]);
}

fn read_padded_utf8(src: &[u8]) -> Result<String, ProtocolError> {
    let end = src.iter().position(|&b| b == 0).unwrap_or(src.len());
    std::str::from_utf8(&src[..end])
        .map(str::to_owned)
        .map_err(|_| ProtocolError::MalformedUtf8)
}

/// Encodes a host-to-Pico RPC command into a 64-byte HID Feature Report 2 frame.
#[must_use]
pub fn encode_report2_command(seq: u8, cmd: &PicoCommand) -> [u8; PICO_REPORT_SIZE] {
    let mut buf = [0u8; PICO_REPORT_SIZE];
    buf[0] = REPORT_ID_CONTROL;
    buf[2] = seq;
    buf[3] = 0x00;

    match *cmd {
        PicoCommand::GetStatus => {
            buf[1] = r2_opcode::GET_STATUS;
        }
        PicoCommand::Connect { address } => {
            buf[1] = r2_opcode::CONNECT;
            buf[4..10].copy_from_slice(&address);
        }
        PicoCommand::Disconnect => {
            buf[1] = r2_opcode::DISCONNECT;
        }
        PicoCommand::SetPairing { enabled } => {
            buf[1] = r2_opcode::SET_PAIRING;
            buf[4] = u8::from(enabled);
        }
        PicoCommand::SetListeningMode(mode) => {
            buf[1] = r2_opcode::SET_LISTENING_MODE;
            buf[4] = mode.to_wire();
        }
        PicoCommand::SetAudioProfile(profile) => {
            buf[1] = r2_opcode::SET_AUDIO_PROFILE;
            buf[4] = profile.codec.to_pico_wire();
            buf[5] = profile.latency_mode.to_pico_wire();
            buf[6] = profile.target_ms;
            buf[7..9].copy_from_slice(&profile.eld_bitrate_kbps.to_le_bytes());
        }
        PicoCommand::SetVolume { volume_127, muted } => {
            buf[1] = r2_opcode::SET_VOLUME;
            buf[4] = volume_127.min(127);
            buf[5] = u8::from(muted);
        }
        PicoCommand::SetAudioOwnership { claim } => {
            buf[1] = r2_opcode::SET_AUDIO_OWNERSHIP;
            buf[4] = u8::from(claim);
        }
        PicoCommand::RestartStream => {
            buf[1] = r2_opcode::RESTART_STREAM;
        }
        PicoCommand::SetHeartRate { enabled } => {
            buf[1] = r2_opcode::SET_HEART_RATE;
            buf[4] = u8::from(enabled);
        }
        PicoCommand::SelectTelemetryPage(page) => {
            buf[1] = r2_opcode::SELECT_TELEMETRY_PAGE;
            buf[4] = page.to_wire();
        }
        PicoCommand::Reset { bootloader } => {
            buf[1] = r2_opcode::RESET;
            buf[4] = u8::from(bootloader);
        }
    }

    finalize_report(&mut buf);
    buf
}

/// Decodes a 64-byte Feature Report 2 command frame, returning `(seq, command)`.
pub fn decode_report2_command(buf: &[u8]) -> Result<(u8, PicoCommand), ProtocolError> {
    let buf = verify_report(buf, REPORT_ID_CONTROL)?;
    let seq = buf[2];
    let cmd = match buf[1] {
        r2_opcode::GET_STATUS => PicoCommand::GetStatus,
        r2_opcode::CONNECT => {
            let mut address = [0u8; 6];
            address.copy_from_slice(&buf[4..10]);
            PicoCommand::Connect { address }
        }
        r2_opcode::DISCONNECT => PicoCommand::Disconnect,
        r2_opcode::SET_PAIRING => PicoCommand::SetPairing {
            enabled: buf[4] != 0,
        },
        r2_opcode::SET_LISTENING_MODE => {
            PicoCommand::SetListeningMode(ListeningMode::from_wire(buf[4])?)
        }
        r2_opcode::SET_AUDIO_PROFILE => {
            let codec = AudioCodec::from_pico_wire(buf[4]).ok_or(ProtocolError::UnknownValue {
                field: "pico_codec",
                value: u16::from(buf[4]),
            })?;
            let latency_mode =
                LatencyMode::from_pico_wire(buf[5]).ok_or(ProtocolError::UnknownValue {
                    field: "pico_latency_mode",
                    value: u16::from(buf[5]),
                })?;
            let target_ms = buf[6];
            let eld_bitrate_kbps = u16::from_le_bytes([buf[7], buf[8]]);
            PicoCommand::SetAudioProfile(PicoAudioProfile {
                codec,
                latency_mode,
                target_ms,
                eld_bitrate_kbps,
            })
        }
        r2_opcode::SET_VOLUME => PicoCommand::SetVolume {
            volume_127: buf[4].min(127),
            muted: buf[5] != 0,
        },
        r2_opcode::SET_AUDIO_OWNERSHIP => PicoCommand::SetAudioOwnership { claim: buf[4] != 0 },
        r2_opcode::RESTART_STREAM => PicoCommand::RestartStream,
        r2_opcode::SET_HEART_RATE => PicoCommand::SetHeartRate {
            enabled: buf[4] != 0,
        },
        r2_opcode::SELECT_TELEMETRY_PAGE => {
            PicoCommand::SelectTelemetryPage(PicoTelemetryPage::from_wire(buf[4])?)
        }
        r2_opcode::RESET => PicoCommand::Reset {
            bootloader: buf[4] != 0,
        },
        other => {
            return Err(ProtocolError::UnknownValue {
                field: "pico_command_opcode",
                value: u16::from(other),
            });
        }
    };
    Ok((seq, cmd))
}

/// Encodes a Pico-to-host status reply into a 64-byte Feature Report 2 frame.
#[must_use]
pub fn encode_report2_status(seq: u8, status: &PicoStatusReport) -> [u8; PICO_REPORT_SIZE] {
    let mut buf = [0u8; PICO_REPORT_SIZE];
    buf[0] = REPORT_ID_CONTROL;
    buf[1] = r2_opcode::STATUS_REPLY;
    buf[2] = seq;
    buf[3] = status.rpc_status.to_wire();
    buf[4] = status.link_state.to_wire();
    buf[5] = status.profile.codec.to_pico_wire();
    buf[6] = status.profile.latency_mode.to_pico_wire();
    buf[7] = status.profile.target_ms;
    buf[8..10].copy_from_slice(&status.profile.eld_bitrate_kbps.to_le_bytes());
    buf[10] = status.listening_mode.to_wire();
    buf[11] = opt_battery_to_wire(status.left_battery);
    buf[12] = opt_battery_to_wire(status.right_battery);
    buf[13] = opt_battery_to_wire(status.case_battery);
    let mut charge_flags = 0u8;
    if status.left_charging {
        charge_flags |= 0x01;
    }
    if status.right_charging {
        charge_flags |= 0x02;
    }
    if status.case_charging {
        charge_flags |= 0x04;
    }
    if status.audio_owned {
        charge_flags |= 0x08;
    }
    if status.muted {
        charge_flags |= 0x10;
    }
    buf[14] = charge_flags;
    buf[15] = status.primary_ear.to_wire();
    buf[16] = status.secondary_ear.to_wire();
    buf[17] = status.volume_127.min(127);
    buf[18] = status.rssi_dbm as u8;
    buf[19..25].copy_from_slice(&status.paired_address);

    finalize_report(&mut buf);
    buf
}

/// Decodes a 64-byte Feature Report 2 status reply, returning `(seq, status)`.
pub fn decode_report2_status(buf: &[u8]) -> Result<(u8, PicoStatusReport), ProtocolError> {
    let buf = verify_report(buf, REPORT_ID_CONTROL)?;
    if buf[1] != r2_opcode::STATUS_REPLY {
        return Err(ProtocolError::UnknownValue {
            field: "pico_status_opcode",
            value: u16::from(buf[1]),
        });
    }
    let seq = buf[2];
    let rpc_status = PicoRpcStatus::from_wire(buf[3]);
    let link_state = PicoLinkState::from_wire(buf[4])?;
    let codec = AudioCodec::from_pico_wire(buf[5]).ok_or(ProtocolError::UnknownValue {
        field: "pico_codec",
        value: u16::from(buf[5]),
    })?;
    let latency_mode = LatencyMode::from_pico_wire(buf[6]).ok_or(ProtocolError::UnknownValue {
        field: "pico_latency_mode",
        value: u16::from(buf[6]),
    })?;
    let target_ms = buf[7];
    let eld_bitrate_kbps = u16::from_le_bytes([buf[8], buf[9]]);
    let listening_mode = ListeningMode::from_wire(buf[10])?;
    let left_battery = opt_battery_from_wire(buf[11]);
    let right_battery = opt_battery_from_wire(buf[12]);
    let case_battery = opt_battery_from_wire(buf[13]);
    let flags = buf[14];
    let primary_ear = EarState::from_wire(buf[15])?;
    let secondary_ear = EarState::from_wire(buf[16])?;
    let volume_127 = buf[17].min(127);
    let rssi_dbm = buf[18] as i8;
    let mut paired_address = [0u8; 6];
    paired_address.copy_from_slice(&buf[19..25]);

    Ok((
        seq,
        PicoStatusReport {
            rpc_status,
            link_state,
            profile: PicoAudioProfile {
                codec,
                latency_mode,
                target_ms,
                eld_bitrate_kbps,
            },
            listening_mode,
            left_battery,
            right_battery,
            case_battery,
            left_charging: (flags & 0x01) != 0,
            right_charging: (flags & 0x02) != 0,
            case_charging: (flags & 0x04) != 0,
            audio_owned: (flags & 0x08) != 0,
            muted: (flags & 0x10) != 0,
            primary_ear,
            secondary_ear,
            volume_127,
            rssi_dbm,
            paired_address,
        },
    ))
}

/// Encodes an extended telemetry report into a 64-byte HID Feature Report 3 frame.
#[must_use]
pub fn encode_report3(seq: u8, report: &PicoTelemetryReport) -> [u8; PICO_REPORT_SIZE] {
    let mut buf = [0u8; PICO_REPORT_SIZE];
    buf[0] = REPORT_ID_TELEMETRY;
    buf[2] = seq;
    buf[3] = 0x00;

    match report {
        PicoTelemetryReport::Performance(perf) => {
            buf[1] = PicoTelemetryPage::Performance.to_wire();
            buf[4..6].copy_from_slice(&perf.acl_p50_tenths_ms.to_le_bytes());
            buf[6..8].copy_from_slice(&perf.acl_p95_tenths_ms.to_le_bytes());
            buf[8..10].copy_from_slice(&perf.acl_max_tenths_ms.to_le_bytes());
            buf[10..12].copy_from_slice(&perf.bud_delay_tenths_ms.to_le_bytes());
            buf[12..16].copy_from_slice(&perf.tx_packets.to_le_bytes());
            buf[16..20].copy_from_slice(&perf.tx_drops.to_le_bytes());
            buf[20..24].copy_from_slice(&perf.underruns.to_le_bytes());
            buf[24..28].copy_from_slice(&perf.overruns.to_le_bytes());
            buf[28..30].copy_from_slice(&perf.usb_iso_errors.to_le_bytes());
            buf[30] = perf.rssi_dbm as u8;
            buf[31] = perf.link_quality;
            buf[32..34].copy_from_slice(&perf.active_bitrate_kbps.to_le_bytes());
            buf[34..36].copy_from_slice(&perf.ring_fill_tenths_ms.to_le_bytes());
        }
        PicoTelemetryReport::FirmwareVersion(fw) => {
            buf[1] = PicoTelemetryPage::FirmwareVersion.to_wire();
            buf[4] = fw.major;
            buf[5] = fw.minor;
            buf[6] = fw.patch;
            buf[7] = fw.protocol_version;
            buf[8..12].copy_from_slice(&fw.capabilities.to_le_bytes());
            write_padded_utf8(&mut buf[12..28], &fw.git_hash);
            write_padded_utf8(&mut buf[28..52], &fw.board_name);
        }
        PicoTelemetryReport::CachedModelAndEar(cached) => {
            buf[1] = PicoTelemetryPage::CachedModelAndEar.to_wire();
            buf[4..6].copy_from_slice(&cached.model_pid.to_le_bytes());
            write_padded_utf8(&mut buf[6..18], &cached.model_number);
            write_padded_utf8(&mut buf[18..50], &cached.device_name);
            buf[50] = cached.primary_ear.to_wire();
            buf[51] = cached.secondary_ear.to_wire();
            buf[52] = u8::from(cached.lid_open);
            buf[53] = opt_battery_to_wire(cached.left_battery);
            buf[54] = opt_battery_to_wire(cached.right_battery);
            buf[55] = opt_battery_to_wire(cached.case_battery);
            buf[56] = cached.charging_mask;
            buf[57] = cached.heart_rate_bpm.unwrap_or(0);
            buf[58] = cached.heart_rate_confidence.min(100);
        }
    }

    finalize_report(&mut buf);
    buf
}

/// Decodes a 64-byte HID Feature Report 3 telemetry frame, returning `(seq, report)`.
pub fn decode_report3(buf: &[u8]) -> Result<(u8, PicoTelemetryReport), ProtocolError> {
    let buf = verify_report(buf, REPORT_ID_TELEMETRY)?;
    let seq = buf[2];
    let page = PicoTelemetryPage::from_wire(buf[1])?;

    let report = match page {
        PicoTelemetryPage::Performance => PicoTelemetryReport::Performance(PicoPerformanceReport {
            acl_p50_tenths_ms: u16::from_le_bytes([buf[4], buf[5]]),
            acl_p95_tenths_ms: u16::from_le_bytes([buf[6], buf[7]]),
            acl_max_tenths_ms: u16::from_le_bytes([buf[8], buf[9]]),
            bud_delay_tenths_ms: u16::from_le_bytes([buf[10], buf[11]]),
            tx_packets: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            tx_drops: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
            underruns: u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
            overruns: u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]),
            usb_iso_errors: u16::from_le_bytes([buf[28], buf[29]]),
            rssi_dbm: buf[30] as i8,
            link_quality: buf[31],
            active_bitrate_kbps: u16::from_le_bytes([buf[32], buf[33]]),
            ring_fill_tenths_ms: u16::from_le_bytes([buf[34], buf[35]]),
        }),
        PicoTelemetryPage::FirmwareVersion => {
            PicoTelemetryReport::FirmwareVersion(PicoFirmwareVersion {
                major: buf[4],
                minor: buf[5],
                patch: buf[6],
                protocol_version: buf[7],
                capabilities: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
                git_hash: read_padded_utf8(&buf[12..28])?,
                board_name: read_padded_utf8(&buf[28..52])?,
            })
        }
        PicoTelemetryPage::CachedModelAndEar => {
            let hr_raw = buf[57];
            PicoTelemetryReport::CachedModelAndEar(PicoCachedModelEarReport {
                model_pid: u16::from_le_bytes([buf[4], buf[5]]),
                model_number: read_padded_utf8(&buf[6..18])?,
                device_name: read_padded_utf8(&buf[18..50])?,
                primary_ear: EarState::from_wire(buf[50])?,
                secondary_ear: EarState::from_wire(buf[51])?,
                lid_open: buf[52] != 0,
                left_battery: opt_battery_from_wire(buf[53]),
                right_battery: opt_battery_from_wire(buf[54]),
                case_battery: opt_battery_from_wire(buf[55]),
                charging_mask: buf[56],
                heart_rate_bpm: (hr_raw > 0).then_some(hr_raw),
                heart_rate_confidence: buf[58].min(100),
            })
        }
    };

    Ok((seq, report))
}

/// Native `APDG` v1 HID wire codec for `Ripthulhu/airpods-dongle` (`CAFE:4015` / `CAFE:4005`,
/// HID vendor collection usage page `0xFF31`, usage `0x0001`, 64-byte Feature Reports 2 & 3).
pub mod apdg {
    use serde::{Deserialize, Serialize};

    use crate::aacp::ListeningMode;
    use crate::error::ProtocolError;
    use crate::latency::AudioCodec;
    use crate::pico::PICO_REPORT_SIZE;

    pub const MAGIC: &[u8; 4] = b"APDG";
    pub const VERSION: u8 = 1;
    pub const USAGE_PAGE: u16 = 0xFF31;
    pub const USAGE: u16 = 0x0001;
    pub const REPORT_ID_CONTROL: u8 = 0x02;
    pub const REPORT_ID_RPC: u8 = 0x03;
    pub const MAX_FRAGMENT_LEN: usize = 42;
    pub const MAX_RPC_PAYLOAD_LEN: usize = 512;

    // Report 2 status flags (byte 7).
    pub const FLAG_A2DP_CONNECTED: u8 = 1 << 0;
    pub const FLAG_AACP_READY: u8 = 1 << 1;
    pub const FLAG_STREAMING: u8 = 1 << 2;
    pub const FLAG_PHONE_CONNECTED: u8 = 1 << 3;
    pub const FLAG_MIC_ACTIVE: u8 = 1 << 4;
    pub const FLAG_PHONE_PAIRING: u8 = 1 << 5;
    pub const FLAG_USB_PLAYBACK: u8 = 1 << 6;

    // Report 2 capability bits (bytes 42..44 LE).
    pub const CAP_PAIR_RECONNECT: u16 = 1 << 0;
    pub const CAP_NOISE_CONTROL: u16 = 1 << 1;
    pub const CAP_PHONE_PAIRING: u16 = 1 << 2;
    pub const CAP_SETTINGS_TRANSPORT: u16 = 1 << 3;
    pub const CAP_TYPED_FEATURES: u16 = 1 << 4;
    pub const CAP_WORKFLOW_LEASE: u16 = 1 << 5;
    pub const CAP_BATTERY_FLAGS: u16 = 1 << 6;
    pub const CAP_HOST_VOLUME_AUTH: u16 = 1 << 7;
    pub const CAP_RUNTIME_UPDATE: u16 = 1 << 8;
    pub const CAP_EXPLICIT_HANDOVER: u16 = 1 << 9;

    // Report 2 command opcodes (byte 7).
    pub const OP_RECONNECT_AIRPODS: u8 = 1;
    pub const OP_PAIR_AIRPODS: u8 = 2;
    pub const OP_CHANGE_LISTENING_MODE: u8 = 3;
    pub const OP_OPEN_PHONE_PAIRING: u8 = 4;

    // Report 2 last_command_result (byte 40).
    pub const RESULT_NONE: u8 = 0;
    pub const RESULT_ACCEPTED: u8 = 1;
    pub const RESULT_BUSY: u8 = 2;
    pub const RESULT_STALE: u8 = 3;
    pub const RESULT_UNSUPPORTED: u8 = 4;
    pub const RESULT_DISCONNECTED: u8 = 5;
    pub const RESULT_MALFORMED: u8 = 6;
    pub const RESULT_TRANSPORT: u8 = 7;

    // Report 3 RPC operations (byte 7).
    pub const RPC_OP_SEND_ATT: u8 = 1;
    pub const RPC_OP_SEND_AACP: u8 = 2;
    pub const RPC_OP_READ_CACHED: u8 = 3;
    pub const RPC_OP_SELECT_PAGE: u8 = 4;
    pub const RPC_OP_CANCEL: u8 = 5;
    pub const RPC_OP_COMMIT: u8 = 6;
    pub const RPC_OP_TYPED_FEATURE: u8 = 7;

    // Report 3 RPC response phases (byte 21).
    pub const PHASE_IDLE: u8 = 0;
    pub const PHASE_ASSEMBLING: u8 = 1;
    pub const PHASE_RUNNING: u8 = 2;
    pub const PHASE_COMPLETE: u8 = 3;
    pub const PHASE_FAILED: u8 = 4;

    // Report 3 RPC error codes (byte 22 when phase == PHASE_FAILED).
    pub const RPC_ERR_MALFORMED: u8 = 1;
    pub const RPC_ERR_BUSY: u8 = 2;
    pub const RPC_ERR_STALE: u8 = 3;
    pub const RPC_ERR_DISCONNECTED: u8 = 4;
    pub const RPC_ERR_TIMEOUT: u8 = 5;
    pub const RPC_ERR_TRANSPORT: u8 = 6;
    pub const RPC_ERR_UNSUPPORTED: u8 = 7;
    pub const RPC_ERR_CANCELLED: u8 = 8;

    // Report 3 Typed Feature subcommand IDs (first payload byte of RPC_OP_TYPED_FEATURE).
    pub const FEAT_WRITE_SETTING: u8 = 1;
    pub const FEAT_READ_SETTINGS_SNAPSHOT: u8 = 2;
    pub const FEAT_CONFIG_AUDIO_PROFILE: u8 = 3;
    pub const FEAT_SET_GAME_MODE: u8 = 4;
    pub const FEAT_READ_PERFORMANCE: u8 = 5;
    pub const FEAT_READ_AUDIO_PROFILE: u8 = 9;
    pub const FEAT_READ_ROUTING_STATUS: u8 = 20;
    pub const FEAT_REQUEST_ROUTING_HANDOVER: u8 = 21;
    pub const FEAT_RECONNECT_POLICY: u8 = 23;
    pub const FEAT_READ_FIRMWARE_VERSION: u8 = 24;
    pub const FEAT_RESTART_AUDIO: u8 = 27;
    pub const FEAT_READ_BATTERY_STATE: u8 = 28;
    pub const FEAT_GAME_BUFFER: u8 = 29;

    // Cached report slot IDs (payload byte 0 of RPC_OP_READ_CACHED).
    pub const CACHED_MODEL_METADATA: u8 = 1;
    pub const CACHED_EAR_STATE: u8 = 5;

    // Typed Feature 1 (`write_setting`) AACP control IDs — aliased directly from
    // `crate::aacp::control_selector` so both transports stay wire-identical.
    pub const SETTING_LISTENING_MODE: u8 = crate::aacp::control_selector::LISTENING_MODE;
    pub const SETTING_PERSONALIZED_VOLUME: u8 = crate::aacp::control_selector::PERSONALIZED_VOLUME;
    pub const SETTING_CONVERSATION_AWARENESS: u8 =
        crate::aacp::control_selector::CONVERSATION_AWARENESS;
    pub const SETTING_ADAPTIVE_STRENGTH: u8 = crate::aacp::control_selector::ADAPTIVE_NOISE_LEVEL;
    pub const SETTING_ALLOW_OFF: u8 = crate::aacp::control_selector::ALLOW_OFF_MODE;

    // Routing status flag bits (byte 2 of Feature 20 response).
    pub const ROUTING_OWNERSHIP_KNOWN: u8 = 1 << 0;
    pub const ROUTING_OWNED: u8 = 1 << 1;
    pub const ROUTING_TAKEOVER_PENDING: u8 = 1 << 2;
    pub const ROUTING_RELEASED: u8 = 1 << 3;
    pub const ROUTING_RELEASE_PENDING: u8 = 1 << 4;
    pub const ROUTING_A2DP_CONNECTED: u8 = 1 << 5;
    pub const ROUTING_AACP_READY: u8 = 1 << 6;
    pub const ROUTING_MIC_OR_CALL_BUSY: u8 = 1 << 7;

    // Audio profile flags (byte 15 of Feature 9 response).
    pub const PROFILE_FLAG_PENDING: u8 = 1 << 0;
    pub const PROFILE_FLAG_STREAMING: u8 = 1 << 1;
    pub const PROFILE_FLAG_MIC: u8 = 1 << 2;
    pub const PROFILE_FLAG_GAME_MODE_SUPPORTED: u8 = 1 << 3;

    /// Returns `true` when `buf` starts with a valid `APDG` v1 64-byte header for `report_id`.
    #[must_use]
    pub fn is_apdg_report(buf: &[u8], expected_report_id: u8) -> bool {
        buf.len() == PICO_REPORT_SIZE
            && buf[0] == expected_report_id
            && &buf[1..5] == MAGIC
            && buf[5] == VERSION
            && buf[6] == PICO_REPORT_SIZE as u8
    }

    fn check_header(
        buf: &[u8],
        expected_report_id: u8,
    ) -> Result<&[u8; PICO_REPORT_SIZE], ProtocolError> {
        if buf.len() != PICO_REPORT_SIZE {
            return Err(ProtocolError::InvalidLength {
                expected: PICO_REPORT_SIZE,
                actual: buf.len(),
            });
        }
        if buf[0] != expected_report_id {
            return Err(ProtocolError::InvalidReportId {
                expected: expected_report_id,
                actual: buf[0],
            });
        }
        if &buf[1..5] != MAGIC || buf[5] != VERSION || buf[6] != PICO_REPORT_SIZE as u8 {
            return Err(ProtocolError::UnknownValue {
                field: "apdg_header",
                value: u16::from(buf[5]),
            });
        }
        buf.try_into().map_err(|_| ProtocolError::InvalidLength {
            expected: PICO_REPORT_SIZE,
            actual: buf.len(),
        })
    }

    /// Decoded `APDG` v1 Report 2 status snapshot.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ApdgStatus {
        pub flags: u8,
        pub connection_generation: u32,
        pub selected_address: [u8; 6],
        pub listening_mode: Option<ListeningMode>,
        pub left_battery: Option<u8>,
        pub right_battery: Option<u8>,
        pub case_battery: Option<u8>,
        pub charging_components: u8,
        pub output_codec: Option<AudioCodec>,
        pub battery_ages_ms: [u32; 3],
        pub last_command_sequence: u32,
        pub last_command_result: u8,
        pub last_command_opcode: u8,
        pub capabilities: u16,
        pub present_components: u8,
        pub case_observed_components: u8,
    }

    impl ApdgStatus {
        #[must_use]
        pub const fn a2dp_connected(&self) -> bool {
            (self.flags & FLAG_A2DP_CONNECTED) != 0
        }

        #[must_use]
        pub const fn aacp_ready(&self) -> bool {
            (self.flags & FLAG_AACP_READY) != 0
        }

        #[must_use]
        pub const fn streaming(&self) -> bool {
            (self.flags & FLAG_STREAMING) != 0
        }

        #[must_use]
        pub const fn phone_connected(&self) -> bool {
            (self.flags & FLAG_PHONE_CONNECTED) != 0
        }

        #[must_use]
        pub const fn mic_active(&self) -> bool {
            (self.flags & FLAG_MIC_ACTIVE) != 0
        }

        #[must_use]
        pub const fn phone_pairing(&self) -> bool {
            (self.flags & FLAG_PHONE_PAIRING) != 0
        }

        #[must_use]
        pub const fn usb_playback(&self) -> bool {
            (self.flags & FLAG_USB_PLAYBACK) != 0
        }

        #[must_use]
        pub const fn has_capability(&self, bit: u16) -> bool {
            (self.capabilities & bit) != 0
        }

        #[must_use]
        pub fn selected_address_string(&self) -> Option<String> {
            if self.selected_address == [0u8; 6] {
                return None;
            }
            Some(format!(
                "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                self.selected_address[0],
                self.selected_address[1],
                self.selected_address[2],
                self.selected_address[3],
                self.selected_address[4],
                self.selected_address[5],
            ))
        }

        #[must_use]
        pub const fn left_charging(&self) -> bool {
            (self.charging_components & 1) != 0
        }

        #[must_use]
        pub const fn right_charging(&self) -> bool {
            (self.charging_components & 2) != 0
        }

        #[must_use]
        pub const fn case_charging(&self) -> bool {
            (self.charging_components & 4) != 0
        }
    }

    pub fn decode_codec(raw: u8) -> Option<AudioCodec> {
        match raw {
            1 => Some(AudioCodec::Sbc),
            2 => Some(AudioCodec::Aac),
            3 => Some(AudioCodec::AacEld),
            _ => None,
        }
    }

    pub const fn encode_codec(codec: AudioCodec) -> u8 {
        match codec {
            AudioCodec::Sbc => 1,
            AudioCodec::Aac => 2,
            AudioCodec::AacEld => 3,
        }
    }

    pub fn decode_listening_mode(raw: u8) -> Option<ListeningMode> {
        match raw {
            1 => Some(ListeningMode::Off),
            2 => Some(ListeningMode::NoiseCancellation),
            3 => Some(ListeningMode::Transparency),
            4 => Some(ListeningMode::Adaptive),
            _ => None,
        }
    }

    /// Decodes a 64-byte `APDG` v1 Report 2 status frame.
    pub fn decode_status(buf: &[u8]) -> Result<ApdgStatus, ProtocolError> {
        let buf = check_header(buf, REPORT_ID_CONTROL)?;
        let mut selected_address = [0u8; 6];
        selected_address.copy_from_slice(&buf[12..18]);
        let capabilities = u16::from_le_bytes([buf[42], buf[43]]);
        let present = buf[44];
        let has_presence_flags = (capabilities & CAP_BATTERY_FLAGS) != 0;
        let battery_opt = |raw: u8, mask: u8| -> Option<u8> {
            if raw > 100 {
                return None;
            }
            if has_presence_flags && (present & mask) == 0 {
                return None;
            }
            Some(raw)
        };
        Ok(ApdgStatus {
            flags: buf[7],
            connection_generation: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            selected_address,
            listening_mode: decode_listening_mode(buf[18]),
            left_battery: battery_opt(buf[19], 1),
            right_battery: battery_opt(buf[20], 2),
            case_battery: battery_opt(buf[21], 4),
            charging_components: buf[22],
            output_codec: decode_codec(buf[23]),
            battery_ages_ms: [
                u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]),
                u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]),
                u32::from_le_bytes([buf[32], buf[33], buf[34], buf[35]]),
            ],
            last_command_sequence: u32::from_le_bytes([buf[36], buf[37], buf[38], buf[39]]),
            last_command_result: buf[40],
            last_command_opcode: buf[41],
            capabilities,
            present_components: present,
            case_observed_components: buf[45],
        })
    }

    /// Encodes a 64-byte `APDG` v1 Report 2 command frame.
    #[must_use]
    pub fn encode_command(
        opcode: u8,
        generation: u32,
        selected_address: [u8; 6],
        command_sequence: u32,
        argument: u8,
    ) -> [u8; PICO_REPORT_SIZE] {
        let mut buf = [0u8; PICO_REPORT_SIZE];
        buf[0] = REPORT_ID_CONTROL;
        buf[1..5].copy_from_slice(MAGIC);
        buf[5] = VERSION;
        buf[6] = PICO_REPORT_SIZE as u8;
        buf[7] = opcode;
        buf[8..12].copy_from_slice(&generation.to_le_bytes());
        buf[12..18].copy_from_slice(&selected_address);
        buf[18..22].copy_from_slice(&command_sequence.to_le_bytes());
        buf[22] = argument;
        buf
    }

    /// Header of a 64-byte `APDG` v1 Report 3 RPC frame.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ApdgRpcHeader {
        pub operation: u8,
        pub connection_generation: u32,
        pub transaction_sequence: u32,
        pub total_length: u16,
        pub fragment_offset: u16,
        pub fragment_length: u8,
        pub response_phase: u8,
    }

    /// Encodes a 64-byte `APDG` v1 Report 3 RPC request frame.
    #[must_use]
    pub fn encode_rpc_frame(
        operation: u8,
        generation: u32,
        transaction_sequence: u32,
        total_length: u16,
        fragment_offset: u16,
        payload: &[u8],
    ) -> [u8; PICO_REPORT_SIZE] {
        let mut buf = [0u8; PICO_REPORT_SIZE];
        let frag_len = payload.len().min(MAX_FRAGMENT_LEN);
        buf[0] = REPORT_ID_RPC;
        buf[1..5].copy_from_slice(MAGIC);
        buf[5] = VERSION;
        buf[6] = PICO_REPORT_SIZE as u8;
        buf[7] = operation;
        buf[8..12].copy_from_slice(&generation.to_le_bytes());
        buf[12..16].copy_from_slice(&transaction_sequence.to_le_bytes());
        buf[16..18].copy_from_slice(&total_length.to_le_bytes());
        buf[18..20].copy_from_slice(&fragment_offset.to_le_bytes());
        buf[20] = frag_len as u8;
        buf[21] = 0;
        buf[22..22 + frag_len].copy_from_slice(&payload[..frag_len]);
        buf
    }

    /// Decodes a 64-byte `APDG` v1 Report 3 RPC response frame.
    pub fn decode_rpc_frame(buf: &[u8]) -> Result<(ApdgRpcHeader, &[u8]), ProtocolError> {
        let buf = check_header(buf, REPORT_ID_RPC)?;
        let frag_len = usize::from(buf[20]);
        if frag_len > MAX_FRAGMENT_LEN {
            return Err(ProtocolError::InvalidLength {
                expected: MAX_FRAGMENT_LEN,
                actual: frag_len,
            });
        }
        let header = ApdgRpcHeader {
            operation: buf[7],
            connection_generation: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            transaction_sequence: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            total_length: u16::from_le_bytes([buf[16], buf[17]]),
            fragment_offset: u16::from_le_bytes([buf[18], buf[19]]),
            fragment_length: buf[20],
            response_phase: buf[21],
        };
        Ok((header, &buf[22..22 + frag_len]))
    }

    /// Decoded 20-byte `audio_profile` response (Features 3, 4, 9).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ApdgAudioProfile {
        pub requested_codec: Option<AudioCodec>,
        pub actual_codec: Option<AudioCodec>,
        pub rate_mode: u8,
        pub requested_bitrate: u32,
        pub actual_bitrate: u32,
        pub game_mode_requested: bool,
        pub game_mode_state: u8,
        pub input_ownership: u8,
        pub flags: u8,
        pub delay_tenths_ms: Option<u16>,
        pub startup_priming_ms: u16,
    }

    impl ApdgAudioProfile {
        #[must_use]
        pub const fn game_mode_supported(&self) -> bool {
            (self.flags & PROFILE_FLAG_GAME_MODE_SUPPORTED) != 0
        }

        #[must_use]
        pub const fn game_mode_confirmed(&self) -> bool {
            self.game_mode_state == 3
        }

        #[must_use]
        pub fn delay_ms(&self) -> Option<f32> {
            self.delay_tenths_ms.map(|d| f32::from(d) / 10.0)
        }
    }

    pub fn decode_audio_profile(buf: &[u8]) -> Result<ApdgAudioProfile, ProtocolError> {
        if buf.len() != 20 || buf[0] != 1 {
            return Err(ProtocolError::InvalidLength {
                expected: 20,
                actual: buf.len(),
            });
        }
        let raw_delay = u16::from_le_bytes([buf[16], buf[17]]);
        Ok(ApdgAudioProfile {
            requested_codec: decode_codec(buf[1]),
            actual_codec: decode_codec(buf[2]),
            rate_mode: buf[3],
            requested_bitrate: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            actual_bitrate: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            game_mode_requested: buf[12] != 0,
            game_mode_state: buf[13],
            input_ownership: buf[14],
            flags: buf[15],
            delay_tenths_ms: (raw_delay != 0xFFFF && raw_delay > 0).then_some(raw_delay),
            startup_priming_ms: u16::from_le_bytes([buf[18], buf[19]]),
        })
    }

    /// Decoded 64-byte `performance` response (Feature 5).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ApdgPerformance {
        pub uptime_ms: u32,
        pub pcm_underflow_frames: u32,
        pub pcm_dropped_frames: u32,
        pub encoded_units: u32,
        pub last_encode_us: u32,
        pub max_encode_us: u32,
    }

    pub fn decode_performance(buf: &[u8]) -> Result<ApdgPerformance, ProtocolError> {
        if buf.len() != 64 || buf[0] != 1 {
            return Err(ProtocolError::InvalidLength {
                expected: 64,
                actual: buf.len(),
            });
        }
        let u32_at =
            |off: usize| u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        Ok(ApdgPerformance {
            uptime_ms: u32_at(4),
            pcm_underflow_frames: u32_at(20),
            pcm_dropped_frames: u32_at(24),
            encoded_units: u32_at(28),
            last_encode_us: u32_at(32),
            max_encode_us: u32_at(36),
        })
    }

    /// Decoded 6-byte `firmware_version` response (Feature 24).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ApdgFirmwareVersion {
        pub major: u8,
        pub minor: u8,
        pub patch: u16,
        pub variant: u8,
    }

    impl ApdgFirmwareVersion {
        #[must_use]
        pub fn display_string(&self) -> String {
            if self.variant == 1 {
                format!(
                    "AirPods Dongle v{}.{}.{} (radio)",
                    self.major, self.minor, self.patch
                )
            } else {
                format!(
                    "AirPods Dongle v{}.{}.{}",
                    self.major, self.minor, self.patch
                )
            }
        }
    }

    pub fn decode_firmware_version(buf: &[u8]) -> Result<ApdgFirmwareVersion, ProtocolError> {
        if buf.len() != 6 || buf[0] != 1 {
            return Err(ProtocolError::InvalidLength {
                expected: 6,
                actual: buf.len(),
            });
        }
        Ok(ApdgFirmwareVersion {
            major: buf[1],
            minor: buf[2],
            patch: u16::from_le_bytes([buf[3], buf[4]]),
            variant: buf[5],
        })
    }

    /// Decoded 32-byte `routing_status` response (Features 20 & 21).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ApdgRoutingStatus {
        pub flags: u8,
        pub takeover_stage: u8,
        pub intent_revision: u32,
        pub control_session: u32,
        pub peer_address: [u8; 6],
        pub last_action: u8,
    }

    impl ApdgRoutingStatus {
        #[must_use]
        pub const fn owned(&self) -> bool {
            (self.flags & ROUTING_OWNED) != 0
        }

        #[must_use]
        pub const fn released(&self) -> bool {
            (self.flags & ROUTING_RELEASED) != 0
        }
    }

    pub fn decode_routing_status(buf: &[u8]) -> Result<ApdgRoutingStatus, ProtocolError> {
        if buf.len() != 32 || buf[0] != 1 || buf[1] != 32 {
            return Err(ProtocolError::InvalidLength {
                expected: 32,
                actual: buf.len(),
            });
        }
        let mut peer_address = [0u8; 6];
        peer_address.copy_from_slice(&buf[12..18]);
        Ok(ApdgRoutingStatus {
            flags: buf[2],
            takeover_stage: buf[3],
            intent_revision: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            control_session: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            peer_address,
            last_action: buf[18],
        })
    }

    /// One 12-byte battery component observation inside Feature 28 (`battery_state`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ApdgBatteryComponent {
        pub level: Option<u8>,
        pub charging: bool,
        pub observed: bool,
    }

    /// Decoded 44-byte `battery_state` response (Feature 28).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ApdgBatteryState {
        pub control_session: u32,
        pub left: ApdgBatteryComponent,
        pub right: ApdgBatteryComponent,
        pub case: ApdgBatteryComponent,
    }

    pub fn decode_battery_state(buf: &[u8]) -> Result<ApdgBatteryState, ProtocolError> {
        if buf.len() != 44 || buf[0] != 1 || buf[1] != 44 || buf[2] != 3 {
            return Err(ProtocolError::InvalidLength {
                expected: 44,
                actual: buf.len(),
            });
        }
        let parse_comp = |off: usize| -> ApdgBatteryComponent {
            let raw_level = buf[off];
            let raw_status = buf[off + 1];
            let flags = buf[off + 2];
            let observed = (flags & 1) != 0;
            // Status 4 = disconnected; raw_level 255 = unavailable.
            let level = (observed && raw_level <= 100 && raw_status != 4).then_some(raw_level);
            let charging = level.is_some() && raw_status == 1;
            ApdgBatteryComponent {
                level,
                charging,
                observed,
            }
        };
        Ok(ApdgBatteryState {
            control_session: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            left: parse_comp(8),
            right: parse_comp(20),
            case: parse_comp(32),
        })
    }

    /// Decoded cached AACP DeviceInfo (`CACHED_MODEL_METADATA`, slot 1).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ApdgModelMetadata {
        pub device_name: Option<String>,
        pub model_number: Option<String>,
        pub firmware: Option<String>,
    }

    /// Borrowed `(age_ms, revision, raw_aacp_payload)` tuple returned by [`decode_cached_envelope`].
    pub type CachedEnvelope<'a> = (u32, u32, &'a [u8]);

    /// Unwraps an 8-byte `(age_ms, revision)` cached report envelope from `RPC_OP_READ_CACHED`.
    pub fn decode_cached_envelope(buf: &[u8]) -> Result<Option<CachedEnvelope<'_>>, ProtocolError> {
        if buf.is_empty() {
            return Ok(None);
        }
        if buf.len() < 9 {
            return Err(ProtocolError::InvalidLength {
                expected: 9,
                actual: buf.len(),
            });
        }
        let age_ms = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let revision = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        if revision == 0 {
            return Ok(None);
        }
        Ok(Some((age_ms, revision, &buf[8..])))
    }

    /// Extracts device name, Apple A-number (`model_number`), and firmware string from a raw
    /// AACP DeviceInfo packet (`04 00 04 00 1D 00 ...`) stored in cached slot 1.
    #[must_use]
    pub fn decode_cached_model_metadata(packet: &[u8]) -> Option<ApdgModelMetadata> {
        if packet.len() < 12 || &packet[..6] != b"\x04\x00\x04\x00\x1d\x00" {
            return None;
        }
        let mut fields = Vec::with_capacity(6);
        let mut at = 11usize;
        for _ in 0..6 {
            let rel_end = packet.get(at..)?.iter().position(|&b| b == 0)?;
            let s = std::str::from_utf8(&packet[at..at + rel_end]).ok()?.trim();
            fields.push(s.to_string());
            at += rel_end + 1;
        }
        let non_empty =
            |idx: usize| -> Option<String> { fields.get(idx).filter(|s| !s.is_empty()).cloned() };
        Some(ApdgModelMetadata {
            device_name: non_empty(0),
            model_number: non_empty(1),
            firmware: non_empty(4),
        })
    }

    #[must_use]
    pub fn payload_write_setting(control_id: u8, value: u32) -> [u8; 6] {
        let v = value.to_le_bytes();
        [FEAT_WRITE_SETTING, control_id, v[0], v[1], v[2], v[3]]
    }

    #[must_use]
    pub const fn payload_set_game_mode(enabled: bool) -> [u8; 2] {
        [FEAT_SET_GAME_MODE, if enabled { 1 } else { 0 }]
    }

    #[must_use]
    pub const fn payload_set_game_buffer(target_ms: u8) -> [u8; 2] {
        let clamped = if target_ms <= 22 {
            15
        } else if target_ms <= 45 {
            30
        } else {
            60
        };
        [FEAT_GAME_BUFFER, clamped]
    }

    #[must_use]
    pub fn payload_config_audio_profile(codec: AudioCodec, bitrate_bps: u32) -> [u8; 7] {
        let b = bitrate_bps.to_le_bytes();
        [
            FEAT_CONFIG_AUDIO_PROFILE,
            encode_codec(codec),
            0,
            b[0],
            b[1],
            b[2],
            b[3],
        ]
    }

    #[must_use]
    pub fn payload_routing_handover(acquire: bool, expected_revision: u32, nonce: u32) -> [u8; 10] {
        let rev = expected_revision.to_le_bytes();
        let n = nonce.max(1).to_le_bytes();
        [
            FEAT_REQUEST_ROUTING_HANDOVER,
            if acquire { 1 } else { 0 },
            rev[0],
            rev[1],
            rev[2],
            rev[3],
            n[0],
            n[1],
            n[2],
            n[3],
        ]
    }

    #[must_use]
    pub fn payload_restart_audio(request_id: u32) -> [u8; 6] {
        let r = request_id.max(1).to_le_bytes();
        [FEAT_RESTART_AUDIO, 1, r[0], r[1], r[2], r[3]]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apdg_report2_status_command_and_typed_features_round_trip() {
        use super::apdg::*;

        let mut raw = [0u8; 64];
        raw[0] = REPORT_ID_CONTROL;
        raw[1..5].copy_from_slice(MAGIC);
        raw[5] = VERSION;
        raw[6] = 64;
        raw[7] = FLAG_A2DP_CONNECTED | FLAG_AACP_READY | FLAG_STREAMING | FLAG_USB_PLAYBACK;
        raw[8..12].copy_from_slice(&42u32.to_le_bytes());
        raw[12..18].copy_from_slice(&[0x74, 0x77, 0x86, 0x5C, 0x2D, 0xFE]);
        raw[18] = 2; // ANC
        raw[19] = 85; // left
        raw[20] = 90; // right
        raw[21] = 70; // case (absent when cap 64 and mask bit 4 clear)
        raw[22] = 0x01; // left charging
        raw[23] = 3; // AAC-ELD
        raw[36..40].copy_from_slice(&7u32.to_le_bytes());
        raw[40] = RESULT_ACCEPTED;
        raw[41] = OP_RECONNECT_AIRPODS;
        raw[42..44].copy_from_slice(
            &(CAP_TYPED_FEATURES | CAP_BATTERY_FLAGS | CAP_EXPLICIT_HANDOVER).to_le_bytes(),
        );
        raw[44] = 0x03; // L + R present, case absent

        assert!(is_apdg_report(&raw, REPORT_ID_CONTROL));
        let st = decode_status(&raw).unwrap();
        assert!(st.a2dp_connected() && st.aacp_ready() && st.streaming() && st.usb_playback());
        assert_eq!(st.connection_generation, 42);
        assert_eq!(
            st.selected_address_string().as_deref(),
            Some("74:77:86:5C:2D:FE")
        );
        assert_eq!(st.listening_mode, Some(ListeningMode::NoiseCancellation));
        assert_eq!(st.left_battery, Some(85));
        assert_eq!(st.right_battery, Some(90));
        assert_eq!(st.case_battery, None);
        assert!(st.left_charging() && !st.right_charging());
        assert_eq!(st.output_codec, Some(AudioCodec::AacEld));

        let cmd = encode_command(OP_CHANGE_LISTENING_MODE, 42, st.selected_address, 8, 3);
        assert!(is_apdg_report(&cmd, REPORT_ID_CONTROL));
        assert_eq!(cmd[7], OP_CHANGE_LISTENING_MODE);
        assert_eq!(cmd[22], 3);

        let rpc = encode_rpc_frame(
            RPC_OP_TYPED_FEATURE,
            42,
            9,
            2,
            0,
            &payload_set_game_mode(true),
        );
        let (hdr, body) = decode_rpc_frame(&rpc).unwrap();
        assert_eq!(hdr.operation, RPC_OP_TYPED_FEATURE);
        assert_eq!(hdr.connection_generation, 42);
        assert_eq!(hdr.transaction_sequence, 9);
        assert_eq!(body, &[FEAT_SET_GAME_MODE, 1]);

        let mut prof = [0u8; 20];
        prof[0] = 1;
        prof[2] = 3; // AAC-ELD
        prof[8..12].copy_from_slice(&255_200u32.to_le_bytes());
        prof[12] = 1;
        prof[13] = 3; // confirmed
        prof[15] = PROFILE_FLAG_STREAMING | PROFILE_FLAG_GAME_MODE_SUPPORTED;
        prof[16..18].copy_from_slice(&305u16.to_le_bytes()); // 30.5 ms
        let dec_prof = decode_audio_profile(&prof).unwrap();
        assert_eq!(dec_prof.actual_codec, Some(AudioCodec::AacEld));
        assert_eq!(dec_prof.actual_bitrate, 255_200);
        assert!(dec_prof.game_mode_confirmed());
        assert!(dec_prof.game_mode_supported());
        assert_eq!(dec_prof.delay_ms(), Some(30.5));

        let fw = decode_firmware_version(&[1, 0, 1, 78, 0, 0]).unwrap();
        assert_eq!(fw.display_string(), "AirPods Dongle v0.1.78");

        let mut model_pkt = vec![0x04, 0x00, 0x04, 0x00, 0x1D, 0x00, 0, 0, 0, 0, 0];
        for s in [
            "Luke's AirPods Max #3",
            "A3184",
            "Apple Inc.",
            "SER123",
            "7E99",
            "0",
        ] {
            model_pkt.extend_from_slice(s.as_bytes());
            model_pkt.push(0);
        }
        let meta = decode_cached_model_metadata(&model_pkt).unwrap();
        assert_eq!(meta.device_name.as_deref(), Some("Luke's AirPods Max #3"));
        assert_eq!(meta.model_number.as_deref(), Some("A3184"));
        assert_eq!(meta.firmware.as_deref(), Some("7E99"));

        // Verify cross-codec wire compatibility with `AacpFrame::DeviceInfo`.
        let decoded_aacp = crate::aacp::AacpFrame::decode(&model_pkt).unwrap();
        let crate::aacp::AacpFrame::DeviceInfo(info) = decoded_aacp else {
            panic!("expected DeviceInfo");
        };
        assert_eq!(info.name.as_deref(), Some("Luke's AirPods Max #3"));
        assert_eq!(info.model_number.as_deref(), Some("A3184"));
        assert_eq!(info.firmware_version.as_deref(), Some("7E99"));
        let reencoded = crate::aacp::AacpFrame::DeviceInfo(info).encode();
        let roundtrip_meta = decode_cached_model_metadata(&reencoded).unwrap();
        assert_eq!(roundtrip_meta, meta);
    }

    #[test]
    fn usb_device_id_matching() {
        assert!(is_pico_device(0xCAFE, 0x4015));
        assert!(is_pico_device(0xCAFE, 0x4005));
        assert!(is_pico_device(0xCAFE, 0x5015));
        assert!(is_pico_device(0xCAFE, 0x5035));
        assert!(is_pico_device(0xCAFE, 0x5115));
        assert!(is_pico_device(0xCAFE, 0x6015));
        assert!(is_pico_device(0xCAFE, 0x6115));
        assert!(!is_pico_device(0xCAFE, 0x4099));
        assert!(!is_pico_device(0x1234, 0x4015));
    }

    #[test]
    fn round_trip_report2_commands_and_status() {
        let commands = [
            PicoCommand::GetStatus,
            PicoCommand::Connect {
                address: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
            },
            PicoCommand::Disconnect,
            PicoCommand::SetPairing { enabled: true },
            PicoCommand::SetListeningMode(ListeningMode::Adaptive),
            PicoCommand::SetAudioProfile(PicoAudioProfile {
                codec: AudioCodec::AacEld,
                latency_mode: LatencyMode::Gaming,
                target_ms: 30,
                eld_bitrate_kbps: 256,
            }),
            PicoCommand::SetVolume {
                volume_127: 90,
                muted: false,
            },
            PicoCommand::SetAudioOwnership { claim: true },
            PicoCommand::RestartStream,
            PicoCommand::SetHeartRate { enabled: true },
            PicoCommand::SelectTelemetryPage(PicoTelemetryPage::Performance),
            PicoCommand::Reset { bootloader: false },
        ];

        for (idx, cmd) in commands.iter().enumerate() {
            let seq = idx as u8;
            let raw = encode_report2_command(seq, cmd);
            assert_eq!(raw.len(), 64);
            let (dec_seq, dec_cmd) = decode_report2_command(&raw).unwrap();
            assert_eq!(dec_seq, seq);
            assert_eq!(&dec_cmd, cmd);
        }

        let status = PicoStatusReport {
            rpc_status: PicoRpcStatus::Ok,
            link_state: PicoLinkState::Streaming,
            profile: PicoAudioProfile {
                codec: AudioCodec::AacEld,
                latency_mode: LatencyMode::Gaming,
                target_ms: 30,
                eld_bitrate_kbps: 160,
            },
            listening_mode: ListeningMode::NoiseCancellation,
            left_battery: Some(92),
            right_battery: Some(88),
            case_battery: Some(74),
            left_charging: false,
            right_charging: false,
            case_charging: true,
            primary_ear: EarState::InEar,
            secondary_ear: EarState::InEar,
            audio_owned: true,
            muted: false,
            volume_127: 84,
            rssi_dbm: -49,
            paired_address: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
        };
        let raw_status = encode_report2_status(7, &status);
        let (seq, dec_status) = decode_report2_status(&raw_status).unwrap();
        assert_eq!(seq, 7);
        assert_eq!(dec_status, status);

        // Bitflip breaks CRC-16 check.
        let mut corrupt = raw_status;
        corrupt[11] ^= 0x01;
        assert!(matches!(
            decode_report2_status(&corrupt),
            Err(ProtocolError::ChecksumMismatch { .. })
        ));
    }

    #[test]
    fn round_trip_report3_telemetry_pages() {
        let perf = PicoTelemetryReport::Performance(PicoPerformanceReport {
            acl_p50_tenths_ms: 42,
            acl_p95_tenths_ms: 98,
            acl_max_tenths_ms: 145,
            bud_delay_tenths_ms: 165,
            tx_packets: 120_000,
            tx_drops: 3,
            underruns: 1,
            overruns: 0,
            usb_iso_errors: 2,
            rssi_dbm: -51,
            link_quality: 254,
            active_bitrate_kbps: 256,
            ring_fill_tenths_ms: 105,
        });
        assert_eq!(
            decode_report3(&encode_report3(1, &perf)).unwrap(),
            (1, perf)
        );

        let fw = PicoTelemetryReport::FirmwareVersion(PicoFirmwareVersion {
            major: 1,
            minor: 4,
            patch: 2,
            protocol_version: 2,
            capabilities: 0x0000_000F,
            git_hash: "a1b2c3d4".into(),
            board_name: "pico2w-cyw43".into(),
        });
        assert_eq!(decode_report3(&encode_report3(2, &fw)).unwrap(), (2, fw));

        let cached = PicoTelemetryReport::CachedModelAndEar(PicoCachedModelEarReport {
            model_pid: 0x2027,
            model_number: "A3063".into(),
            device_name: "Luke's AirPods Pro 3".into(),
            primary_ear: EarState::InEar,
            secondary_ear: EarState::InEar,
            lid_open: false,
            left_battery: Some(90),
            right_battery: Some(85),
            case_battery: Some(70),
            charging_mask: 0x04,
            heart_rate_bpm: Some(74),
            heart_rate_confidence: 92,
        });
        assert_eq!(
            decode_report3(&encode_report3(3, &cached)).unwrap(),
            (3, cached)
        );
    }

    #[test]
    fn report_validation_rejects_wrong_length_and_report_id() {
        assert!(matches!(
            decode_report2_command(&[0x02; 16]),
            Err(ProtocolError::InvalidLength {
                expected: 64,
                actual: 16
            })
        ));
        let r2 = encode_report2_command(1, &PicoCommand::GetStatus);
        assert!(matches!(
            decode_report3(&r2),
            Err(ProtocolError::InvalidReportId {
                expected: 0x03,
                actual: 0x02
            })
        ));
    }
}
