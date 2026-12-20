//! Apple Accessory Control Protocol (AACP / AAP) over Classic Bluetooth L2CAP PSM `0x1001`.
//!
//! Pure-Rust encoder and decoder covering session handshake, feature/notification
//! activation, listening modes, Pro 2/3 acoustic controls, device rename, ear
//! detection, battery reporting, audio source & connected devices, device metadata,
//! Game Mode jitter buffer (`0x0B`), audio ownership claim/release, AirPods Pro 3
//! heart-rate sensor control, IMU (`0x0017` / `RtBuddy` `devmotion6` Q15) streaming,
//! and native H2 head-gesture events.

use serde::{Deserialize, Serialize};

use crate::error::ProtocolError;
use crate::motion::Quaternion;

/// L2CAP Protocol/Service Multiplexer for Apple Accessory Control Protocol.
pub const AACP_L2CAP_PSM: u16 = 0x1001;

/// Standard 4-byte AACP frame header prefix (`04 00 04 00`).
pub const AACP_HEADER: [u8; 4] = [0x04, 0x00, 0x04, 0x00];

/// Special 4-byte header used by the initial AACP handshake frame (`00 00 04 00`).
pub const AACP_HANDSHAKE_HEADER: [u8; 4] = [0x00, 0x00, 0x04, 0x00];

/// Two-byte magic prefix for `RtBuddy` `devmotion6` IMU packets (`"DM"`).
pub const DEVMOTION6_MAGIC: [u8; 2] = [0x44, 0x4D];

/// Supported `RtBuddy` `devmotion6` frame format version.
pub const DEVMOTION6_VERSION: u8 = 0x01;

/// Fixed byte length of a framed `RtBuddy` `devmotion6` IMU telemetry sample.
pub const DEVMOTION6_FRAME_LEN: usize = 30;

/// AACP opcodes (little-endian `u16` immediately following the 4-byte header).
pub mod opcode {
    pub const HANDSHAKE: u16 = 0x0001;
    pub const BATTERY_INFO: u16 = 0x0004;
    pub const EAR_DETECTION: u16 = 0x0006;
    pub const CONTROL_COMMAND: u16 = 0x0009;
    pub const AUDIO_SOURCE: u16 = 0x000E;
    pub const REQUEST_NOTIFICATIONS: u16 = 0x000F;
    pub const IMU_CONTROL: u16 = 0x0017;
    pub const IMU_DATA: u16 = 0x0018;
    pub const RENAME_DEVICE: u16 = 0x001A;
    pub const DEVICE_INFO: u16 = 0x001D;
    pub const AUDIO_OWNERSHIP: u16 = 0x001E;
    pub const CONNECTED_DEVICES: u16 = 0x002E;
    pub const FEATURE_ENABLE: u16 = 0x004D;
    pub const HEAD_GESTURE_CONTROL: u16 = 0x004E;
    pub const HEAD_GESTURE_EVENT: u16 = 0x004F;
    pub const HEART_RATE_CONTROL: u16 = 0x0052;
    pub const HEART_RATE_DATA: u16 = 0x0053;
}

/// Control command selectors used inside opcode `0x0009`.
pub mod control_selector {
    /// Connection / audio routing ownership (`0x06`: `0x01` = own, `0x00` = release).
    pub const OWNS_CONNECTION: u8 = 0x06;
    /// Game Mode / low-latency jitter buffer target (`0x0B`).
    pub const GAME_MODE_JITTER: u8 = 0x0B;
    /// Listening mode (Off / ANC / Transparency / Adaptive).
    pub const LISTENING_MODE: u8 = 0x0D;
    /// Personalized Volume / Adaptive Volume toggle (`0x26`).
    pub const PERSONALIZED_VOLUME: u8 = 0x26;
    /// Conversation Awareness toggle (`0x28`).
    pub const CONVERSATION_AWARENESS: u8 = 0x28;
    /// Adaptive Audio noise level (`0x2E`, `0..=100`).
    pub const ADAPTIVE_NOISE_LEVEL: u8 = 0x2E;
    /// Allow switching listening mode to Off (`0x34`).
    pub const ALLOW_OFF_MODE: u8 = 0x34;
    /// Loud Sound Reduction / PPE hearing protection toggle (`0x37`).
    pub const LOUD_SOUND_REDUCTION: u8 = 0x37;
}

/// Active noise control / listening mode supported by AirPods.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListeningMode {
    #[default]
    Off,
    #[serde(alias = "anc")]
    NoiseCancellation,
    Transparency,
    Adaptive,
}

impl ListeningMode {
    /// Encodes the listening mode to its AACP control value byte.
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Off => 0x01,
            Self::NoiseCancellation => 0x02,
            Self::Transparency => 0x03,
            Self::Adaptive => 0x04,
        }
    }

    /// Decodes an AACP control value byte into a [`ListeningMode`].
    pub fn from_wire(value: u8) -> Result<Self, ProtocolError> {
        match value {
            0x01 => Ok(Self::Off),
            0x02 => Ok(Self::NoiseCancellation),
            0x03 => Ok(Self::Transparency),
            0x04 => Ok(Self::Adaptive),
            other => Err(ProtocolError::UnknownValue {
                field: "listening_mode",
                value: u16::from(other),
            }),
        }
    }
}

/// Wearing state reported by AACP ear-detection notifications (`0x0006`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EarState {
    InEar,
    OutOfEar,
    InCase,
    #[default]
    Disconnected,
}

impl EarState {
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::InEar => 0x00,
            Self::OutOfEar => 0x01,
            Self::InCase => 0x02,
            Self::Disconnected => 0x03,
        }
    }

    pub fn from_wire(value: u8) -> Result<Self, ProtocolError> {
        match value {
            0x00 => Ok(Self::InEar),
            0x01 => Ok(Self::OutOfEar),
            0x02 => Ok(Self::InCase),
            0x03 => Ok(Self::Disconnected),
            other => Err(ProtocolError::UnknownValue {
                field: "ear_state",
                value: u16::from(other),
            }),
        }
    }
}

/// Dual-bud ear-detection update from opcode `0x0006`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EarDetection {
    pub primary: EarState,
    pub secondary: EarState,
}

impl EarDetection {
    /// Returns `true` if at least one bud (or over-ear headset) is worn.
    #[must_use]
    pub const fn any_in_ear(self) -> bool {
        matches!(self.primary, EarState::InEar) || matches!(self.secondary, EarState::InEar)
    }

    /// Returns `true` if both primary and secondary buds are worn.
    #[must_use]
    pub const fn both_in_ear(self) -> bool {
        matches!(self.primary, EarState::InEar) && matches!(self.secondary, EarState::InEar)
    }
}

/// Battery component identifier inside opcode `0x0004`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatteryComponent {
    Single,
    Right,
    Left,
    Case,
}

impl BatteryComponent {
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Single => 0x01,
            Self::Right => 0x02,
            Self::Left => 0x04,
            Self::Case => 0x08,
        }
    }

    pub fn from_wire(value: u8) -> Result<Self, ProtocolError> {
        match value {
            0x01 => Ok(Self::Single),
            0x02 => Ok(Self::Right),
            0x04 => Ok(Self::Left),
            0x08 => Ok(Self::Case),
            other => Err(ProtocolError::UnknownValue {
                field: "battery_component",
                value: u16::from(other),
            }),
        }
    }
}

/// Charging status reported per battery component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatteryChargeStatus {
    Charging,
    Discharging,
    Disconnected,
    Unknown(u8),
}

impl BatteryChargeStatus {
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Charging => 0x01,
            Self::Discharging => 0x02,
            Self::Disconnected => 0x04,
            Self::Unknown(v) => v,
        }
    }

    #[must_use]
    pub const fn from_wire(value: u8) -> Self {
        match value {
            0x01 => Self::Charging,
            0x02 => Self::Discharging,
            0x04 => Self::Disconnected,
            other => Self::Unknown(other),
        }
    }

    #[must_use]
    pub const fn is_charging(self) -> bool {
        matches!(self, Self::Charging)
    }
}

/// Single component entry inside an AACP battery notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatteryEntry {
    pub component: BatteryComponent,
    /// Battery percentage (`0..=100`), or `0xFF` when disconnected/unavailable.
    pub level: u8,
    pub status: BatteryChargeStatus,
}

impl BatteryEntry {
    /// Returns `Some(0..=100)` when valid and connected, or `None` if disconnected/unknown.
    #[must_use]
    pub const fn percentage(self) -> Option<u8> {
        if matches!(self.status, BatteryChargeStatus::Disconnected) || self.level > 100 {
            None
        } else {
            Some(self.level)
        }
    }
}

/// Audio source activity classification reported by opcode `0x000E`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioSourceType {
    /// `SOURCE_NONE` (`0x00`): no active audio stream (also emitted during local AVDTP suspend).
    #[default]
    None,
    /// `SOURCE_CALL` (`0x01`): active phone or voice call (HFP/SCO).
    Call,
    /// `SOURCE_MEDIA` (`0x02`): active media playback (A2DP).
    Media,
    Unknown(u8),
}

impl AudioSourceType {
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::None => 0x00,
            Self::Call => 0x01,
            Self::Media => 0x02,
            Self::Unknown(v) => v,
        }
    }

    #[must_use]
    pub const fn from_wire(value: u8) -> Self {
        match value {
            0x00 => Self::None,
            0x01 => Self::Call,
            0x02 => Self::Media,
            other => Self::Unknown(other),
        }
    }
}

/// Active audio source notification (`0x000E`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioSourceInfo {
    /// Classic Bluetooth address (`BD_ADDR`, canonical big-endian order `[AA, BB, CC, DD, EE, FF]`).
    pub mac: [u8; 6],
    pub source_type: AudioSourceType,
}

impl AudioSourceInfo {
    #[must_use]
    pub fn mac_string(&self) -> String {
        format_mac(&self.mac)
    }
}

/// Connected peer entry inside opcode `0x002E`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectedDeviceInfo {
    pub mac: [u8; 6],
    pub audio_state: AudioSourceType,
    pub info_flags: u8,
}

/// Parsed device metadata fields from opcode `0x001D`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub name: Option<String>,
    pub model_number: Option<String>,
    pub manufacturer: Option<String>,
    pub serial_number: Option<String>,
    pub firmware_version: Option<String>,
    pub hardware_version: Option<String>,
    pub left_serial: Option<String>,
    pub right_serial: Option<String>,
    pub case_firmware: Option<String>,
}

/// Default normal/Eco bud jitter buffer in milliseconds (`150 ms`).
pub const DEFAULT_NORMAL_JITTER_MS: u16 = 150;
/// Minimum clamped low-latency jitter buffer target in milliseconds (`15 ms`).
pub const MIN_JITTER_BUFFER_MS: u16 = 15;
/// Maximum clamped low-latency jitter buffer target in milliseconds (`250 ms`).
pub const MAX_JITTER_BUFFER_MS: u16 = 250;

/// Effective AACP `0x0B` (`JITTER_BUFFER`) target in milliseconds:
/// `target_ms.clamp(15, 250)` when low-latency mode is enabled, or `150` when off/Eco.
#[must_use]
pub const fn effective_aacp_jitter_ms(enabled: bool, target_ms: u16) -> u16 {
    if !enabled {
        DEFAULT_NORMAL_JITTER_MS
    } else if target_ms < MIN_JITTER_BUFFER_MS {
        MIN_JITTER_BUFFER_MS
    } else if target_ms > MAX_JITTER_BUFFER_MS {
        MAX_JITTER_BUFFER_MS
    } else {
        target_ms
    }
}

/// Game Mode / low-latency jitter buffer control payload (selector `0x0B`).
///
/// AirPods H2 firmware accepts a little-endian `u32` target in milliseconds
/// (`struct.pack("<I", target_ms)`): e.g. `30` (Gaming), `60` (Balanced), or `150` (normal/Eco).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameModeJitterConfig {
    /// Target bud jitter buffer in milliseconds (e.g., `30`, `60`, `150`).
    pub target_ms: u16,
}

impl GameModeJitterConfig {
    /// Constructs a jitter buffer target for the requested low-latency toggle and millisecond goal.
    #[must_use]
    pub const fn new(enabled: bool, target_ms: u16) -> Self {
        Self {
            target_ms: effective_aacp_jitter_ms(enabled, target_ms),
        }
    }

    /// Returns `true` when this target asks the headset for a low-latency (< 150 ms) buffer.
    #[must_use]
    pub const fn is_low_latency(self) -> bool {
        self.target_ms < DEFAULT_NORMAL_JITTER_MS
    }
}

/// Encodes Apple's AACP `0x0B` (`GAME_MODE_JITTER`) control frame using the little-endian `u32`
/// millisecond payload accepted by AirPods H2 firmware (`30` Gaming, `60` Balanced, `150` Eco/Off).
#[must_use]
pub fn encode_aacp_jitter_buffer_ms(enabled: bool, target_ms: u16) -> Vec<u8> {
    AacpFrame::set_game_mode_jitter(GameModeJitterConfig::new(enabled, target_ms)).encode()
}

/// Audio routing ownership command (claim vs release).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioOwnershipAction {
    Claim,
    Release,
}

impl AudioOwnershipAction {
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Claim => 0x01,
            Self::Release => 0x02,
        }
    }

    pub fn from_wire(value: u8) -> Result<Self, ProtocolError> {
        match value {
            0x01 => Ok(Self::Claim),
            0x02 => Ok(Self::Release),
            other => Err(ProtocolError::UnknownValue {
                field: "audio_ownership_action",
                value: u16::from(other),
            }),
        }
    }
}

/// Native H2 on-chip head gesture classification (`Nod` or `Shake`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeHeadGesture {
    Nod,
    Shake,
}

impl NativeHeadGesture {
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Nod => 0x01,
            Self::Shake => 0x02,
        }
    }

    pub fn from_wire(value: u8) -> Result<Self, ProtocolError> {
        match value {
            0x01 => Ok(Self::Nod),
            0x02 => Ok(Self::Shake),
            other => Err(ProtocolError::UnknownValue {
                field: "head_gesture",
                value: u16::from(other),
            }),
        }
    }
}

/// Native H2 head-gesture notification emitted over AACP (`0x004F`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadGestureNotification {
    pub gesture: NativeHeadGesture,
    /// On-chip classifier confidence (`0..=100`).
    pub confidence: u8,
    pub sequence: u16,
}

const DM6_FLAG_QUAT_VALID: u8 = 0x01;
const DM6_FLAG_ACCEL_VALID: u8 = 0x02;
const DM6_FLAG_GYRO_VALID: u8 = 0x04;

/// Decoded `RtBuddy` `devmotion6` fixed-point IMU telemetry sample.
///
/// - Quaternion components are stored in signed Q15 fixed-point (`1.0 == 32768`, clamped to `i16`).
/// - Accelerometer components are stored in signed Q12 g (`1.0 g == 4096`).
/// - Gyroscope angular velocity components are stored in signed Q4 deg/s (`1.0 deg/s == 16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevMotion6Sample {
    pub flags: u8,
    pub qw_q15: i16,
    pub qx_q15: i16,
    pub qy_q15: i16,
    pub qz_q15: i16,
    pub ax_q12: i16,
    pub ay_q12: i16,
    pub az_q12: i16,
    pub gx_q4: i16,
    pub gy_q4: i16,
    pub gz_q4: i16,
    pub sequence: u16,
    pub timestamp_us: u32,
}

fn float_to_q(value: f32, scale: f32) -> i16 {
    if !value.is_finite() {
        return 0;
    }
    (value * scale)
        .round()
        .clamp(f32::from(i16::MIN), f32::from(i16::MAX)) as i16
}

impl DevMotion6Sample {
    /// Builds a Q15/Q12/Q4 fixed-point `devmotion6` sample from floating-point pose and IMU values.
    #[must_use]
    pub fn from_imu(
        quat: Quaternion,
        accel_g: [f32; 3],
        gyro_dps: [f32; 3],
        sequence: u16,
        timestamp_us: u32,
    ) -> Self {
        let q = quat.normalized();
        Self {
            flags: DM6_FLAG_QUAT_VALID | DM6_FLAG_ACCEL_VALID | DM6_FLAG_GYRO_VALID,
            qw_q15: float_to_q(q.w, 32_767.0),
            qx_q15: float_to_q(q.x, 32_767.0),
            qy_q15: float_to_q(q.y, 32_767.0),
            qz_q15: float_to_q(q.z, 32_767.0),
            ax_q12: float_to_q(accel_g[0], 4_096.0),
            ay_q12: float_to_q(accel_g[1], 4_096.0),
            az_q12: float_to_q(accel_g[2], 4_096.0),
            gx_q4: float_to_q(gyro_dps[0], 16.0),
            gy_q4: float_to_q(gyro_dps[1], 16.0),
            gz_q4: float_to_q(gyro_dps[2], 16.0),
            sequence,
            timestamp_us,
        }
    }

    /// Returns `true` if quaternion components are marked valid.
    #[must_use]
    pub const fn has_quaternion(&self) -> bool {
        (self.flags & DM6_FLAG_QUAT_VALID) != 0
    }

    /// Returns `true` if accelerometer components are marked valid.
    #[must_use]
    pub const fn has_accel(&self) -> bool {
        (self.flags & DM6_FLAG_ACCEL_VALID) != 0
    }

    /// Returns `true` if gyroscope components are marked valid.
    #[must_use]
    pub const fn has_gyro(&self) -> bool {
        (self.flags & DM6_FLAG_GYRO_VALID) != 0
    }

    /// Converts Q15 quaternion components into a unit [`Quaternion`].
    #[must_use]
    pub fn quaternion(&self) -> Quaternion {
        Quaternion {
            w: f32::from(self.qw_q15) / 32_767.0,
            x: f32::from(self.qx_q15) / 32_767.0,
            y: f32::from(self.qy_q15) / 32_767.0,
            z: f32::from(self.qz_q15) / 32_767.0,
        }
        .normalized()
    }

    /// Converts Q12 accelerometer components into `[ax, ay, az]` in standard gravity (`g`).
    #[must_use]
    pub fn accel_g(&self) -> [f32; 3] {
        [
            f32::from(self.ax_q12) / 4_096.0,
            f32::from(self.ay_q12) / 4_096.0,
            f32::from(self.az_q12) / 4_096.0,
        ]
    }

    /// Converts Q4 gyroscope components into `[gx, gy, gz]` in degrees per second (`deg/s`).
    #[must_use]
    pub fn gyro_dps(&self) -> [f32; 3] {
        [
            f32::from(self.gx_q4) / 16.0,
            f32::from(self.gy_q4) / 16.0,
            f32::from(self.gz_q4) / 16.0,
        ]
    }
}

/// Encodes a [`DevMotion6Sample`] into a 30-byte `RtBuddy` `devmotion6` binary frame.
#[must_use]
pub fn encode_devmotion6_sample(sample: &DevMotion6Sample) -> [u8; DEVMOTION6_FRAME_LEN] {
    let mut out = [0u8; DEVMOTION6_FRAME_LEN];
    out[0..2].copy_from_slice(&DEVMOTION6_MAGIC);
    out[2] = DEVMOTION6_VERSION;
    out[3] = sample.flags;
    out[4..6].copy_from_slice(&sample.qw_q15.to_le_bytes());
    out[6..8].copy_from_slice(&sample.qx_q15.to_le_bytes());
    out[8..10].copy_from_slice(&sample.qy_q15.to_le_bytes());
    out[10..12].copy_from_slice(&sample.qz_q15.to_le_bytes());
    out[12..14].copy_from_slice(&sample.ax_q12.to_le_bytes());
    out[14..16].copy_from_slice(&sample.ay_q12.to_le_bytes());
    out[16..18].copy_from_slice(&sample.az_q12.to_le_bytes());
    out[18..20].copy_from_slice(&sample.gx_q4.to_le_bytes());
    out[20..22].copy_from_slice(&sample.gy_q4.to_le_bytes());
    out[22..24].copy_from_slice(&sample.gz_q4.to_le_bytes());
    out[24..26].copy_from_slice(&sample.sequence.to_le_bytes());
    out[26..30].copy_from_slice(&sample.timestamp_us.to_le_bytes());
    out
}

/// Decodes a 30-byte `RtBuddy` `devmotion6` IMU telemetry frame.
pub fn decode_devmotion6_sample(bytes: &[u8]) -> Result<DevMotion6Sample, ProtocolError> {
    if bytes.len() < DEVMOTION6_FRAME_LEN {
        return Err(ProtocolError::FrameTooShort {
            expected: DEVMOTION6_FRAME_LEN,
            actual: bytes.len(),
        });
    }
    if bytes[0..2] != DEVMOTION6_MAGIC {
        return Err(ProtocolError::InvalidHeader {
            expected: "devmotion6 magic 'DM' [0x44, 0x4D]",
        });
    }
    if bytes[2] != DEVMOTION6_VERSION {
        return Err(ProtocolError::UnknownValue {
            field: "devmotion6_version",
            value: u16::from(bytes[2]),
        });
    }
    Ok(DevMotion6Sample {
        flags: bytes[3],
        qw_q15: i16::from_le_bytes([bytes[4], bytes[5]]),
        qx_q15: i16::from_le_bytes([bytes[6], bytes[7]]),
        qy_q15: i16::from_le_bytes([bytes[8], bytes[9]]),
        qz_q15: i16::from_le_bytes([bytes[10], bytes[11]]),
        ax_q12: i16::from_le_bytes([bytes[12], bytes[13]]),
        ay_q12: i16::from_le_bytes([bytes[14], bytes[15]]),
        az_q12: i16::from_le_bytes([bytes[16], bytes[17]]),
        gx_q4: i16::from_le_bytes([bytes[18], bytes[19]]),
        gy_q4: i16::from_le_bytes([bytes[20], bytes[21]]),
        gz_q4: i16::from_le_bytes([bytes[22], bytes[23]]),
        sequence: u16::from_le_bytes([bytes[24], bytes[25]]),
        timestamp_us: u32::from_le_bytes([bytes[26], bytes[27], bytes[28], bytes[29]]),
    })
}

fn encode_aacp_bool(enabled: bool) -> u8 {
    if enabled {
        0x01
    } else {
        0x02
    }
}

fn decode_aacp_bool(value: u8) -> Result<bool, ProtocolError> {
    match value {
        0x01 => Ok(true),
        0x00 | 0x02 => Ok(false),
        other => Err(ProtocolError::UnknownValue {
            field: "aacp_bool",
            value: u16::from(other),
        }),
    }
}

/// Decoded or constructible AACP frame transmitted over L2CAP PSM `0x1001`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AacpFrame {
    /// Initial session handshake (`00 00 04 00 01 00 02 00 ...`).
    Handshake,
    /// Enable asynchronous notifications bitmask (`0x000F`).
    RequestNotifications { mask: u32 },
    /// Enable extended AACP feature flags (`0x004D`).
    FeatureEnable { flags: u32 },
    /// Listening mode control (`0x0009`, selector `0x0D`).
    ListeningMode(ListeningMode),
    /// Game Mode / jitter buffer control (`0x0009`, selector `0x0B`).
    GameModeJitter(GameModeJitterConfig),
    /// Allow switching listening mode to Off (`0x0009`, selector `0x1A`).
    AllowOffMode { enabled: bool },
    /// Personalized Volume toggle (`0x0009`, selector `0x20`).
    PersonalizedVolume { enabled: bool },
    /// Loud Sound Reduction toggle (`0x0009`, selector `0x26`).
    LoudSoundReduction { enabled: bool },
    /// Conversation Awareness toggle (`0x0009`, selector `0x28`).
    ConversationAwareness { enabled: bool },
    /// Adaptive Audio noise control level (`0x0009`, selector `0x2E`, `0..=100`).
    AdaptiveNoiseLevel { level: u8 },
    /// Generic control command (`0x0009`) for other selectors.
    ControlCommand { selector: u8, values: [u8; 4] },
    /// Rename AirPods friendly device name (`0x001A`).
    RenameDevice { name: String },
    /// Start/stop `devmotion6` IMU streaming (`0x0017`).
    ImuControl { enabled: bool, rate_hz: u8 },
    /// Raw `RtBuddy` `devmotion6` IMU sample payload (`0x0018`).
    ImuData(Vec<u8>),
    /// Enable/disable native H2 on-chip head gestures (`0x004E`).
    HeadGestureControl { enabled: bool },
    /// Native H2 on-chip head-gesture notification (`0x004F`).
    HeadGestureEvent(HeadGestureNotification),
    /// Dual-bud ear-detection update (`0x0006`).
    EarDetection(EarDetection),
    /// Battery snapshot across pods/case (`0x0004`).
    BatteryInfo(Vec<BatteryEntry>),
    /// Active audio source notification (`0x000E`).
    AudioSource(AudioSourceInfo),
    /// Connected Apple/host devices list (`0x002E`).
    ConnectedDevices(Vec<ConnectedDeviceInfo>),
    /// Device metadata string fields (`0x001D`).
    DeviceInfo(DeviceInfo),
    /// Claim or release active audio ownership (`0x001E`).
    AudioOwnership {
        action: AudioOwnershipAction,
        host_mac: [u8; 6],
    },
    /// Start (`true`) or stop (`false`) optical PPG heart-rate telemetry (`0x0052`).
    HeartRateControl { enabled: bool },
    /// Raw optical PPG `RtBuddy` telemetry payload (`0x0053`).
    HeartRateData(Vec<u8>),
    /// Unrecognized opcode preserved verbatim for forward compatibility.
    Unknown { opcode: u16, payload: Vec<u8> },
}

impl AacpFrame {
    /// Constructs the initial AACP handshake frame.
    #[must_use]
    pub const fn handshake() -> Self {
        Self::Handshake
    }

    /// Constructs a notification-enable frame (`0xFFFF_FFFF` enables all standard notifications).
    #[must_use]
    pub const fn request_notifications(mask: u32) -> Self {
        Self::RequestNotifications { mask }
    }

    /// Constructs a feature-enable frame (`0x004D`).
    #[must_use]
    pub const fn enable_features(flags: u32) -> Self {
        Self::FeatureEnable { flags }
    }

    /// Constructs a listening-mode change command (`0x0009` / `0x0D`).
    #[must_use]
    pub const fn set_listening_mode(mode: ListeningMode) -> Self {
        Self::ListeningMode(mode)
    }

    /// Constructs a Game Mode jitter-buffer command (`0x0009` / `0x0B`).
    #[must_use]
    pub const fn set_game_mode_jitter(config: GameModeJitterConfig) -> Self {
        Self::GameModeJitter(config)
    }

    /// Constructs a Conversation Awareness toggle command (`0x0009` / `0x28`).
    #[must_use]
    pub const fn set_conversation_awareness(enabled: bool) -> Self {
        Self::ConversationAwareness { enabled }
    }

    /// Constructs an Adaptive Audio noise level command (`0x0009` / `0x2E`, clamped `0..=100`).
    #[must_use]
    pub const fn set_adaptive_noise_level(level: u8) -> Self {
        Self::AdaptiveNoiseLevel {
            level: if level > 100 { 100 } else { level },
        }
    }

    /// Constructs a Personalized Volume toggle command (`0x0009` / `0x20`).
    #[must_use]
    pub const fn set_personalized_volume(enabled: bool) -> Self {
        Self::PersonalizedVolume { enabled }
    }

    /// Constructs a Loud Sound Reduction toggle command (`0x0009` / `0x26`).
    #[must_use]
    pub const fn set_loud_sound_reduction(enabled: bool) -> Self {
        Self::LoudSoundReduction { enabled }
    }

    /// Constructs an Allow Off Listening Mode toggle command (`0x0009` / `0x1A`).
    #[must_use]
    pub const fn set_allow_off_mode(enabled: bool) -> Self {
        Self::AllowOffMode { enabled }
    }

    /// Constructs a device rename command (`0x001A`).
    #[must_use]
    pub fn rename_device(name: &str) -> Self {
        Self::RenameDevice {
            name: name.to_owned(),
        }
    }

    /// Starts `devmotion6` IMU streaming at default `100 Hz` (`0x0017`).
    #[must_use]
    pub const fn start_imu() -> Self {
        Self::ImuControl {
            enabled: true,
            rate_hz: 100,
        }
    }

    /// Starts `devmotion6` IMU streaming at a target rate in Hz (`25..=100 Hz`, `0x0017`).
    #[must_use]
    pub const fn start_imu_with_rate(rate_hz: u8) -> Self {
        let clamped = if rate_hz < 25 {
            25
        } else if rate_hz > 100 {
            100
        } else {
            rate_hz
        };
        Self::ImuControl {
            enabled: true,
            rate_hz: clamped,
        }
    }

    /// Stops `devmotion6` IMU streaming (`0x0017`).
    #[must_use]
    pub const fn stop_imu() -> Self {
        Self::ImuControl {
            enabled: false,
            rate_hz: 0,
        }
    }

    /// Wraps a [`DevMotion6Sample`] into an `AacpFrame::ImuData` (`0x0018`).
    #[must_use]
    pub fn imu_sample(sample: &DevMotion6Sample) -> Self {
        Self::ImuData(encode_devmotion6_sample(sample).to_vec())
    }

    /// Enables or disables native H2 on-chip head-gesture detection (`0x004E`).
    #[must_use]
    pub const fn set_head_gestures_enabled(enabled: bool) -> Self {
        Self::HeadGestureControl { enabled }
    }

    /// Constructs a Control Command (`0x0009`, selector `0x06`) asserting or releasing
    /// Apple AACP connection ownership (`0x01` = own, `0x00` = release).
    ///
    /// Prefer this over [`Self::claim_audio_ownership`] (`0x001E`), which is not a valid
    /// ownership command on AirPods Max (USB-C) and can stall the ACL link.
    #[must_use]
    pub const fn set_owns_connection(owns: bool) -> Self {
        Self::ControlCommand {
            selector: control_selector::OWNS_CONNECTION,
            values: [if owns { 0x01 } else { 0x00 }, 0, 0, 0],
        }
    }

    /// Constructs a legacy `0x001E` audio ownership claim frame for `host_mac`.
    ///
    /// Prefer [`Self::set_owns_connection`] (`0x0009` / selector `0x06`) for live AirPods hosts.
    #[must_use]
    pub const fn claim_audio_ownership(host_mac: [u8; 6]) -> Self {
        Self::AudioOwnership {
            action: AudioOwnershipAction::Claim,
            host_mac,
        }
    }

    /// Constructs an audio ownership release frame for `host_mac`.
    #[must_use]
    pub const fn release_audio_ownership(host_mac: [u8; 6]) -> Self {
        Self::AudioOwnership {
            action: AudioOwnershipAction::Release,
            host_mac,
        }
    }

    /// Constructs a command starting AirPods Pro 3 optical PPG heart-rate streaming.
    #[must_use]
    pub const fn start_heart_rate() -> Self {
        Self::HeartRateControl { enabled: true }
    }

    /// Constructs a command stopping AirPods Pro 3 optical PPG heart-rate streaming.
    #[must_use]
    pub const fn stop_heart_rate() -> Self {
        Self::HeartRateControl { enabled: false }
    }

    /// Encodes the frame into L2CAP payload bytes ready for PSM `0x1001`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Handshake => vec![
                0x00, 0x00, 0x04, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ],
            Self::RequestNotifications { mask } => {
                let mut buf = Vec::with_capacity(10);
                buf.extend_from_slice(&AACP_HEADER);
                buf.extend_from_slice(&opcode::REQUEST_NOTIFICATIONS.to_le_bytes());
                buf.extend_from_slice(&mask.to_le_bytes());
                buf
            }
            Self::FeatureEnable { flags } => {
                let mut buf = Vec::with_capacity(10);
                buf.extend_from_slice(&AACP_HEADER);
                buf.extend_from_slice(&opcode::FEATURE_ENABLE.to_le_bytes());
                buf.extend_from_slice(&flags.to_le_bytes());
                buf
            }
            Self::ListeningMode(mode) => {
                encode_control_frame(control_selector::LISTENING_MODE, [mode.to_wire(), 0, 0, 0])
            }
            Self::GameModeJitter(cfg) => encode_control_frame(
                control_selector::GAME_MODE_JITTER,
                u32::from(cfg.target_ms).to_le_bytes(),
            ),
            Self::AllowOffMode { enabled } => encode_control_frame(
                control_selector::ALLOW_OFF_MODE,
                [encode_aacp_bool(*enabled), 0, 0, 0],
            ),
            Self::PersonalizedVolume { enabled } => encode_control_frame(
                control_selector::PERSONALIZED_VOLUME,
                [encode_aacp_bool(*enabled), 0, 0, 0],
            ),
            Self::LoudSoundReduction { enabled } => encode_control_frame(
                control_selector::LOUD_SOUND_REDUCTION,
                [encode_aacp_bool(*enabled), 0, 0, 0],
            ),
            Self::ConversationAwareness { enabled } => encode_control_frame(
                control_selector::CONVERSATION_AWARENESS,
                [encode_aacp_bool(*enabled), 0, 0, 0],
            ),
            Self::AdaptiveNoiseLevel { level } => encode_control_frame(
                control_selector::ADAPTIVE_NOISE_LEVEL,
                [(*level).min(100), 0, 0, 0],
            ),
            Self::ControlCommand { selector, values } => encode_control_frame(*selector, *values),
            Self::RenameDevice { name } => {
                let raw = name.as_bytes();
                let len = raw.len().min(u16::MAX as usize) as u16;
                let mut buf = Vec::with_capacity(9 + len as usize);
                buf.extend_from_slice(&AACP_HEADER);
                buf.extend_from_slice(&opcode::RENAME_DEVICE.to_le_bytes());
                buf.push(0x01);
                buf.extend_from_slice(&len.to_le_bytes());
                buf.extend_from_slice(&raw[..len as usize]);
                buf
            }
            Self::ImuControl { enabled, rate_hz } => {
                let mut buf = Vec::with_capacity(10);
                buf.extend_from_slice(&AACP_HEADER);
                buf.extend_from_slice(&opcode::IMU_CONTROL.to_le_bytes());
                buf.push(u8::from(*enabled));
                buf.push(*rate_hz);
                buf.extend_from_slice(&[0x00, 0x00]);
                buf
            }
            Self::ImuData(raw) => {
                let mut buf = Vec::with_capacity(6 + raw.len());
                buf.extend_from_slice(&AACP_HEADER);
                buf.extend_from_slice(&opcode::IMU_DATA.to_le_bytes());
                buf.extend_from_slice(raw);
                buf
            }
            Self::HeadGestureControl { enabled } => {
                let mut buf = Vec::with_capacity(8);
                buf.extend_from_slice(&AACP_HEADER);
                buf.extend_from_slice(&opcode::HEAD_GESTURE_CONTROL.to_le_bytes());
                buf.push(encode_aacp_bool(*enabled));
                buf.push(0x00);
                buf
            }
            Self::HeadGestureEvent(evt) => {
                let mut buf = Vec::with_capacity(10);
                buf.extend_from_slice(&AACP_HEADER);
                buf.extend_from_slice(&opcode::HEAD_GESTURE_EVENT.to_le_bytes());
                buf.push(evt.gesture.to_wire());
                buf.push(evt.confidence.min(100));
                buf.extend_from_slice(&evt.sequence.to_le_bytes());
                buf
            }
            Self::EarDetection(ear) => {
                let mut buf = Vec::with_capacity(8);
                buf.extend_from_slice(&AACP_HEADER);
                buf.extend_from_slice(&opcode::EAR_DETECTION.to_le_bytes());
                buf.push(ear.primary.to_wire());
                buf.push(ear.secondary.to_wire());
                buf
            }
            Self::BatteryInfo(entries) => {
                let count = entries.len().min(u8::MAX as usize);
                let mut buf = Vec::with_capacity(7 + count * 5);
                buf.extend_from_slice(&AACP_HEADER);
                buf.extend_from_slice(&opcode::BATTERY_INFO.to_le_bytes());
                buf.push(count as u8);
                for entry in entries.iter().take(count) {
                    buf.push(entry.component.to_wire());
                    buf.push(0x01);
                    buf.push(entry.level);
                    buf.push(entry.status.to_wire());
                    buf.push(0x01);
                }
                buf
            }
            Self::AudioSource(src) => {
                let mut buf = Vec::with_capacity(13);
                buf.extend_from_slice(&AACP_HEADER);
                buf.extend_from_slice(&opcode::AUDIO_SOURCE.to_le_bytes());
                // Classic MAC transmitted little-endian in AACP audio-source packets.
                let mut reversed = src.mac;
                reversed.reverse();
                buf.extend_from_slice(&reversed);
                buf.push(src.source_type.to_wire());
                buf
            }
            Self::ConnectedDevices(devices) => {
                let count = devices.len().min(u8::MAX as usize);
                let mut buf = Vec::with_capacity(7 + count * 8);
                buf.extend_from_slice(&AACP_HEADER);
                buf.extend_from_slice(&opcode::CONNECTED_DEVICES.to_le_bytes());
                buf.push(count as u8);
                for dev in devices.iter().take(count) {
                    let mut reversed = dev.mac;
                    reversed.reverse();
                    buf.extend_from_slice(&reversed);
                    buf.push(dev.audio_state.to_wire());
                    buf.push(dev.info_flags);
                }
                buf
            }
            Self::DeviceInfo(info) => {
                let mut buf = Vec::with_capacity(64);
                buf.extend_from_slice(&AACP_HEADER);
                buf.extend_from_slice(&opcode::DEVICE_INFO.to_le_bytes());
                // AirPods 0x001D DeviceInfo carries a 5-byte header after the opcode
                // (strings start at packet offset 11), followed by NUL-terminated UTF-8 slots.
                buf.extend_from_slice(&[0x00; 5]);
                let slots = [
                    info.name.as_deref(),
                    info.model_number.as_deref(),
                    info.manufacturer.as_deref(),
                    info.serial_number.as_deref(),
                    info.firmware_version.as_deref(),
                    info.hardware_version.as_deref(),
                    info.left_serial.as_deref(),
                    info.right_serial.as_deref(),
                    info.case_firmware.as_deref(),
                ];
                for slot in slots {
                    if let Some(s) = slot {
                        buf.extend_from_slice(s.as_bytes());
                    }
                    buf.push(0x00);
                }
                buf
            }
            Self::AudioOwnership { action, host_mac } => {
                let mut buf = Vec::with_capacity(13);
                buf.extend_from_slice(&AACP_HEADER);
                buf.extend_from_slice(&opcode::AUDIO_OWNERSHIP.to_le_bytes());
                buf.push(action.to_wire());
                let mut reversed = *host_mac;
                reversed.reverse();
                buf.extend_from_slice(&reversed);
                buf
            }
            Self::HeartRateControl { enabled } => {
                let mut buf = Vec::with_capacity(8);
                buf.extend_from_slice(&AACP_HEADER);
                buf.extend_from_slice(&opcode::HEART_RATE_CONTROL.to_le_bytes());
                buf.push(u8::from(*enabled));
                buf.push(0x00);
                buf
            }
            Self::HeartRateData(raw) => {
                let mut buf = Vec::with_capacity(6 + raw.len());
                buf.extend_from_slice(&AACP_HEADER);
                buf.extend_from_slice(&opcode::HEART_RATE_DATA.to_le_bytes());
                buf.extend_from_slice(raw);
                buf
            }
            Self::Unknown {
                opcode: op,
                payload,
            } => {
                let mut buf = Vec::with_capacity(6 + payload.len());
                buf.extend_from_slice(&AACP_HEADER);
                buf.extend_from_slice(&op.to_le_bytes());
                buf.extend_from_slice(payload);
                buf
            }
        }
    }

    /// Decodes an L2CAP PSM `0x1001` payload into a structured [`AacpFrame`].
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < 6 {
            return Err(ProtocolError::FrameTooShort {
                expected: 6,
                actual: bytes.len(),
            });
        }

        let header = &bytes[0..4];
        let op = u16::from_le_bytes([bytes[4], bytes[5]]);
        let payload = &bytes[6..];

        if header == AACP_HANDSHAKE_HEADER && op == opcode::HANDSHAKE {
            return Ok(Self::Handshake);
        }
        if header != AACP_HEADER {
            return Err(ProtocolError::InvalidHeader {
                expected: "AACP header [04, 00, 04, 00] or handshake [00, 00, 04, 00]",
            });
        }

        match op {
            opcode::REQUEST_NOTIFICATIONS => {
                if payload.len() < 4 {
                    return Err(ProtocolError::FrameTooShort {
                        expected: 10,
                        actual: bytes.len(),
                    });
                }
                let mask = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                Ok(Self::RequestNotifications { mask })
            }
            opcode::FEATURE_ENABLE => {
                if payload.len() < 4 {
                    return Err(ProtocolError::FrameTooShort {
                        expected: 10,
                        actual: bytes.len(),
                    });
                }
                let flags = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                Ok(Self::FeatureEnable { flags })
            }
            opcode::CONTROL_COMMAND => {
                if payload.len() < 2 {
                    return Err(ProtocolError::FrameTooShort {
                        expected: 8,
                        actual: bytes.len(),
                    });
                }
                let selector = payload[0];
                let mut values = [0u8; 4];
                for (dst, src) in values.iter_mut().zip(payload[1..].iter()) {
                    *dst = *src;
                }
                match selector {
                    control_selector::LISTENING_MODE => {
                        Ok(Self::ListeningMode(ListeningMode::from_wire(values[0])?))
                    }
                    control_selector::GAME_MODE_JITTER => {
                        let raw_ms = u32::from_le_bytes(values);
                        Ok(Self::GameModeJitter(GameModeJitterConfig {
                            target_ms: raw_ms.min(u32::from(u16::MAX)) as u16,
                        }))
                    }
                    control_selector::ALLOW_OFF_MODE => Ok(Self::AllowOffMode {
                        enabled: decode_aacp_bool(values[0])?,
                    }),
                    control_selector::PERSONALIZED_VOLUME => Ok(Self::PersonalizedVolume {
                        enabled: decode_aacp_bool(values[0])?,
                    }),
                    control_selector::LOUD_SOUND_REDUCTION => Ok(Self::LoudSoundReduction {
                        enabled: decode_aacp_bool(values[0])?,
                    }),
                    control_selector::CONVERSATION_AWARENESS => Ok(Self::ConversationAwareness {
                        enabled: decode_aacp_bool(values[0])?,
                    }),
                    control_selector::ADAPTIVE_NOISE_LEVEL => {
                        if values[0] > 100 {
                            return Err(ProtocolError::InvalidPayload(
                                "adaptive noise level exceeds 100",
                            ));
                        }
                        Ok(Self::AdaptiveNoiseLevel { level: values[0] })
                    }
                    other => Ok(Self::ControlCommand {
                        selector: other,
                        values,
                    }),
                }
            }
            opcode::RENAME_DEVICE => {
                if payload.len() < 3 {
                    return Err(ProtocolError::FrameTooShort {
                        expected: 9,
                        actual: bytes.len(),
                    });
                }
                let len = u16::from_le_bytes([payload[1], payload[2]]) as usize;
                let needed = 3 + len;
                if payload.len() < needed {
                    return Err(ProtocolError::FrameTooShort {
                        expected: 6 + needed,
                        actual: bytes.len(),
                    });
                }
                let name = std::str::from_utf8(&payload[3..needed])
                    .map_err(|_| ProtocolError::MalformedUtf8)?
                    .to_owned();
                Ok(Self::RenameDevice { name })
            }
            opcode::IMU_CONTROL => {
                if payload.len() < 2 {
                    return Err(ProtocolError::FrameTooShort {
                        expected: 8,
                        actual: bytes.len(),
                    });
                }
                Ok(Self::ImuControl {
                    enabled: payload[0] != 0,
                    rate_hz: payload[1],
                })
            }
            opcode::IMU_DATA => Ok(Self::ImuData(payload.to_vec())),
            opcode::HEAD_GESTURE_CONTROL => {
                if payload.is_empty() {
                    return Err(ProtocolError::FrameTooShort {
                        expected: 7,
                        actual: bytes.len(),
                    });
                }
                Ok(Self::HeadGestureControl {
                    enabled: decode_aacp_bool(payload[0])?,
                })
            }
            opcode::HEAD_GESTURE_EVENT => {
                if payload.len() < 4 {
                    return Err(ProtocolError::FrameTooShort {
                        expected: 10,
                        actual: bytes.len(),
                    });
                }
                let gesture = NativeHeadGesture::from_wire(payload[0])?;
                let confidence = payload[1];
                if confidence > 100 {
                    return Err(ProtocolError::InvalidPayload(
                        "head gesture confidence exceeds 100",
                    ));
                }
                let sequence = u16::from_le_bytes([payload[2], payload[3]]);
                Ok(Self::HeadGestureEvent(HeadGestureNotification {
                    gesture,
                    confidence,
                    sequence,
                }))
            }
            opcode::EAR_DETECTION => {
                if payload.len() < 2 {
                    return Err(ProtocolError::FrameTooShort {
                        expected: 8,
                        actual: bytes.len(),
                    });
                }
                Ok(Self::EarDetection(EarDetection {
                    primary: EarState::from_wire(payload[0])?,
                    secondary: EarState::from_wire(payload[1])?,
                }))
            }
            opcode::BATTERY_INFO => {
                if payload.is_empty() {
                    return Err(ProtocolError::FrameTooShort {
                        expected: 7,
                        actual: bytes.len(),
                    });
                }
                let count = payload[0] as usize;
                let needed = 1 + count * 5;
                if payload.len() < needed {
                    return Err(ProtocolError::FrameTooShort {
                        expected: 6 + needed,
                        actual: bytes.len(),
                    });
                }
                let mut entries = Vec::with_capacity(count);
                for idx in 0..count {
                    let base = 1 + idx * 5;
                    let component = BatteryComponent::from_wire(payload[base])?;
                    let level = payload[base + 2];
                    let status = BatteryChargeStatus::from_wire(payload[base + 3]);
                    entries.push(BatteryEntry {
                        component,
                        level,
                        status,
                    });
                }
                Ok(Self::BatteryInfo(entries))
            }
            opcode::AUDIO_SOURCE => {
                if payload.len() < 7 {
                    return Err(ProtocolError::FrameTooShort {
                        expected: 13,
                        actual: bytes.len(),
                    });
                }
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&payload[0..6]);
                mac.reverse();
                let source_type = AudioSourceType::from_wire(payload[6]);
                Ok(Self::AudioSource(AudioSourceInfo { mac, source_type }))
            }
            opcode::CONNECTED_DEVICES => {
                if payload.is_empty() {
                    return Err(ProtocolError::FrameTooShort {
                        expected: 7,
                        actual: bytes.len(),
                    });
                }
                let count = payload[0] as usize;
                let needed = 1 + count * 8;
                if payload.len() < needed {
                    return Err(ProtocolError::FrameTooShort {
                        expected: 6 + needed,
                        actual: bytes.len(),
                    });
                }
                let mut devices = Vec::with_capacity(count);
                for idx in 0..count {
                    let base = 1 + idx * 8;
                    let mut mac = [0u8; 6];
                    mac.copy_from_slice(&payload[base..base + 6]);
                    mac.reverse();
                    devices.push(ConnectedDeviceInfo {
                        mac,
                        audio_state: AudioSourceType::from_wire(payload[base + 6]),
                        info_flags: payload[base + 7],
                    });
                }
                Ok(Self::ConnectedDevices(devices))
            }
            opcode::DEVICE_INFO => decode_device_info(payload).map(Self::DeviceInfo),
            opcode::AUDIO_OWNERSHIP => {
                if payload.len() < 7 {
                    return Err(ProtocolError::FrameTooShort {
                        expected: 13,
                        actual: bytes.len(),
                    });
                }
                let action = AudioOwnershipAction::from_wire(payload[0])?;
                let mut host_mac = [0u8; 6];
                host_mac.copy_from_slice(&payload[1..7]);
                host_mac.reverse();
                Ok(Self::AudioOwnership { action, host_mac })
            }
            opcode::HEART_RATE_CONTROL => {
                if payload.is_empty() {
                    return Err(ProtocolError::FrameTooShort {
                        expected: 7,
                        actual: bytes.len(),
                    });
                }
                Ok(Self::HeartRateControl {
                    enabled: payload[0] != 0,
                })
            }
            opcode::HEART_RATE_DATA => Ok(Self::HeartRateData(payload.to_vec())),
            other => Ok(Self::Unknown {
                opcode: other,
                payload: payload.to_vec(),
            }),
        }
    }
}

fn encode_control_frame(selector: u8, values: [u8; 4]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(11);
    buf.extend_from_slice(&AACP_HEADER);
    buf.extend_from_slice(&opcode::CONTROL_COMMAND.to_le_bytes());
    buf.push(selector);
    buf.extend_from_slice(&values);
    buf
}

fn decode_device_info(payload: &[u8]) -> Result<DeviceInfo, ProtocolError> {
    if payload.len() < 5 {
        return Err(ProtocolError::FrameTooShort {
            expected: 11,
            actual: 6 + payload.len(),
        });
    }
    let body = &payload[5..];
    let mut parts: [Option<String>; 9] = std::array::from_fn(|_| None);
    for (dst, slice) in parts.iter_mut().zip(body.split(|&b| b == 0x00).take(9)) {
        if !slice.is_empty() {
            let text = std::str::from_utf8(slice).map_err(|_| ProtocolError::MalformedUtf8)?;
            *dst = Some(text.to_owned());
        }
    }

    let [name, model_number, manufacturer, serial_number, firmware_version, hardware_version, left_serial, right_serial, case_firmware] =
        parts;

    Ok(DeviceInfo {
        name,
        model_number,
        manufacturer,
        serial_number,
        firmware_version,
        hardware_version,
        left_serial,
        right_serial,
        case_firmware,
    })
}

/// Formats a 6-byte Bluetooth address as uppercase colon-separated hex (`AA:BB:CC:DD:EE:FF`).
#[must_use]
pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Parses a colon- or hyphen-separated Bluetooth address string into `[u8; 6]`.
pub fn parse_mac(text: &str) -> Result<[u8; 6], ProtocolError> {
    let parts: Vec<&str> = text.trim().split([':', '-']).collect();
    if parts.len() != 6 {
        return Err(ProtocolError::InvalidPayload(
            "MAC address must contain 6 hex octets",
        ));
    }
    let mut out = [0u8; 6];
    for (idx, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return Err(ProtocolError::InvalidPayload(
                "each MAC octet must be 2 hex digits",
            ));
        }
        out[idx] = u8::from_str_radix(part, 16)
            .map_err(|_| ProtocolError::InvalidPayload("invalid hex in MAC address"))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::motion::EulerAngles;

    #[test]
    fn round_trip_handshake_notifications_and_features() {
        let hs = AacpFrame::handshake();
        let bytes = hs.encode();
        assert_eq!(bytes.len(), 16);
        assert_eq!(AacpFrame::decode(&bytes).unwrap(), AacpFrame::Handshake);

        let notif = AacpFrame::request_notifications(0xFFFF_FFFF);
        assert_eq!(AacpFrame::decode(&notif.encode()).unwrap(), notif);

        let feat = AacpFrame::enable_features(0x0000_00FF);
        assert_eq!(AacpFrame::decode(&feat.encode()).unwrap(), feat);
    }

    #[test]
    fn round_trip_listening_modes_and_game_mode_jitter() {
        for mode in [
            ListeningMode::Off,
            ListeningMode::NoiseCancellation,
            ListeningMode::Transparency,
            ListeningMode::Adaptive,
        ] {
            let frame = AacpFrame::set_listening_mode(mode);
            let encoded = frame.encode();
            assert_eq!(encoded[6], control_selector::LISTENING_MODE);
            assert_eq!(AacpFrame::decode(&encoded).unwrap(), frame);
        }

        let gaming = encode_aacp_jitter_buffer_ms(true, 30);
        assert_eq!(
            gaming,
            vec![0x04, 0x00, 0x04, 0x00, 0x09, 0x00, 0x0B, 30, 0, 0, 0]
        );
        assert_eq!(
            AacpFrame::decode(&gaming).unwrap(),
            AacpFrame::set_game_mode_jitter(GameModeJitterConfig { target_ms: 30 })
        );

        let balanced = encode_aacp_jitter_buffer_ms(true, 60);
        assert_eq!(
            balanced,
            vec![0x04, 0x00, 0x04, 0x00, 0x09, 0x00, 0x0B, 60, 0, 0, 0]
        );
        assert_eq!(
            AacpFrame::decode(&balanced).unwrap(),
            AacpFrame::set_game_mode_jitter(GameModeJitterConfig { target_ms: 60 })
        );

        let off = encode_aacp_jitter_buffer_ms(false, 30);
        assert_eq!(
            off,
            vec![0x04, 0x00, 0x04, 0x00, 0x09, 0x00, 0x0B, 150, 0, 0, 0]
        );
        assert_eq!(
            AacpFrame::decode(&off).unwrap(),
            AacpFrame::set_game_mode_jitter(GameModeJitterConfig { target_ms: 150 })
        );
    }

    #[test]
    fn round_trip_pro_acoustics_rename_imu_and_head_gestures() {
        let frames = [
            AacpFrame::set_conversation_awareness(true),
            AacpFrame::set_conversation_awareness(false),
            AacpFrame::set_adaptive_noise_level(65),
            AacpFrame::set_personalized_volume(true),
            AacpFrame::set_loud_sound_reduction(true),
            AacpFrame::set_allow_off_mode(true),
            AacpFrame::rename_device("Luke's Studio Pro 3"),
            AacpFrame::start_imu(),
            AacpFrame::start_imu_with_rate(50),
            AacpFrame::stop_imu(),
            AacpFrame::set_head_gestures_enabled(true),
            AacpFrame::HeadGestureEvent(HeadGestureNotification {
                gesture: NativeHeadGesture::Nod,
                confidence: 96,
                sequence: 7,
            }),
            AacpFrame::HeadGestureEvent(HeadGestureNotification {
                gesture: NativeHeadGesture::Shake,
                confidence: 88,
                sequence: 8,
            }),
        ];

        for frame in frames {
            let encoded = frame.encode();
            assert_eq!(AacpFrame::decode(&encoded).unwrap(), frame);
        }

        // Verify selector bytes match canonical Apple AACP control selectors.
        assert_eq!(
            AacpFrame::set_owns_connection(true).encode(),
            vec![0x04, 0x00, 0x04, 0x00, 0x09, 0x00, 0x06, 0x01, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            AacpFrame::set_owns_connection(false).encode(),
            vec![0x04, 0x00, 0x04, 0x00, 0x09, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            AacpFrame::decode(&AacpFrame::set_owns_connection(true).encode()).unwrap(),
            AacpFrame::set_owns_connection(true)
        );
        assert_eq!(
            AacpFrame::set_conversation_awareness(true).encode()[6],
            0x28
        );
        assert_eq!(AacpFrame::set_adaptive_noise_level(40).encode()[6], 0x2E);
        assert_eq!(AacpFrame::set_personalized_volume(true).encode()[6], 0x26);
        assert_eq!(AacpFrame::set_loud_sound_reduction(true).encode()[6], 0x37);
        assert_eq!(AacpFrame::set_allow_off_mode(true).encode()[6], 0x34);

        // Adaptive noise level > 100 rejected on decode.
        let mut bad_adaptive = AacpFrame::set_adaptive_noise_level(50).encode();
        bad_adaptive[7] = 120;
        assert!(matches!(
            AacpFrame::decode(&bad_adaptive),
            Err(ProtocolError::InvalidPayload(_))
        ));
    }

    #[test]
    fn devmotion6_q15_codec_round_trip() {
        let q = Quaternion::from_euler_deg(EulerAngles {
            yaw_deg: 22.5,
            pitch_deg: -11.0,
            roll_deg: 14.5,
        });
        let sample =
            DevMotion6Sample::from_imu(q, [0.05, 0.25, 0.96], [12.5, -45.0, 8.25], 123, 987_654);
        let raw = encode_devmotion6_sample(&sample);
        assert_eq!(raw.len(), DEVMOTION6_FRAME_LEN);

        let frame = AacpFrame::imu_sample(&sample);
        let AacpFrame::ImuData(payload) = AacpFrame::decode(&frame.encode()).unwrap() else {
            panic!("expected ImuData");
        };
        let decoded = decode_devmotion6_sample(&payload).unwrap();
        assert_eq!(decoded, sample);
        assert!(decoded.has_quaternion() && decoded.has_accel() && decoded.has_gyro());

        let euler = decoded.quaternion().to_euler_deg();
        assert!((euler.yaw_deg - 22.5).abs() < 0.1);
        assert!((euler.pitch_deg - (-11.0)).abs() < 0.1);
        assert!((euler.roll_deg - 14.5).abs() < 0.1);
        assert!((decoded.accel_g()[2] - 0.96).abs() < 0.002);
        assert!((decoded.gyro_dps()[1] - (-45.0)).abs() < 0.1);
    }

    #[test]
    fn round_trip_ear_detection_and_battery() {
        let ear = AacpFrame::EarDetection(EarDetection {
            primary: EarState::InEar,
            secondary: EarState::OutOfEar,
        });
        assert_eq!(AacpFrame::decode(&ear.encode()).unwrap(), ear);

        let bat = AacpFrame::BatteryInfo(vec![
            BatteryEntry {
                component: BatteryComponent::Left,
                level: 85,
                status: BatteryChargeStatus::Discharging,
            },
            BatteryEntry {
                component: BatteryComponent::Right,
                level: 82,
                status: BatteryChargeStatus::Discharging,
            },
            BatteryEntry {
                component: BatteryComponent::Case,
                level: 64,
                status: BatteryChargeStatus::Charging,
            },
        ]);
        let decoded = AacpFrame::decode(&bat.encode()).unwrap();
        assert_eq!(decoded, bat);
    }

    #[test]
    fn round_trip_audio_source_connected_devices_ownership_and_device_info() {
        let mac = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let src = AacpFrame::AudioSource(AudioSourceInfo {
            mac,
            source_type: AudioSourceType::Media,
        });
        let encoded = src.encode();
        // Verify MAC is reversed (little-endian) on wire.
        assert_eq!(&encoded[6..12], &[0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
        assert_eq!(AacpFrame::decode(&encoded).unwrap(), src);

        let peers = AacpFrame::ConnectedDevices(vec![ConnectedDeviceInfo {
            mac,
            audio_state: AudioSourceType::Call,
            info_flags: 0x05,
        }]);
        assert_eq!(AacpFrame::decode(&peers.encode()).unwrap(), peers);

        let claim = AacpFrame::claim_audio_ownership(mac);
        assert_eq!(AacpFrame::decode(&claim.encode()).unwrap(), claim);
        let release = AacpFrame::release_audio_ownership(mac);
        assert_eq!(AacpFrame::decode(&release.encode()).unwrap(), release);

        let info = AacpFrame::DeviceInfo(DeviceInfo {
            name: Some("Luke's AirPods Pro 3".into()),
            model_number: Some("A3063".into()),
            manufacturer: Some("Apple Inc.".into()),
            serial_number: Some("C02TEST12345".into()),
            firmware_version: Some("8A100".into()),
            hardware_version: Some("1.0".into()),
            left_serial: Some("L123".into()),
            right_serial: Some("R456".into()),
            case_firmware: Some("80.1".into()),
        });
        assert_eq!(AacpFrame::decode(&info.encode()).unwrap(), info);
    }

    #[test]
    fn round_trip_heart_rate_control_and_data() {
        let start = AacpFrame::start_heart_rate();
        let stop = AacpFrame::stop_heart_rate();
        assert_eq!(AacpFrame::decode(&start.encode()).unwrap(), start);
        assert_eq!(AacpFrame::decode(&stop.encode()).unwrap(), stop);

        let data = AacpFrame::HeartRateData(vec![0x52, 0x54, 0x01, 0x03]);
        assert_eq!(AacpFrame::decode(&data.encode()).unwrap(), data);
    }

    #[test]
    fn parse_and_format_mac_round_trip() {
        let parsed = parse_mac("aa:bb:cc:dd:ee:ff").unwrap();
        assert_eq!(format_mac(&parsed), "AA:BB:CC:DD:EE:FF");
        assert!(parse_mac("invalid").is_err());
    }

    #[test]
    fn decode_rejects_short_or_bad_header_and_preserves_unknown_opcode() {
        assert!(matches!(
            AacpFrame::decode(&[0x04, 0x00]),
            Err(ProtocolError::FrameTooShort { .. })
        ));
        assert!(matches!(
            AacpFrame::decode(&[0xFF, 0x00, 0x04, 0x00, 0x04, 0x00]),
            Err(ProtocolError::InvalidHeader { .. })
        ));
        let unk = AacpFrame::Unknown {
            opcode: 0x0099,
            payload: vec![1, 2, 3],
        };
        assert_eq!(AacpFrame::decode(&unk.encode()).unwrap(), unk);
    }
}
