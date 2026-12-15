//! AirPods IMU head-tracking math, OpenTrack UDP & Cemuhook DSU encoders,
//! gravity-locked Head-Tilt Lean controller, and Nod/Shake gesture classifier.

use serde::{Deserialize, Serialize};

pub use crate::aacp::{
    decode_devmotion6_sample, encode_devmotion6_sample, DevMotion6Sample, HeadGestureNotification,
    NativeHeadGesture, DEVMOTION6_FRAME_LEN, DEVMOTION6_MAGIC, DEVMOTION6_VERSION,
};
use crate::error::ProtocolError;

/// Default UDP port for OpenTrack "UDP over network" input.
pub const OPENTRACK_DEFAULT_PORT: u16 = 4242;

/// Byte length of an OpenTrack UDP pose datagram (`6 x f64` LE).
pub const OPENTRACK_PACKET_LEN: usize = 48;

/// Default UDP port for Cemuhook DSU (`DSUS`) motion servers.
pub const DSU_DEFAULT_PORT: u16 = 26760;

/// Cemuhook DSU server packet magic header (`"DSUS"`).
pub const DSU_SERVER_MAGIC: [u8; 4] = *b"DSUS";

/// Cemuhook DSU client packet magic header (`"DSUC"`).
pub const DSU_CLIENT_MAGIC: [u8; 4] = *b"DSUC";

/// Cemuhook DSU protocol version (`1001`).
pub const DSU_PROTOCOL_VERSION: u16 = 1001;

/// DSU message type: protocol version reply.
pub const DSU_MSG_VERSION: u32 = 0x0010_0000;

/// DSU message type: controller/slot info reply (`32` bytes).
pub const DSU_MSG_PORTS_INFO: u32 = 0x0010_0001;

/// DSU message type: motion + controller data packet (`100` bytes).
pub const DSU_MSG_PAD_DATA: u32 = 0x0010_0002;

/// Fixed byte length of a DSU `PORTS_INFO` response packet.
pub const DSU_CONTROLLER_INFO_LEN: usize = 32;

/// Fixed byte length of a DSU `PAD_DATA` motion packet.
pub const DSU_MOTION_DATA_LEN: usize = 100;

/// Intrinsic Z-Y-X head orientation angles in degrees.
///
/// Sign convention:
/// - `yaw_deg`: positive turns head right, negative turns head left.
/// - `pitch_deg`: positive tilts chin up, negative looks down.
/// - `roll_deg`: positive tilts right ear down (lean right), negative tilts left ear down (lean left).
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct EulerAngles {
    pub yaw_deg: f32,
    pub pitch_deg: f32,
    pub roll_deg: f32,
}

/// Unit quaternion representing 3D orientation `(w, x, y, z)`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Quaternion {
    pub w: f32,
    pub x: f32,
    pub y: f32,
    pub z: f32,
}

impl Default for Quaternion {
    fn default() -> Self {
        Self::identity()
    }
}

impl Quaternion {
    /// Identity rotation `(1, 0, 0, 0)`.
    #[must_use]
    pub const fn identity() -> Self {
        Self {
            w: 1.0,
            x: 0.0,
            y: 0.0,
            z: 0.0,
        }
    }

    /// Returns a unit-length quaternion, falling back to identity on degenerate/NaN inputs.
    #[must_use]
    pub fn normalized(self) -> Self {
        let norm_sq = self.w * self.w + self.x * self.x + self.y * self.y + self.z * self.z;
        if !norm_sq.is_finite() || norm_sq <= 1e-12 {
            return Self::identity();
        }
        let inv = norm_sq.sqrt().recip();
        Self {
            w: self.w * inv,
            x: self.x * inv,
            y: self.y * inv,
            z: self.z * inv,
        }
    }

    /// Quaternion conjugate (inverse for unit quaternions).
    #[must_use]
    pub fn conjugate(self) -> Self {
        Self {
            w: self.w,
            x: -self.x,
            y: -self.y,
            z: -self.z,
        }
    }

    /// Hamilton product `self * rhs`.
    #[must_use]
    pub fn multiply(self, rhs: Self) -> Self {
        Self {
            w: self.w * rhs.w - self.x * rhs.x - self.y * rhs.y - self.z * rhs.z,
            x: self.w * rhs.x + self.x * rhs.w + self.y * rhs.z - self.z * rhs.y,
            y: self.w * rhs.y - self.x * rhs.z + self.y * rhs.w + self.z * rhs.x,
            z: self.w * rhs.z + self.x * rhs.y - self.y * rhs.x + self.z * rhs.w,
        }
    }

    /// Constructs a unit quaternion from intrinsic Z-Y-X [`EulerAngles`] in degrees.
    #[must_use]
    pub fn from_euler_deg(euler: EulerAngles) -> Self {
        let (sy, cy) = (0.5 * euler.yaw_deg.to_radians()).sin_cos();
        let (sp, cp) = (0.5 * euler.pitch_deg.to_radians()).sin_cos();
        let (sr, cr) = (0.5 * euler.roll_deg.to_radians()).sin_cos();

        Self {
            w: cr * cp * cy + sr * sp * sy,
            x: sr * cp * cy - cr * sp * sy,
            y: cr * sp * cy + sr * cp * sy,
            z: cr * cp * sy - sr * sp * cy,
        }
        .normalized()
    }

    /// Converts this quaternion into intrinsic Z-Y-X [`EulerAngles`] in degrees.
    #[must_use]
    pub fn to_euler_deg(self) -> EulerAngles {
        let q = self.normalized();
        let sinr_cosp = 2.0 * (q.w * q.x + q.y * q.z);
        let cosr_cosp = 1.0 - 2.0 * (q.x * q.x + q.y * q.y);
        let roll = sinr_cosp.atan2(cosr_cosp).to_degrees();

        let sinp = (2.0 * (q.w * q.y - q.z * q.x)).clamp(-1.0, 1.0);
        let pitch = sinp.asin().to_degrees();

        let siny_cosp = 2.0 * (q.w * q.z + q.x * q.y);
        let cosy_cosp = 1.0 - 2.0 * (q.y * q.y + q.z * q.z);
        let yaw = siny_cosp.atan2(cosy_cosp).to_degrees();

        EulerAngles {
            yaw_deg: yaw,
            pitch_deg: pitch,
            roll_deg: roll,
        }
    }

    /// Shortest geodesic angular distance between two orientations in degrees (`0..=180`).
    #[must_use]
    pub fn angular_distance_deg(self, other: Self) -> f32 {
        let a = self.normalized();
        let b = other.normalized();
        let dot = (a.w * b.w + a.x * b.x + a.y * b.y + a.z * b.z)
            .abs()
            .clamp(0.0, 1.0);
        (2.0 * dot.acos()).to_degrees()
    }
}

impl std::ops::Mul for Quaternion {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self::Output {
        self.multiply(rhs)
    }
}

/// Configuration for [`MotionCalibrator`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct MotionCalibratorConfig {
    /// Enables gentle yaw drift return-to-center when head is stationary.
    pub yaw_drift_return_enabled: bool,
    /// Maximum yaw return rate in degrees per second when stationary (default `0.5 deg/s`).
    pub yaw_drift_return_dps: f32,
    /// Gyro angular speed threshold (deg/s) below which yaw drift return applies (default `4.0 deg/s`).
    pub stationary_gyro_dps: f32,
    /// Blend gravity-locked roll/pitch when `|accel|` is within `[0.75g, 1.25g]`.
    pub gravity_lock_roll: bool,
}

impl Default for MotionCalibratorConfig {
    fn default() -> Self {
        Self {
            yaw_drift_return_enabled: false,
            yaw_drift_return_dps: 0.5,
            stationary_gyro_dps: 4.0,
            gravity_lock_roll: true,
        }
    }
}

/// Calibrated head-pose snapshot emitted by [`MotionCalibrator`].
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct MotionPose {
    pub raw_quaternion: Quaternion,
    pub relative_quaternion: Quaternion,
    pub euler: EulerAngles,
    /// Drift-free gravity-locked roll angle in degrees when accelerometer is steady.
    pub gravity_roll_deg: f32,
    pub accel_g: [f32; 3],
    pub gyro_dps: [f32; 3],
    pub timestamp_us: u64,
}

/// 1-tap neutral head-pose calibrator with gravity-locked drift-free roll and optional
/// gentle yaw drift return-to-center.
#[derive(Debug, Clone)]
pub struct MotionCalibrator {
    config: MotionCalibratorConfig,
    reference_inv: Quaternion,
    neutral_grav_roll_deg: f32,
    neutral_grav_pitch_deg: f32,
    yaw_drift_offset_deg: f32,
    last_raw_quat: Quaternion,
    last_raw_grav_roll_deg: Option<f32>,
    last_raw_grav_pitch_deg: Option<f32>,
    calibrated: bool,
}

impl Default for MotionCalibrator {
    fn default() -> Self {
        Self::new(MotionCalibratorConfig::default())
    }
}

impl MotionCalibrator {
    #[must_use]
    pub fn new(config: MotionCalibratorConfig) -> Self {
        Self {
            config,
            reference_inv: Quaternion::identity(),
            neutral_grav_roll_deg: 0.0,
            neutral_grav_pitch_deg: 0.0,
            yaw_drift_offset_deg: 0.0,
            last_raw_quat: Quaternion::identity(),
            last_raw_grav_roll_deg: None,
            last_raw_grav_pitch_deg: None,
            calibrated: false,
        }
    }

    #[must_use]
    pub const fn is_calibrated(&self) -> bool {
        self.calibrated
    }

    /// 1-tap recenter capturing the most recently observed orientation & gravity vector as neutral `(0, 0, 0)`.
    pub fn recenter(&mut self) {
        self.reference_inv = self.last_raw_quat.normalized().conjugate();
        if let Some(r) = self.last_raw_grav_roll_deg {
            self.neutral_grav_roll_deg = r;
        }
        if let Some(p) = self.last_raw_grav_pitch_deg {
            self.neutral_grav_pitch_deg = p;
        }
        self.yaw_drift_offset_deg = 0.0;
        self.calibrated = true;
    }

    /// Explicitly sets neutral orientation from a given quaternion and optional gravity vector.
    pub fn recenter_to(&mut self, quat: Quaternion, accel_g: Option<[f32; 3]>) {
        self.last_raw_quat = quat.normalized();
        self.reference_inv = self.last_raw_quat.conjugate();
        if let Some(a) = accel_g {
            if let Some((r, p)) = gravity_roll_pitch_deg(a) {
                self.neutral_grav_roll_deg = r;
                self.neutral_grav_pitch_deg = p;
                self.last_raw_grav_roll_deg = Some(r);
                self.last_raw_grav_pitch_deg = Some(p);
            }
        }
        self.yaw_drift_offset_deg = 0.0;
        self.calibrated = true;
    }

    /// Processes a [`DevMotion6Sample`] with time step `dt_s` (seconds) and returns the calibrated [`MotionPose`].
    pub fn update(&mut self, sample: &DevMotion6Sample, dt_s: f32) -> MotionPose {
        let quat = sample.has_quaternion().then(|| sample.quaternion());
        let accel = sample.has_accel().then(|| sample.accel_g());
        let gyro = sample.has_gyro().then(|| sample.gyro_dps());
        self.update_raw_inner(quat, accel, gyro, dt_s, u64::from(sample.timestamp_us))
    }

    /// Processes raw quaternion + optional accelerometer/gyro readings into a calibrated [`MotionPose`].
    pub fn update_raw(
        &mut self,
        raw_quat: Quaternion,
        accel_g: Option<[f32; 3]>,
        gyro_dps: Option<[f32; 3]>,
        dt_s: f32,
        timestamp_us: u64,
    ) -> MotionPose {
        self.update_raw_inner(Some(raw_quat), accel_g, gyro_dps, dt_s, timestamp_us)
    }

    fn update_raw_inner(
        &mut self,
        raw_quat: Option<Quaternion>,
        accel_g: Option<[f32; 3]>,
        gyro_dps: Option<[f32; 3]>,
        dt_s: f32,
        timestamp_us: u64,
    ) -> MotionPose {
        let has_quat = raw_quat.is_some();
        let raw_q = match raw_quat {
            Some(q) => {
                let norm = q.normalized();
                self.last_raw_quat = norm;
                norm
            }
            None => self.last_raw_quat,
        };

        let grav_angles = accel_g.and_then(gravity_roll_pitch_deg);
        if let Some((gr, gp)) = grav_angles {
            self.last_raw_grav_roll_deg = Some(gr);
            self.last_raw_grav_pitch_deg = Some(gp);
        }

        if !self.calibrated && has_quat {
            self.recenter();
        }

        let rel_q = self.reference_inv.multiply(raw_q).normalized();
        let mut euler = rel_q.to_euler_deg();

        let gravity_roll = if self.config.gravity_lock_roll {
            if let Some((gr, gp)) = grav_angles {
                let locked_roll = wrap_deg(gr - self.neutral_grav_roll_deg);
                let locked_pitch = wrap_deg(gp - self.neutral_grav_pitch_deg);
                euler.roll_deg = locked_roll;
                euler.pitch_deg = locked_pitch;
                locked_roll
            } else {
                euler.roll_deg
            }
        } else {
            euler.roll_deg
        };

        // Optional gentle yaw drift return-to-center while head is stationary.
        let gyro = gyro_dps.unwrap_or([0.0; 3]);
        if self.config.yaw_drift_return_enabled
            && dt_s.is_finite()
            && dt_s > 0.0
            && gyro[2].is_finite()
            && self.config.stationary_gyro_dps.is_finite()
            && self.config.yaw_drift_return_dps.is_finite()
        {
            let yaw_speed = gyro[2].abs();
            if yaw_speed < self.config.stationary_gyro_dps {
                let current_yaw = wrap_deg(euler.yaw_deg - self.yaw_drift_offset_deg);
                let max_step = self.config.yaw_drift_return_dps.max(0.0) * dt_s;
                let step = current_yaw.clamp(-max_step, max_step);
                self.yaw_drift_offset_deg = wrap_deg(self.yaw_drift_offset_deg + step);
            }
        }
        euler.yaw_deg = wrap_deg(euler.yaw_deg - self.yaw_drift_offset_deg);

        MotionPose {
            raw_quaternion: raw_q,
            relative_quaternion: Quaternion::from_euler_deg(euler),
            euler,
            gravity_roll_deg: gravity_roll,
            accel_g: accel_g.unwrap_or([0.0, 0.0, 1.0]),
            gyro_dps: gyro,
            timestamp_us,
        }
    }

    pub fn reset(&mut self) {
        self.reference_inv = Quaternion::identity();
        self.neutral_grav_roll_deg = 0.0;
        self.neutral_grav_pitch_deg = 0.0;
        self.yaw_drift_offset_deg = 0.0;
        self.last_raw_quat = Quaternion::identity();
        self.last_raw_grav_roll_deg = None;
        self.last_raw_grav_pitch_deg = None;
        self.calibrated = false;
    }
}

fn gravity_roll_pitch_deg(accel_g: [f32; 3]) -> Option<(f32, f32)> {
    let [ax, ay, az] = accel_g;
    let mag = (ax * ax + ay * ay + az * az).sqrt();
    if !mag.is_finite() || !(0.75..=1.25).contains(&mag) {
        return None;
    }
    let roll = ay.atan2(az).to_degrees();
    let pitch = (-ax).atan2((ay * ay + az * az).sqrt()).to_degrees();
    Some((roll, pitch))
}

fn wrap_deg(angle: f32) -> f32 {
    if !angle.is_finite() {
        return 0.0;
    }
    let shifted = angle + 180.0;
    if !shifted.is_finite() {
        return 0.0;
    }
    shifted.rem_euclid(360.0) - 180.0
}

/// 6-DoF pose transmitted over OpenTrack UDP (`6 x f64` little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct OpenTrackPose {
    pub x: f64,
    pub y: f64,
    pub z: f64,
    pub yaw_deg: f64,
    pub pitch_deg: f64,
    pub roll_deg: f64,
}

impl From<EulerAngles> for OpenTrackPose {
    fn from(euler: EulerAngles) -> Self {
        Self {
            x: 0.0,
            y: 0.0,
            z: 0.0,
            yaw_deg: f64::from(euler.yaw_deg),
            pitch_deg: f64::from(euler.pitch_deg),
            roll_deg: f64::from(euler.roll_deg),
        }
    }
}

/// Encodes an [`OpenTrackPose`] as a 48-byte little-endian OpenTrack UDP datagram
/// (`[x, y, z, yaw, pitch, roll]`).
#[must_use]
pub fn encode_opentrack_packet(pose: &OpenTrackPose) -> [u8; OPENTRACK_PACKET_LEN] {
    let mut out = [0u8; OPENTRACK_PACKET_LEN];
    let vals = [
        pose.x,
        pose.y,
        pose.z,
        pose.yaw_deg,
        pose.pitch_deg,
        pose.roll_deg,
    ];
    for (idx, val) in vals.into_iter().enumerate() {
        out[idx * 8..(idx + 1) * 8].copy_from_slice(&val.to_le_bytes());
    }
    out
}

/// Decodes a 48-byte OpenTrack UDP datagram back into an [`OpenTrackPose`].
pub fn decode_opentrack_packet(bytes: &[u8]) -> Result<OpenTrackPose, ProtocolError> {
    if bytes.len() != OPENTRACK_PACKET_LEN {
        return Err(ProtocolError::InvalidLength {
            expected: OPENTRACK_PACKET_LEN,
            actual: bytes.len(),
        });
    }
    let read = |idx: usize| -> f64 {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&bytes[idx * 8..(idx + 1) * 8]);
        f64::from_le_bytes(arr)
    };
    Ok(OpenTrackPose {
        x: read(0),
        y: read(1),
        z: read(2),
        yaw_deg: read(3),
        pitch_deg: read(4),
        roll_deg: read(5),
    })
}

/// Standard IEEE 802.3 CRC-32 checksum used by Cemuhook DSU (`DSUS`) packets.
#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Controller slot metadata for Cemuhook DSU responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsuSlotInfo {
    /// Controller slot index (`0..=3`).
    pub slot: u8,
    /// `true` if connected (`slot_state = 2`), `false` if disconnected (`0`).
    pub connected: bool,
    /// Bluetooth MAC address of the AirPods.
    pub mac: [u8; 6],
    /// Battery percentage (`0..=100`), mapped to DSU battery enum.
    pub battery_pct: Option<u8>,
    /// `true` if currently charging (`0xEE`).
    pub charging: bool,
}

impl DsuSlotInfo {
    #[must_use]
    pub const fn dsu_battery_byte(self) -> u8 {
        if self.charging {
            return 0xEE;
        }
        match self.battery_pct {
            Some(p) if p >= 85 => 0x05, // Full
            Some(p) if p >= 60 => 0x04, // High
            Some(p) if p >= 35 => 0x03, // Medium
            Some(p) if p >= 15 => 0x02, // Low
            Some(_) => 0x01,            // Dying
            None => 0x00,               // N/A
        }
    }
}

/// IMU sample formatted for Cemuhook DSU `PAD_DATA` packets.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DsuMotionData {
    pub slot: DsuSlotInfo,
    pub packet_number: u32,
    pub timestamp_us: u64,
    /// Accelerometer in standard gravity (`g`): `[x, y, z]`.
    pub accel_g: [f32; 3],
    /// Gyroscope angular velocity in degrees per second: `[pitch, yaw, roll]`.
    pub gyro_dps: [f32; 3],
}

fn write_dsu_header_and_slot(buf: &mut [u8], server_id: u32, msg_type: u32, slot: &DsuSlotInfo) {
    let payload_len = (buf.len() - 16) as u16;
    buf[0..4].copy_from_slice(&DSU_SERVER_MAGIC);
    buf[4..6].copy_from_slice(&DSU_PROTOCOL_VERSION.to_le_bytes());
    buf[6..8].copy_from_slice(&payload_len.to_le_bytes());
    buf[8..12].fill(0); // CRC placeholder
    buf[12..16].copy_from_slice(&server_id.to_le_bytes());
    buf[16..20].copy_from_slice(&msg_type.to_le_bytes());
    buf[20] = slot.slot.min(3);
    buf[21] = if slot.connected { 2 } else { 0 };
    buf[22] = 2; // Full gyro device model
    buf[23] = 2; // Bluetooth connection type
    buf[24..30].copy_from_slice(&slot.mac);
    buf[30] = slot.dsu_battery_byte();
}

fn stamp_dsu_crc(buf: &mut [u8]) {
    buf[8..12].fill(0);
    let crc = crc32_ieee(buf);
    buf[8..12].copy_from_slice(&crc.to_le_bytes());
}

/// Encodes a 32-byte Cemuhook DSU `PORTS_INFO` controller info packet with IEEE CRC32.
#[must_use]
pub fn encode_dsu_controller_info(
    server_id: u32,
    slot: &DsuSlotInfo,
) -> [u8; DSU_CONTROLLER_INFO_LEN] {
    let mut buf = [0u8; DSU_CONTROLLER_INFO_LEN];
    write_dsu_header_and_slot(&mut buf, server_id, DSU_MSG_PORTS_INFO, slot);
    buf[31] = 0x00;
    stamp_dsu_crc(&mut buf);
    buf
}

/// Encodes a 100-byte Cemuhook DSU `PAD_DATA` motion packet carrying accelerometer (`g`)
/// and gyroscope (`deg/s`) telemetry with IEEE CRC32.
#[must_use]
pub fn encode_dsu_motion_data(server_id: u32, data: &DsuMotionData) -> [u8; DSU_MOTION_DATA_LEN] {
    let mut buf = [0u8; DSU_MOTION_DATA_LEN];
    write_dsu_header_and_slot(&mut buf, server_id, DSU_MSG_PAD_DATA, &data.slot);
    buf[31] = u8::from(data.slot.connected);
    buf[32..36].copy_from_slice(&data.packet_number.to_le_bytes());
    // Bytes 36..68 remain zero (digital buttons, analog sticks, touchpad unused).
    buf[68..76].copy_from_slice(&data.timestamp_us.to_le_bytes());
    buf[76..80].copy_from_slice(&data.accel_g[0].to_le_bytes());
    buf[80..84].copy_from_slice(&data.accel_g[1].to_le_bytes());
    buf[84..88].copy_from_slice(&data.accel_g[2].to_le_bytes());
    buf[88..92].copy_from_slice(&data.gyro_dps[0].to_le_bytes());
    buf[92..96].copy_from_slice(&data.gyro_dps[1].to_le_bytes());
    buf[96..100].copy_from_slice(&data.gyro_dps[2].to_le_bytes());
    stamp_dsu_crc(&mut buf);
    buf
}

/// Verifies the IEEE CRC-32 embedded in bytes `[8..12]` of a DSU packet (`DSUS` or `DSUC`).
#[must_use]
pub fn verify_dsu_crc(packet: &[u8]) -> bool {
    if packet.len() < 16 {
        return false;
    }
    let stored = u32::from_le_bytes([packet[8], packet[9], packet[10], packet[11]]);
    let mut copy = packet.to_vec();
    copy[8..12].fill(0);
    crc32_ieee(&copy) == stored
}

/// Operating mode for [`HeadLeanController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeanMode {
    #[default]
    Off,
    Hold,
    Toggle,
}

/// Strict 1:1 head-tilt lean output state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeanState {
    #[default]
    Center,
    Left,
    Right,
}

/// Reason why [`HeadLeanController`] disarmed or rejected lean engagement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeanDisarmReason {
    Disabled,
    OutOfEar,
    AdsInactive,
    PitchRejected,
}

/// Configuration for [`HeadLeanController`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeadLeanConfig {
    #[serde(default)]
    pub mode: LeanMode,
    /// Roll angle threshold (degrees) required to engage Left/Right lean (default `12.0°`).
    #[serde(default = "default_lean_engage_deg")]
    pub engage_deg: f32,
    /// Roll angle threshold (degrees) to release back to neutral hysteresis (default `7.0°`).
    #[serde(default = "default_lean_release_deg")]
    pub release_deg: f32,
    /// Reject lean engagement when `|pitch_deg| > max_pitch_deg` (default `35.0°`).
    #[serde(default = "default_lean_max_pitch_deg")]
    pub max_pitch_deg: f32,
    /// Require Aim-Down-Sights (RMB) held before leaning engages.
    #[serde(default)]
    pub ads_only: bool,
    /// Emit directional stereo ear-cue event on lean engage.
    #[serde(default = "default_true")]
    pub ear_cue_enabled: bool,
    /// Key label bound to lean left (strict 1:1 OS key press/release, default `"Q"`).
    #[serde(default = "default_left_key")]
    pub left_key: String,
    /// Key label bound to lean right (strict 1:1 OS key press/release, default `"E"`).
    #[serde(default = "default_right_key")]
    pub right_key: String,
}

const fn default_lean_engage_deg() -> f32 {
    12.0
}
const fn default_lean_release_deg() -> f32 {
    7.0
}
const fn default_lean_max_pitch_deg() -> f32 {
    35.0
}
const fn default_true() -> bool {
    true
}
fn default_left_key() -> String {
    "Q".to_owned()
}
fn default_right_key() -> String {
    "E".to_owned()
}

impl Default for HeadLeanConfig {
    fn default() -> Self {
        Self {
            mode: LeanMode::Off,
            engage_deg: default_lean_engage_deg(),
            release_deg: default_lean_release_deg(),
            max_pitch_deg: default_lean_max_pitch_deg(),
            ads_only: false,
            ear_cue_enabled: true,
            left_key: default_left_key(),
            right_key: default_right_key(),
        }
    }
}

impl HeadLeanConfig {
    /// Returns a sanitized copy with finite, bounded angle thresholds and non-empty key labels.
    #[must_use]
    pub fn sanitized(&self) -> Self {
        let engage_deg = if self.engage_deg.is_finite() {
            self.engage_deg.clamp(4.0, 45.0)
        } else {
            default_lean_engage_deg()
        };
        let max_release = (engage_deg - 1.0).max(2.0);
        let release_deg = if self.release_deg.is_finite() {
            self.release_deg.clamp(2.0, max_release)
        } else {
            default_lean_release_deg().clamp(2.0, max_release)
        };
        let max_pitch_deg = if self.max_pitch_deg.is_finite() {
            self.max_pitch_deg.clamp(10.0, 85.0)
        } else {
            default_lean_max_pitch_deg()
        };
        let left_key = {
            let trimmed = self.left_key.trim();
            if trimmed.is_empty() {
                default_left_key()
            } else {
                trimmed.to_owned()
            }
        };
        let right_key = {
            let trimmed = self.right_key.trim();
            if trimmed.is_empty() {
                default_right_key()
            } else {
                trimmed.to_owned()
            }
        };
        Self {
            mode: self.mode,
            engage_deg,
            release_deg,
            max_pitch_deg,
            ads_only: self.ads_only,
            ear_cue_enabled: self.ear_cue_enabled,
            left_key,
            right_key,
        }
    }
}

/// Live input frame to [`HeadLeanController::update`].
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct HeadLeanInput {
    pub euler: EulerAngles,
    pub any_in_ear: bool,
    pub ads_active: bool,
}

/// Decision emitted by [`HeadLeanController::update`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadLeanOutput {
    pub state: LeanState,
    pub changed: bool,
    /// Directional stereo cue (`Some(Left)` or `Some(Right)`) on fresh engagement when enabled.
    pub ear_cue: Option<LeanState>,
    pub disarmed_reason: Option<LeanDisarmReason>,
}

/// Gravity-locked Head-Tilt Lean controller with engage/release hysteresis (`±12°` / `±7°`),
/// `Hold` vs `Toggle` modes, `|pitch| > 35°` rejection, automatic out-of-ear disarm,
/// optional ADS-only gating, and directional ear-cue emission.
#[derive(Debug, Clone)]
pub struct HeadLeanController {
    config: HeadLeanConfig,
    state: LeanState,
    toggle_armed: bool,
}

impl Default for HeadLeanController {
    fn default() -> Self {
        Self::new(HeadLeanConfig::default())
    }
}

impl HeadLeanController {
    #[must_use]
    pub fn new(config: HeadLeanConfig) -> Self {
        Self {
            config: config.sanitized(),
            state: LeanState::Center,
            toggle_armed: true,
        }
    }

    #[must_use]
    pub fn config(&self) -> &HeadLeanConfig {
        &self.config
    }

    pub fn set_config(&mut self, config: HeadLeanConfig) {
        let config = config.sanitized();
        if config.mode != self.config.mode {
            self.state = LeanState::Center;
            self.toggle_armed = true;
        }
        self.config = config;
    }

    #[must_use]
    pub const fn state(&self) -> LeanState {
        self.state
    }

    /// Evaluates the next strict 1:1 [`LeanState`] given current orientation and safety gates.
    pub fn update(&mut self, input: &HeadLeanInput) -> HeadLeanOutput {
        let prev = self.state;
        let engage = self.config.engage_deg.clamp(4.0, 45.0);
        let release = self.config.release_deg.clamp(2.0, engage - 1.0);
        let max_pitch = self.config.max_pitch_deg.clamp(10.0, 85.0);

        // Hard safety disarms always return immediately to Center.
        if self.config.mode == LeanMode::Off {
            return self.force_center(prev, LeanDisarmReason::Disabled);
        }
        if !input.any_in_ear {
            return self.force_center(prev, LeanDisarmReason::OutOfEar);
        }
        if self.config.ads_only && !input.ads_active {
            return self.force_center(prev, LeanDisarmReason::AdsInactive);
        }
        if !input.euler.yaw_deg.is_finite()
            || !input.euler.pitch_deg.is_finite()
            || !input.euler.roll_deg.is_finite()
        {
            return self.force_center(prev, LeanDisarmReason::PitchRejected);
        }
        if input.euler.pitch_deg.abs() > max_pitch {
            if self.config.mode == LeanMode::Hold {
                return self.force_center(prev, LeanDisarmReason::PitchRejected);
            }
            // In Toggle mode, do not trigger false transitions while looking sharply up/down.
            return HeadLeanOutput {
                state: self.state,
                changed: false,
                ear_cue: None,
                disarmed_reason: Some(LeanDisarmReason::PitchRejected),
            };
        }

        let roll = input.euler.roll_deg;
        match self.config.mode {
            LeanMode::Off => unreachable!(),
            LeanMode::Hold => {
                self.state = match self.state {
                    LeanState::Center => {
                        if roll <= -engage {
                            LeanState::Left
                        } else if roll >= engage {
                            LeanState::Right
                        } else {
                            LeanState::Center
                        }
                    }
                    LeanState::Left => {
                        if roll >= engage {
                            LeanState::Right
                        } else if roll > -release {
                            LeanState::Center
                        } else {
                            LeanState::Left
                        }
                    }
                    LeanState::Right => {
                        if roll <= -engage {
                            LeanState::Left
                        } else if roll < release {
                            LeanState::Center
                        } else {
                            LeanState::Right
                        }
                    }
                };
            }
            LeanMode::Toggle => {
                if roll.abs() < release {
                    self.toggle_armed = true;
                } else if self.toggle_armed {
                    if roll <= -engage {
                        self.toggle_armed = false;
                        self.state = if self.state == LeanState::Left {
                            LeanState::Center
                        } else {
                            LeanState::Left
                        };
                    } else if roll >= engage {
                        self.toggle_armed = false;
                        self.state = if self.state == LeanState::Right {
                            LeanState::Center
                        } else {
                            LeanState::Right
                        };
                    }
                }
            }
        }

        let changed = self.state != prev;
        let ear_cue = if changed
            && self.config.ear_cue_enabled
            && matches!(self.state, LeanState::Left | LeanState::Right)
        {
            Some(self.state)
        } else {
            None
        };

        HeadLeanOutput {
            state: self.state,
            changed,
            ear_cue,
            disarmed_reason: None,
        }
    }

    fn force_center(&mut self, prev: LeanState, reason: LeanDisarmReason) -> HeadLeanOutput {
        self.state = LeanState::Center;
        self.toggle_armed = true;
        HeadLeanOutput {
            state: LeanState::Center,
            changed: prev != LeanState::Center,
            ear_cue: None,
            disarmed_reason: Some(reason),
        }
    }

    pub fn reset(&mut self) {
        self.state = LeanState::Center;
        self.toggle_armed = true;
    }
}

/// Operating mode for [`HeadGestureDetector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeadGestureMode {
    Disabled,
    #[default]
    ContextArmed,
    AlwaysOn,
}

/// Action triggered by a recognized Nod or Shake gesture.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GestureAction {
    #[default]
    None,
    ToggleMicMute,
    ToggleAncTransparency,
    PlayPause,
    NextTrack,
    ToggleHandoff,
    ToggleGamingMode,
    AcceptPrompt,
    DismissPrompt,
    CustomKeybind(String),
}

/// Configuration for [`HeadGestureDetector`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeadGestureConfig {
    #[serde(default)]
    pub mode: HeadGestureMode,
    #[serde(default = "default_nod_action")]
    pub nod_action: GestureAction,
    #[serde(default = "default_shake_action")]
    pub shake_action: GestureAction,
    /// Gyro angular velocity threshold (deg/s) for oscillation peaks (default `45.0 deg/s`).
    #[serde(default = "default_gesture_vel_dps")]
    pub velocity_threshold_dps: f32,
    /// Minimum duration (ms) of a valid double-oscillation gesture (default `300 ms`).
    #[serde(default = "default_gesture_min_ms")]
    pub min_window_ms: u64,
    /// Maximum duration (ms) of a valid double-oscillation gesture (default `900 ms`).
    #[serde(default = "default_gesture_max_ms")]
    pub max_window_ms: u64,
    /// Cooldown (ms) after a gesture triggers (default `1_500 ms`).
    #[serde(default = "default_gesture_cooldown_ms")]
    pub cooldown_ms: u64,
    /// Suppress gestures while music is playing (prevents false nods to beats).
    #[serde(default = "default_true")]
    pub suppress_during_music: bool,
    /// Automatically pause gesture detection while Head-Tilt Lean or OpenTrack is active.
    #[serde(default = "default_true")]
    pub pause_during_motion_tracking: bool,
}

fn default_nod_action() -> GestureAction {
    GestureAction::AcceptPrompt
}
fn default_shake_action() -> GestureAction {
    GestureAction::DismissPrompt
}
const fn default_gesture_vel_dps() -> f32 {
    45.0
}
const fn default_gesture_min_ms() -> u64 {
    300
}
const fn default_gesture_max_ms() -> u64 {
    900
}
const fn default_gesture_cooldown_ms() -> u64 {
    1_500
}

impl Default for HeadGestureConfig {
    fn default() -> Self {
        Self {
            mode: HeadGestureMode::ContextArmed,
            nod_action: default_nod_action(),
            shake_action: default_shake_action(),
            velocity_threshold_dps: default_gesture_vel_dps(),
            min_window_ms: default_gesture_min_ms(),
            max_window_ms: default_gesture_max_ms(),
            cooldown_ms: default_gesture_cooldown_ms(),
            suppress_during_music: true,
            pause_during_motion_tracking: true,
        }
    }
}

impl HeadGestureConfig {
    /// Returns a sanitized copy with finite velocity threshold and consistent timing windows.
    #[must_use]
    pub fn sanitized(&self) -> Self {
        let velocity_threshold_dps = if self.velocity_threshold_dps.is_finite() {
            self.velocity_threshold_dps.clamp(10.0, 300.0)
        } else {
            default_gesture_vel_dps()
        };
        let min_window_ms = self.min_window_ms.clamp(50, 5_000);
        let max_window_ms = self.max_window_ms.clamp(min_window_ms, 10_000);
        let cooldown_ms = self.cooldown_ms.clamp(100, 30_000);
        Self {
            mode: self.mode,
            nod_action: self.nod_action.clone(),
            shake_action: self.shake_action.clone(),
            velocity_threshold_dps,
            min_window_ms,
            max_window_ms,
            cooldown_ms,
            suppress_during_music: self.suppress_during_music,
            pause_during_motion_tracking: self.pause_during_motion_tracking,
        }
    }
}

/// Runtime context evaluated alongside gyro samples / H2 events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HeadGestureContext {
    /// `true` when an interactive prompt (incoming call, proximity popup, alert) is active.
    pub context_prompt_active: bool,
    pub music_playing: bool,
    pub lean_or_opentrack_active: bool,
    pub any_in_ear: bool,
}

/// Origin of a recognized head gesture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GestureSource {
    ImuClassifier,
    NativeH2,
}

/// Recognized head gesture paired with its configured [`GestureAction`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedHeadGesture {
    pub gesture: NativeHeadGesture,
    pub action: GestureAction,
    pub source: GestureSource,
}

#[derive(Debug, Clone, Copy, Default)]
struct AxisOscillator {
    phase: u8,
    first_sign: i8,
    started_ms: u64,
}

impl AxisOscillator {
    fn reset(&mut self) {
        self.phase = 0;
        self.first_sign = 0;
        self.started_ms = 0;
    }

    /// Detects a double-oscillation reversal (`+ -> - -> +` or `- -> + -> -`) within
    /// `[min_window_ms, max_window_ms]`.
    fn feed(
        &mut self,
        vel_dps: f32,
        other_axis_vel_dps: f32,
        threshold_dps: f32,
        min_window_ms: u64,
        max_window_ms: u64,
        now_ms: u64,
    ) -> bool {
        if self.phase > 0 && now_ms.saturating_sub(self.started_ms) > max_window_ms {
            self.reset();
        }
        // Require primary axis dominance so diagonal/roll motion doesn't misfire.
        if other_axis_vel_dps.abs() > vel_dps.abs() * 0.85
            && other_axis_vel_dps.abs() > threshold_dps
        {
            return false;
        }
        let sign: i8 = if vel_dps >= threshold_dps {
            1
        } else if vel_dps <= -threshold_dps {
            -1
        } else {
            0
        };
        let rev_thresh = threshold_dps * 0.80;
        let rev_sign: i8 = if vel_dps >= rev_thresh {
            1
        } else if vel_dps <= -rev_thresh {
            -1
        } else {
            0
        };

        match self.phase {
            0 => {
                if sign != 0 {
                    self.phase = 1;
                    self.first_sign = sign;
                    self.started_ms = now_ms;
                }
                false
            }
            1 => {
                if rev_sign == -self.first_sign {
                    self.phase = 2;
                }
                false
            }
            2 => {
                let elapsed = now_ms.saturating_sub(self.started_ms);
                if rev_sign == self.first_sign
                    && elapsed >= min_window_ms
                    && elapsed <= max_window_ms
                {
                    self.reset();
                    true
                } else {
                    false
                }
            }
            _ => {
                self.reset();
                false
            }
        }
    }
}

/// Pure-Rust double-oscillation Nod/Shake gesture detector with native H2 passthrough,
/// cooldown, music suppression, and Lean/OpenTrack auto-pause.
#[derive(Debug, Clone)]
pub struct HeadGestureDetector {
    config: HeadGestureConfig,
    pitch_osc: AxisOscillator,
    yaw_osc: AxisOscillator,
    last_trigger_ms: Option<u64>,
}

impl Default for HeadGestureDetector {
    fn default() -> Self {
        Self::new(HeadGestureConfig::default())
    }
}

impl HeadGestureDetector {
    #[must_use]
    pub fn new(config: HeadGestureConfig) -> Self {
        Self {
            config: config.sanitized(),
            pitch_osc: AxisOscillator::default(),
            yaw_osc: AxisOscillator::default(),
            last_trigger_ms: None,
        }
    }

    #[must_use]
    pub fn config(&self) -> &HeadGestureConfig {
        &self.config
    }

    pub fn set_config(&mut self, config: HeadGestureConfig) {
        self.config = config.sanitized();
        self.pitch_osc.reset();
        self.yaw_osc.reset();
    }

    fn is_armed(&self, ctx: &HeadGestureContext, now_ms: u64) -> bool {
        if !ctx.any_in_ear {
            return false;
        }
        if self.config.pause_during_motion_tracking && ctx.lean_or_opentrack_active {
            return false;
        }
        if self.config.suppress_during_music && ctx.music_playing && !ctx.context_prompt_active {
            return false;
        }
        match self.config.mode {
            HeadGestureMode::Disabled => return false,
            HeadGestureMode::ContextArmed if !ctx.context_prompt_active => return false,
            HeadGestureMode::ContextArmed | HeadGestureMode::AlwaysOn => {}
        }
        if let Some(last) = self.last_trigger_ms {
            if now_ms.saturating_sub(last) < self.config.cooldown_ms {
                return false;
            }
        }
        true
    }

    fn emit(
        &mut self,
        gesture: NativeHeadGesture,
        source: GestureSource,
        now_ms: u64,
    ) -> DetectedHeadGesture {
        self.last_trigger_ms = Some(now_ms);
        self.pitch_osc.reset();
        self.yaw_osc.reset();
        let action = match gesture {
            NativeHeadGesture::Nod => self.config.nod_action.clone(),
            NativeHeadGesture::Shake => self.config.shake_action.clone(),
        };
        DetectedHeadGesture {
            gesture,
            action,
            source,
        }
    }

    /// Feeds gyro angular velocities (`pitch_dps`, `yaw_dps`) at `now_ms`.
    pub fn update_gyro(
        &mut self,
        pitch_dps: f32,
        yaw_dps: f32,
        ctx: &HeadGestureContext,
        now_ms: u64,
    ) -> Option<DetectedHeadGesture> {
        if !pitch_dps.is_finite() || !yaw_dps.is_finite() || !self.is_armed(ctx, now_ms) {
            self.pitch_osc.reset();
            self.yaw_osc.reset();
            return None;
        }

        let thresh = self.config.velocity_threshold_dps.max(10.0);
        if self.pitch_osc.feed(
            pitch_dps,
            yaw_dps,
            thresh,
            self.config.min_window_ms,
            self.config.max_window_ms,
            now_ms,
        ) {
            return Some(self.emit(NativeHeadGesture::Nod, GestureSource::ImuClassifier, now_ms));
        }

        if self.yaw_osc.feed(
            yaw_dps,
            pitch_dps,
            thresh,
            self.config.min_window_ms,
            self.config.max_window_ms,
            now_ms,
        ) {
            return Some(self.emit(
                NativeHeadGesture::Shake,
                GestureSource::ImuClassifier,
                now_ms,
            ));
        }

        None
    }

    /// Passes through a native H2 on-chip head-gesture notification honoring mode, cooldown, and guards.
    pub fn on_native_h2_gesture(
        &mut self,
        gesture: NativeHeadGesture,
        ctx: &HeadGestureContext,
        now_ms: u64,
    ) -> Option<DetectedHeadGesture> {
        if !self.is_armed(ctx, now_ms) {
            return None;
        }
        Some(self.emit(gesture, GestureSource::NativeH2, now_ms))
    }

    pub fn reset(&mut self) {
        self.pitch_osc.reset();
        self.yaw_osc.reset();
        self.last_trigger_ms = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quaternion_euler_round_trip_and_calibrator_recenter_and_drift_return() {
        let angles = EulerAngles {
            yaw_deg: 35.0,
            pitch_deg: -18.0,
            roll_deg: 12.0,
        };
        let q = Quaternion::from_euler_deg(angles);
        let back = q.to_euler_deg();
        assert!((back.yaw_deg - 35.0).abs() < 0.02);
        assert!((back.pitch_deg - (-18.0)).abs() < 0.02);
        assert!((back.roll_deg - 12.0).abs() < 0.02);

        let mut cal = MotionCalibrator::new(MotionCalibratorConfig {
            yaw_drift_return_enabled: true,
            yaw_drift_return_dps: 2.0,
            stationary_gyro_dps: 4.0,
            gravity_lock_roll: true,
        });
        let neutral_q = Quaternion::from_euler_deg(EulerAngles {
            yaw_deg: 20.0,
            pitch_deg: 5.0,
            roll_deg: -3.0,
        });
        cal.recenter_to(neutral_q, Some([0.0, 0.0, 1.0]));

        // Gravity-locked roll at 15 deg tilt (ay = sin(15), az = cos(15)).
        let r = 15.0_f32.to_radians();
        let pose = cal.update_raw(
            neutral_q,
            Some([0.0, r.sin(), r.cos()]),
            Some([0.0, 0.0, 0.0]),
            0.1,
            100_000,
        );
        assert!((pose.euler.roll_deg - 15.0).abs() < 0.05);
        assert!((pose.gravity_roll_deg - 15.0).abs() < 0.05);

        // Yaw drift slowly returns toward 0 when stationary.
        let drifted_q = Quaternion::from_euler_deg(EulerAngles {
            yaw_deg: 30.0, // +10 deg from neutral
            pitch_deg: 5.0,
            roll_deg: -3.0,
        });
        let p1 = cal.update_raw(
            drifted_q,
            Some([0.0, 0.0, 1.0]),
            Some([0.0, 0.0, 0.2]),
            1.0,
            200_000,
        );
        let p2 = cal.update_raw(
            drifted_q,
            Some([0.0, 0.0, 1.0]),
            Some([0.0, 0.0, 0.2]),
            1.0,
            300_000,
        );
        assert!(p2.euler.yaw_deg.abs() < p1.euler.yaw_deg.abs());
    }

    #[test]
    fn opentrack_and_dsu_encoders_and_ieee_crc32() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);

        let ot = OpenTrackPose {
            x: 1.5,
            y: -2.0,
            z: 0.25,
            yaw_deg: 18.0,
            pitch_deg: -6.5,
            roll_deg: 12.25,
        };
        let pkt = encode_opentrack_packet(&ot);
        assert_eq!(pkt.len(), 48);
        assert_eq!(decode_opentrack_packet(&pkt).unwrap(), ot);

        let slot = DsuSlotInfo {
            slot: 0,
            connected: true,
            mac: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
            battery_pct: Some(88),
            charging: false,
        };
        let info_pkt = encode_dsu_controller_info(0x1234_5678, &slot);
        assert_eq!(&info_pkt[0..4], b"DSUS");
        assert!(verify_dsu_crc(&info_pkt));

        let motion_pkt = encode_dsu_motion_data(
            0x1234_5678,
            &DsuMotionData {
                slot,
                packet_number: 99,
                timestamp_us: 1_500_000,
                accel_g: [0.01, -0.02, 0.99],
                gyro_dps: [10.0, -20.0, 5.0],
            },
        );
        assert_eq!(motion_pkt.len(), 100);
        assert!(verify_dsu_crc(&motion_pkt));

        let mut corrupted = motion_pkt;
        corrupted[80] ^= 0xFF;
        assert!(!verify_dsu_crc(&corrupted));
    }

    #[test]
    fn head_lean_hold_toggle_hysteresis_pitch_rejection_ads_and_ear_disarm() {
        let mut ctrl = HeadLeanController::new(HeadLeanConfig {
            mode: LeanMode::Hold,
            engage_deg: 12.0,
            release_deg: 7.0,
            max_pitch_deg: 35.0,
            ads_only: true,
            ear_cue_enabled: true,
            ..HeadLeanConfig::default()
        });

        // ADS inactive -> stays Center.
        let out = ctrl.update(&HeadLeanInput {
            euler: EulerAngles {
                yaw_deg: 0.0,
                pitch_deg: 0.0,
                roll_deg: 15.0,
            },
            any_in_ear: true,
            ads_active: false,
        });
        assert_eq!(out.state, LeanState::Center);
        assert_eq!(out.disarmed_reason, Some(LeanDisarmReason::AdsInactive));

        // ADS active + roll +14 deg -> Lean Right with stereo ear cue!
        let out = ctrl.update(&HeadLeanInput {
            euler: EulerAngles {
                yaw_deg: 0.0,
                pitch_deg: 0.0,
                roll_deg: 14.0,
            },
            any_in_ear: true,
            ads_active: true,
        });
        assert_eq!(out.state, LeanState::Right);
        assert!(out.changed);
        assert_eq!(out.ear_cue, Some(LeanState::Right));

        // Roll drops to +9 deg (between 7 and 12) -> hysteresis holds Right!
        let out = ctrl.update(&HeadLeanInput {
            euler: EulerAngles {
                yaw_deg: 0.0,
                pitch_deg: 0.0,
                roll_deg: 9.0,
            },
            any_in_ear: true,
            ads_active: true,
        });
        assert_eq!(out.state, LeanState::Right);
        assert!(!out.changed);

        // Pitch exceeds 35 deg -> pitch rejection disarms to Center.
        let out = ctrl.update(&HeadLeanInput {
            euler: EulerAngles {
                yaw_deg: 0.0,
                pitch_deg: 40.0,
                roll_deg: 15.0,
            },
            any_in_ear: true,
            ads_active: true,
        });
        assert_eq!(out.state, LeanState::Center);
        assert_eq!(out.disarmed_reason, Some(LeanDisarmReason::PitchRejected));

        // Toggle mode + out-of-ear auto-disarm.
        ctrl.set_config(HeadLeanConfig {
            mode: LeanMode::Toggle,
            ads_only: false,
            ..HeadLeanConfig::default()
        });
        let t1 = ctrl.update(&HeadLeanInput {
            euler: EulerAngles {
                roll_deg: -14.0,
                ..EulerAngles::default()
            },
            any_in_ear: true,
            ads_active: false,
        });
        assert_eq!(t1.state, LeanState::Left);
        // Return to neutral re-arms toggle while keeping Lean Left latched!
        let t2 = ctrl.update(&HeadLeanInput {
            euler: EulerAngles {
                roll_deg: 0.0,
                ..EulerAngles::default()
            },
            any_in_ear: true,
            ads_active: false,
        });
        assert_eq!(t2.state, LeanState::Left);
        // Removing buds immediately disarms to Center.
        let t3 = ctrl.update(&HeadLeanInput {
            euler: EulerAngles::default(),
            any_in_ear: false,
            ads_active: false,
        });
        assert_eq!(t3.state, LeanState::Center);
        assert_eq!(t3.disarmed_reason, Some(LeanDisarmReason::OutOfEar));
    }

    #[test]
    fn head_gesture_double_oscillation_cooldown_music_and_native_passthrough() {
        let mut det = HeadGestureDetector::new(HeadGestureConfig {
            mode: HeadGestureMode::AlwaysOn,
            nod_action: GestureAction::ToggleMicMute,
            shake_action: GestureAction::ToggleAncTransparency,
            velocity_threshold_dps: 45.0,
            min_window_ms: 300,
            max_window_ms: 900,
            cooldown_ms: 1_500,
            suppress_during_music: true,
            pause_during_motion_tracking: true,
        });

        let mut ctx = HeadGestureContext {
            context_prompt_active: false,
            music_playing: false,
            lean_or_opentrack_active: false,
            any_in_ear: true,
        };

        // Nod double oscillation (+60 -> -55 -> +50 deg/s across 450 ms).
        assert!(det.update_gyro(60.0, 2.0, &ctx, 1_000).is_none());
        assert!(det.update_gyro(-55.0, 1.0, &ctx, 1_220).is_none());
        let hit = det
            .update_gyro(50.0, 0.0, &ctx, 1_450)
            .expect("nod detected");
        assert_eq!(hit.gesture, NativeHeadGesture::Nod);
        assert_eq!(hit.action, GestureAction::ToggleMicMute);
        assert_eq!(hit.source, GestureSource::ImuClassifier);

        // During 1.5 s cooldown (t=2_000) -> suppressed.
        assert!(det
            .on_native_h2_gesture(NativeHeadGesture::Shake, &ctx, 2_000)
            .is_none());

        // After cooldown, music playing suppresses when no prompt active.
        ctx.music_playing = true;
        assert!(det
            .on_native_h2_gesture(NativeHeadGesture::Shake, &ctx, 3_200)
            .is_none());

        // With active context prompt, native H2 Shake fires!
        ctx.context_prompt_active = true;
        let native = det
            .on_native_h2_gesture(NativeHeadGesture::Shake, &ctx, 3_300)
            .expect("native shake");
        assert_eq!(native.gesture, NativeHeadGesture::Shake);
        assert_eq!(native.action, GestureAction::ToggleAncTransparency);
        assert_eq!(native.source, GestureSource::NativeH2);

        // Motion tracking active pauses gesture detector.
        ctx.lean_or_opentrack_active = true;
        assert!(det
            .on_native_h2_gesture(NativeHeadGesture::Nod, &ctx, 5_500)
            .is_none());
    }

    #[test]
    fn wrap_deg_and_head_configs_sanitize_non_finite_values() {
        assert_eq!(wrap_deg(f32::INFINITY), 0.0);
        assert_eq!(wrap_deg(f32::NEG_INFINITY), 0.0);
        assert_eq!(wrap_deg(f32::NAN), 0.0);
        assert!(wrap_deg(1.0e12).is_finite());
        assert!((wrap_deg(190.0) - (-170.0)).abs() < 1e-4);
        assert!((wrap_deg(-190.0) - 170.0).abs() < 1e-4);

        let lean_cfg = HeadLeanConfig {
            mode: LeanMode::Hold,
            engage_deg: f32::NAN,
            release_deg: f32::INFINITY,
            max_pitch_deg: f32::NAN,
            left_key: "  ".into(),
            right_key: "".into(),
            ..HeadLeanConfig::default()
        }
        .sanitized();
        assert_eq!(lean_cfg.engage_deg, 12.0);
        assert!(lean_cfg.release_deg < lean_cfg.engage_deg);
        assert_eq!(lean_cfg.max_pitch_deg, 35.0);
        assert_eq!(lean_cfg.left_key, "Q");
        assert_eq!(lean_cfg.right_key, "E");

        let mut ctrl = HeadLeanController::new(HeadLeanConfig {
            mode: LeanMode::Hold,
            engage_deg: 2.0,
            release_deg: f32::NAN,
            max_pitch_deg: f32::NAN,
            ..HeadLeanConfig::default()
        });
        assert_eq!(ctrl.config().engage_deg, 4.0);
        assert!(ctrl.config().release_deg < 4.0);
        let engaged = ctrl.update(&HeadLeanInput {
            euler: EulerAngles {
                yaw_deg: 0.0,
                pitch_deg: 0.0,
                roll_deg: 10.0,
            },
            any_in_ear: true,
            ads_active: true,
        });
        assert_eq!(engaged.state, LeanState::Right);

        // Non-finite Euler frame must immediately disarm back to Center (never stick a held key).
        let disarmed = ctrl.update(&HeadLeanInput {
            euler: EulerAngles {
                yaw_deg: 0.0,
                pitch_deg: f32::NAN,
                roll_deg: 10.0,
            },
            any_in_ear: true,
            ads_active: true,
        });
        assert_eq!(disarmed.state, LeanState::Center);
        assert!(disarmed.changed);
        assert_eq!(
            disarmed.disarmed_reason,
            Some(LeanDisarmReason::PitchRejected)
        );

        let gest_cfg = HeadGestureConfig {
            velocity_threshold_dps: f32::NAN,
            min_window_ms: 1_200,
            max_window_ms: 400,
            cooldown_ms: 10,
            ..HeadGestureConfig::default()
        }
        .sanitized();
        assert_eq!(gest_cfg.velocity_threshold_dps, 45.0);
        assert_eq!(gest_cfg.min_window_ms, 1_200);
        assert_eq!(gest_cfg.max_window_ms, 1_200);
        assert_eq!(gest_cfg.cooldown_ms, 100);
    }

    #[test]
    fn motion_calibrator_respects_quat_valid_flag() {
        let mut cal = MotionCalibrator::new(MotionCalibratorConfig {
            gravity_lock_roll: false,
            ..MotionCalibratorConfig::default()
        });

        // Startup accel/gyro-only packet (DM6_FLAG_QUAT_VALID cleared) must NOT calibrate to identity.
        let mut no_quat = DevMotion6Sample::from_imu(
            Quaternion::identity(),
            [0.0, 0.0, 1.0],
            [0.0, 0.0, 0.0],
            1,
            10_000,
        );
        no_quat.flags &= !0x01;
        no_quat.qw_q15 = 0;
        no_quat.qx_q15 = 0;
        no_quat.qy_q15 = 0;
        no_quat.qz_q15 = 0;
        let _ = cal.update(&no_quat, 0.02);
        assert!(!cal.is_calibrated());

        // First valid quaternion at yaw=40 deg becomes neutral (0 deg relative).
        let base_q = Quaternion::from_euler_deg(EulerAngles {
            yaw_deg: 40.0,
            pitch_deg: 0.0,
            roll_deg: 0.0,
        });
        let s1 = DevMotion6Sample::from_imu(base_q, [0.0, 0.0, 1.0], [0.0; 3], 2, 30_000);
        let p1 = cal.update(&s1, 0.02);
        assert!(cal.is_calibrated());
        assert!(p1.euler.yaw_deg.abs() < 0.2);

        // Rotate +25 deg relative to neutral.
        let rot_q = Quaternion::from_euler_deg(EulerAngles {
            yaw_deg: 65.0,
            pitch_deg: 0.0,
            roll_deg: 0.0,
        });
        let s2 = DevMotion6Sample::from_imu(rot_q, [0.0, 0.0, 1.0], [0.0; 3], 3, 50_000);
        let p2 = cal.update(&s2, 0.02);
        assert!((p2.euler.yaw_deg - 25.0).abs() < 0.5);

        // Subsequent accel/gyro-only packet must hold last_raw_quat (+25 deg), NOT snap to raw identity (-40 deg)!
        let mut s3 = DevMotion6Sample::from_imu(
            Quaternion::identity(),
            [0.0, 0.0, 1.0],
            [0.0; 3],
            4,
            70_000,
        );
        s3.flags &= !0x01;
        s3.qw_q15 = 0;
        let p3 = cal.update(&s3, 0.02);
        assert!((p3.euler.yaw_deg - 25.0).abs() < 0.5);
    }
}
