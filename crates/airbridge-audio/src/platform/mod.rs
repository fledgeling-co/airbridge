//! Cross-platform OS audio capture, system volume synchronization, media session control,
//! endpoint renaming, and Pico 2 W USB HID Feature Report 2/3 backend abstractions.

pub mod microphone;
pub mod mock;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;

use std::sync::Mutex;
use std::time::{Duration, Instant};

use airbridge_protocol::pico::{
    decode_report2_status, decode_report3, encode_report2_command, PicoCommand, PicoStatusReport,
    PicoTelemetryPage, PicoTelemetryReport, PICO_REPORT_SIZE, REPORT_ID_CONTROL,
    REPORT_ID_TELEMETRY,
};
use airbridge_protocol::types::normalize_process_name;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ring::AudioProducer;

/// Unified error type returned by OS platform backends.
#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("audio/platform operation unavailable on this OS: {0}")]
    Unsupported(String),

    #[error("requested device not found: {0}")]
    DeviceNotFound(String),

    #[error("OS backend error: {0}")]
    Backend(String),

    #[error("HID I/O error: {0}")]
    Hid(String),

    #[error("Pico 2 W protocol codec error: {0}")]
    Protocol(#[from] airbridge_protocol::ProtocolError),
}

/// Metadata describing an OS audio playback/capture endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioDeviceInfo {
    pub id: String,
    pub name: String,
    pub is_default: bool,
    pub is_loopback: bool,
    pub sample_rate: u32,
    pub channels: u16,
}

/// Information about a running audio capture session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureSessionInfo {
    pub device_id: String,
    pub device_name: String,
    pub native_sample_rate: u32,
    pub native_channels: u16,
    pub loopback: bool,
}

/// OS master volume and mute snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct VolumeState {
    /// Linear scalar volume in `0.0..=1.0`.
    pub level: f32,
    pub muted: bool,
}

impl VolumeState {
    /// Converts `level` (`0.0..=1.0`) into Bluetooth AVRCP absolute volume (`0..=127`).
    pub fn to_avrcp_volume(self) -> u8 {
        (self.level.clamp(0.0, 1.0) * 127.0).round() as u8
    }

    /// Converts Bluetooth AVRCP absolute volume (`0..=127`) into scalar `0.0..=1.0`.
    pub fn from_avrcp_volume(volume_127: u8) -> f32 {
        (volume_127.min(127) as f32) / 127.0
    }
}

/// Metadata for a connected Raspberry Pi Pico 2 W GamePods USB HID bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PicoDeviceInfo {
    pub vid: u16,
    pub pid: u16,
    pub path: String,
    pub product_name: String,
    pub serial: Option<String>,
}

/// Prevents AVRCP <-> OS volume feedback loops by remembering GamePods-initiated OS volume
/// writes and suppressing matching OS notifications arriving within `window`.
#[derive(Debug)]
pub struct EchoGuard {
    window: Duration,
    tolerance: f32,
    last_write: Mutex<Option<EchoRecord>>,
}

#[derive(Debug, Clone, Copy)]
struct EchoRecord {
    level: f32,
    muted: Option<bool>,
    at: Instant,
}

impl Default for EchoGuard {
    fn default() -> Self {
        Self::new(Duration::from_millis(350), 0.015)
    }
}

impl EchoGuard {
    /// Creates an [`EchoGuard`] with explicit suppression `window` and float `tolerance`.
    pub fn new(window: Duration, tolerance: f32) -> Self {
        Self {
            window,
            tolerance: tolerance.max(0.001),
            last_write: Mutex::new(None),
        }
    }

    /// Records a volume/mute write initiated locally by GamePods (e.g. from AVRCP).
    pub fn record_write(&self, level: f32, muted: Option<bool>) {
        self.record_write_at(level, muted, Instant::now());
    }

    /// Deterministic variant of [`Self::record_write`] anchored to `now`.
    pub fn record_write_at(&self, level: f32, muted: Option<bool>, now: Instant) {
        if let Ok(mut guard) = self.last_write.lock() {
            *guard = Some(EchoRecord {
                level: level.clamp(0.0, 1.0),
                muted,
                at: now,
            });
        }
    }

    /// Returns `true` if an incoming OS volume callback matches a recent local write and
    /// should be ignored to break an AVRCP echo loop.
    pub fn should_suppress(&self, observed_level: f32, observed_muted: bool) -> bool {
        self.should_suppress_at(observed_level, observed_muted, Instant::now())
    }

    /// Deterministic variant of [`Self::should_suppress`] evaluated at `now`.
    pub fn should_suppress_at(
        &self,
        observed_level: f32,
        observed_muted: bool,
        now: Instant,
    ) -> bool {
        let Ok(guard) = self.last_write.lock() else {
            return false;
        };
        let Some(rec) = *guard else {
            return false;
        };
        if now.saturating_duration_since(rec.at) > self.window {
            return false;
        }
        let level_match = (observed_level - rec.level).abs() <= self.tolerance;
        let mute_match = rec.muted.is_none_or(|m| m == observed_muted);
        level_match && mute_match
    }

    /// Clears any recorded write state.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.last_write.lock() {
            *guard = None;
        }
    }
}

/// Cross-platform OS system-audio / loopback capture trait feeding an [`AudioProducer`].
pub trait AudioCaptureSource: Send {
    /// Enumerates available capture/loopback audio endpoints.
    fn list_devices(&self) -> Result<Vec<AudioDeviceInfo>, PlatformError>;

    /// Returns the default output/loopback endpoint preferred for AirPods audio routing.
    fn default_output_device(&self) -> Result<AudioDeviceInfo, PlatformError>;

    /// Starts real-time capture (resampled to 48 kHz stereo `i16`) into `producer`.
    fn start_loopback(
        &mut self,
        device_id: Option<&str>,
        producer: AudioProducer,
    ) -> Result<CaptureSessionInfo, PlatformError>;

    /// Stops any active capture stream cleanly.
    fn stop(&mut self) -> Result<(), PlatformError>;

    /// Returns `true` while a capture stream is actively running.
    fn is_running(&self) -> bool;
}

/// Cross-platform OS master output volume & mute synchronization with [`EchoGuard`].
pub trait SystemVolumeSync: Send + Sync {
    /// Reads the current system output volume (`0.0..=1.0`) and mute state.
    fn get_volume(&self) -> Result<VolumeState, PlatformError>;

    /// Sets the system output volume (`0.0..=1.0`) and records the write in [`EchoGuard`].
    fn set_volume(&self, level: f32) -> Result<(), PlatformError>;

    /// Sets the system output mute flag and records the write in [`EchoGuard`].
    fn set_muted(&self, muted: bool) -> Result<(), PlatformError>;

    /// Returns this backend's [`EchoGuard`] for filtering self-triggered volume notifications.
    fn echo_guard(&self) -> &EchoGuard;
}

/// Cross-platform OS media playback inspection and transport control.
pub trait MediaSessionControl: Send + Sync {
    /// Returns `true` if a system media session is actively playing audio.
    fn is_media_playing(&self) -> Result<bool, PlatformError>;

    /// Reports UI-facing output activity, including apps without transport controls where supported.
    fn is_output_active(&self) -> Result<bool, PlatformError> {
        self.is_media_playing()
    }

    /// Pauses active media playback (idempotent when already paused).
    fn pause(&self) -> Result<(), PlatformError>;

    /// Resumes active media playback.
    fn play(&self) -> Result<(), PlatformError>;

    /// Toggles media play/pause.
    fn play_pause(&self) -> Result<(), PlatformError>;

    /// Skips to the next media track.
    fn next_track(&self) -> Result<(), PlatformError>;

    /// Skips to the previous media track.
    fn previous_track(&self) -> Result<(), PlatformError>;
}

/// Cross-platform OS audio endpoint friendly-name reader/renamer.
pub trait EndpointRenamer: Send + Sync {
    /// Returns `true` if this OS supports programmatically renaming output endpoints.
    fn supports_rename(&self) -> bool;

    /// Reads the current friendly name of `device_id` (or the default output device if `None`).
    fn get_endpoint_name(&self, device_id: Option<&str>) -> Result<String, PlatformError>;

    /// Updates the friendly name (e.g. `PKEY_Device_DeviceDesc` on Windows).
    fn rename_endpoint(&self, device_id: Option<&str>, new_name: &str)
        -> Result<(), PlatformError>;
}

/// Low-level USB HID Feature Report transport for the Raspberry Pi Pico 2 W bridge
/// (`VID 0xCAFE`, `PID 0x4015` / `0x4005`, 64-byte Feature Reports 2 & 3).
pub trait PicoHidBackend: Send {
    /// Scans USB HID devices and returns all discovered GamePods Pico 2 W bridges.
    fn enumerate_devices(&self) -> Result<Vec<PicoDeviceInfo>, PlatformError>;

    /// Opens the first available Pico 2 W HID bridge.
    fn open(&mut self) -> Result<PicoDeviceInfo, PlatformError>;

    /// Closes any open HID device handle.
    fn close(&mut self);

    /// Returns `true` if a Pico 2 W HID handle is currently open.
    fn is_connected(&self) -> bool;

    /// Sends a 64-byte HID Feature Report (`buf[0]` is the report ID, e.g. `0x02`).
    fn set_feature_report(&mut self, report: &[u8; PICO_REPORT_SIZE]) -> Result<(), PlatformError>;

    /// Reads a 64-byte HID Feature Report for `report_id` (`0x02` or `0x03`).
    fn get_feature_report(
        &mut self,
        report_id: u8,
    ) -> Result<[u8; PICO_REPORT_SIZE], PlatformError>;
}

/// High-level typed RPC client wrapping any [`PicoHidBackend`] using
/// `airbridge-protocol`'s Report 2 & Report 3 binary codec.
pub struct PicoHidClient<B: PicoHidBackend> {
    backend: B,
    next_seq: u8,
}

impl<B: PicoHidBackend> PicoHidClient<B> {
    /// Creates a new RPC client over `backend`.
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            next_seq: 1,
        }
    }

    /// Borrows the underlying HID backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Mutably borrows the underlying HID backend.
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Opens the Pico 2 W HID device.
    pub fn open(&mut self) -> Result<PicoDeviceInfo, PlatformError> {
        self.backend.open()
    }

    /// Closes the Pico 2 W HID device.
    pub fn close(&mut self) {
        self.backend.close();
    }

    /// Returns `true` if the Pico 2 W HID device is open.
    pub fn is_connected(&self) -> bool {
        self.backend.is_connected()
    }

    /// Sends a [`PicoCommand`] via Feature Report 2 and returns the decoded [`PicoStatusReport`].
    pub fn send_command(&mut self, cmd: &PicoCommand) -> Result<PicoStatusReport, PlatformError> {
        let seq = self.alloc_seq();
        let frame = encode_report2_command(seq, cmd);
        self.backend.set_feature_report(&frame)?;
        let reply = self.backend.get_feature_report(REPORT_ID_CONTROL)?;
        let (_reply_seq, status) = decode_report2_status(&reply)?;
        Ok(status)
    }

    /// Queries the latest [`PicoStatusReport`] via Report 2 (`PicoCommand::GetStatus`).
    pub fn get_status(&mut self) -> Result<PicoStatusReport, PlatformError> {
        self.send_command(&PicoCommand::GetStatus)
    }

    /// Selects a Report 3 telemetry page via Report 2, then reads and decodes Report 3.
    pub fn read_telemetry(
        &mut self,
        page: PicoTelemetryPage,
    ) -> Result<PicoTelemetryReport, PlatformError> {
        let seq = self.alloc_seq();
        let sel = encode_report2_command(seq, &PicoCommand::SelectTelemetryPage(page));
        self.backend.set_feature_report(&sel)?;
        let raw = self.backend.get_feature_report(REPORT_ID_TELEMETRY)?;
        let (_reply_seq, report) = decode_report3(&raw)?;
        Ok(report)
    }

    fn alloc_seq(&mut self) -> u8 {
        let s = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        if self.next_seq == 0 {
            self.next_seq = 1;
        }
        s
    }
}

/// Reads the live `APDG` v1 Report 2 status snapshot from an open Pico 2 W HID backend.
pub fn apdg_get_status(
    hid: &mut dyn PicoHidBackend,
) -> Result<airbridge_protocol::pico::apdg::ApdgStatus, PlatformError> {
    let raw = hid.get_feature_report(airbridge_protocol::pico::apdg::REPORT_ID_CONTROL)?;
    Ok(airbridge_protocol::pico::apdg::decode_status(&raw)?)
}

fn apdg_result_label(code: u8) -> &'static str {
    use airbridge_protocol::pico::apdg::*;
    match code {
        RESULT_NONE => "none",
        RESULT_ACCEPTED => "accepted",
        RESULT_BUSY => "busy",
        RESULT_STALE => "stale target",
        RESULT_UNSUPPORTED => "unsupported",
        RESULT_DISCONNECTED => "disconnected",
        RESULT_MALFORMED => "malformed",
        RESULT_TRANSPORT => "transport error",
        _ => "unknown error",
    }
}

fn apdg_rpc_err_label(code: u8) -> &'static str {
    use airbridge_protocol::pico::apdg::*;
    match code {
        RPC_ERR_MALFORMED => "malformed",
        RPC_ERR_BUSY => "busy",
        RPC_ERR_STALE => "stale",
        RPC_ERR_DISCONNECTED => "disconnected",
        RPC_ERR_TIMEOUT => "timeout",
        RPC_ERR_TRANSPORT => "transport",
        RPC_ERR_UNSUPPORTED => "unsupported",
        RPC_ERR_CANCELLED => "cancelled",
        _ => "unknown",
    }
}

/// Sends an `APDG` v1 Report 2 command (`OP_RECONNECT_AIRPODS`, `OP_PAIR_AIRPODS`,
/// `OP_CHANGE_LISTENING_MODE`, or `OP_OPEN_PHONE_PAIRING`) and waits for its matching receipt.
pub fn apdg_send_command(
    hid: &mut dyn PicoHidBackend,
    opcode: u8,
    argument: u8,
) -> Result<airbridge_protocol::pico::apdg::ApdgStatus, PlatformError> {
    use airbridge_protocol::pico::apdg;

    let initial = apdg_get_status(hid)?;
    let next_seq = initial.last_command_sequence.wrapping_add(1).max(1);
    let frame = apdg::encode_command(
        opcode,
        initial.connection_generation,
        initial.selected_address,
        next_seq,
        argument,
    );
    hid.set_feature_report(&frame)?;

    let deadline = Instant::now() + Duration::from_millis(1800);
    while Instant::now() < deadline {
        let reply = apdg_get_status(hid)?;
        if reply.last_command_sequence == next_seq && reply.last_command_opcode == opcode {
            if reply.last_command_result == apdg::RESULT_ACCEPTED {
                return Ok(reply);
            }
            return Err(PlatformError::Hid(format!(
                "Pico APDG command {opcode} rejected ({})",
                apdg_result_label(reply.last_command_result)
            )));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err(PlatformError::Hid(format!(
        "Pico APDG command {opcode} timed out waiting for receipt"
    )))
}

/// Executes one bounded `APDG` v1 Report 3 RPC transaction (upload fragments -> commit -> paginate).
pub fn apdg_rpc_request(
    hid: &mut dyn PicoHidBackend,
    operation: u8,
    payload: &[u8],
) -> Result<Vec<u8>, PlatformError> {
    use airbridge_protocol::pico::apdg;

    if payload.is_empty() || payload.len() > apdg::MAX_RPC_PAYLOAD_LEN {
        return Err(PlatformError::Hid(format!(
            "invalid APDG RPC payload length: {}",
            payload.len()
        )));
    }
    let generation = apdg_get_status(hid)?.connection_generation;

    // Wait briefly if another client/poll has an in-flight Report 3 transaction.
    let admit_deadline = Instant::now() + Duration::from_millis(1200);
    let mut first_raw: Option<[u8; PICO_REPORT_SIZE]> = None;
    let mut page_changed = false;
    let initial_hdr = loop {
        if apdg_get_status(hid)?.connection_generation != generation {
            return Err(PlatformError::Hid("Pico session changed before RPC".into()));
        }
        let raw = hid.get_feature_report(apdg::REPORT_ID_RPC)?;
        let (hdr, _) = apdg::decode_rpc_frame(&raw)?;
        if hdr.connection_generation != generation {
            return Err(PlatformError::Hid("Pico session changed before RPC".into()));
        }
        let partial = hdr.response_phase == apdg::PHASE_COMPLETE
            && usize::from(hdr.fragment_offset) + usize::from(hdr.fragment_length)
                < usize::from(hdr.total_length);
        if hdr.response_phase != apdg::PHASE_ASSEMBLING
            && hdr.response_phase != apdg::PHASE_RUNNING
            && !partial
        {
            break hdr;
        }
        if let Some(prev) = first_raw {
            if prev != raw {
                page_changed = true;
            }
        } else {
            first_raw = Some(raw);
        }
        if Instant::now() >= admit_deadline {
            if partial && !page_changed {
                break hdr;
            }
            return Err(PlatformError::Hid("Pico APDG RPC busy".into()));
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    let sequence = initial_hdr.transaction_sequence.wrapping_add(1).max(1);

    let wait_phase = |hid: &mut dyn PicoHidBackend,
                      expected_phase: u8,
                      expected_offset: u16,
                      expected_total: Option<u16>|
     -> Result<(apdg::ApdgRpcHeader, Vec<u8>), PlatformError> {
        let deadline = Instant::now() + Duration::from_millis(2500);
        while Instant::now() < deadline {
            if apdg_get_status(hid)?.connection_generation != generation {
                return Err(PlatformError::Hid("Pico session changed during RPC".into()));
            }
            let raw = hid.get_feature_report(apdg::REPORT_ID_RPC)?;
            let (hdr, body) = apdg::decode_rpc_frame(&raw)?;
            if hdr.operation == operation
                && hdr.connection_generation == generation
                && hdr.transaction_sequence == sequence
            {
                if hdr.response_phase == apdg::PHASE_FAILED {
                    let err_code = raw[22];
                    return Err(PlatformError::Hid(format!(
                        "Pico APDG RPC failed ({}, code {err_code})",
                        apdg_rpc_err_label(err_code)
                    )));
                }
                if hdr.response_phase == expected_phase
                    && hdr.fragment_offset == expected_offset
                    && expected_total.is_none_or(|t| hdr.total_length == t)
                {
                    return Ok((hdr, body.to_vec()));
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Err(PlatformError::Hid("Pico APDG RPC timed out".into()))
    };

    // Upload payload in <= 42-byte fragments.
    let total_len = payload.len() as u16;
    let mut offset = 0usize;
    while offset < payload.len() {
        let end = (offset + apdg::MAX_FRAGMENT_LEN).min(payload.len());
        let chunk = &payload[offset..end];
        let frame = apdg::encode_rpc_frame(
            operation,
            generation,
            sequence,
            total_len,
            offset as u16,
            chunk,
        );
        hid.set_feature_report(&frame)?;
        let _ = wait_phase(hid, apdg::PHASE_ASSEMBLING, end as u16, Some(total_len))?;
        offset = end;
    }

    // Commit transaction and read response pages.
    let commit = apdg::encode_rpc_frame(apdg::RPC_OP_COMMIT, generation, sequence, 0, 0, &[]);
    hid.set_feature_report(&commit)?;
    let (mut page_hdr, mut page_body) = wait_phase(hid, apdg::PHASE_COMPLETE, 0, None)?;
    let resp_total = usize::from(page_hdr.total_length);
    if resp_total > 4096 {
        return Err(PlatformError::Hid(format!(
            "Pico APDG RPC response too large: {resp_total}"
        )));
    }
    let mut output = Vec::with_capacity(resp_total);
    while output.len() < resp_total {
        if usize::from(page_hdr.total_length) != resp_total || page_body.is_empty() {
            return Err(PlatformError::Hid("invalid APDG RPC pagination".into()));
        }
        output.extend_from_slice(&page_body);
        if output.len() > resp_total {
            return Err(PlatformError::Hid(
                "APDG RPC page exceeded total length".into(),
            ));
        }
        if output.len() == resp_total {
            break;
        }
        let next_off = output.len() as u16;
        let sel = apdg::encode_rpc_frame(
            apdg::RPC_OP_SELECT_PAGE,
            generation,
            sequence,
            0,
            next_off,
            &[],
        );
        hid.set_feature_report(&sel)?;
        let (hdr, body) = wait_phase(hid, apdg::PHASE_COMPLETE, next_off, Some(resp_total as u16))?;
        page_hdr = hdr;
        page_body = body;
    }

    if apdg_get_status(hid)?.connection_generation != generation {
        return Err(PlatformError::Hid("Pico session changed after RPC".into()));
    }
    Ok(output)
}

/// Executes an `APDG` v1 Typed Feature request (`RPC_OP_TYPED_FEATURE = 7`).
pub fn apdg_typed_request(
    hid: &mut dyn PicoHidBackend,
    payload: &[u8],
) -> Result<Vec<u8>, PlatformError> {
    apdg_rpc_request(
        hid,
        airbridge_protocol::pico::apdg::RPC_OP_TYPED_FEATURE,
        payload,
    )
}

/// Reads an `APDG` v1 raw cached AACP report slot (`RPC_OP_READ_CACHED = 3`).
pub fn apdg_read_cached(hid: &mut dyn PicoHidBackend, slot: u8) -> Result<Vec<u8>, PlatformError> {
    apdg_rpc_request(
        hid,
        airbridge_protocol::pico::apdg::RPC_OP_READ_CACHED,
        &[slot],
    )
}

pub use airbridge_protocol::types::{DriverSetupStatus, RunningProcessInfo, WindowsSpatialEngine};

/// Pure helper returning `true` when an OS-level spatial audio engine is active and
/// GamePods's built-in HRTF binauralizer must be bypassed to prevent double-spatialization.
pub const fn should_bypass_builtin_hrtf_for(engine: WindowsSpatialEngine) -> bool {
    !matches!(engine, WindowsSpatialEngine::Off)
}

/// Returns `true` when a CPAL stream callback error indicates a fatal device/stream loss
/// requiring capture shutdown so the daemon recovery loop can re-open capture.
#[allow(dead_code)]
pub(crate) fn is_fatal_cpal_stream_error(err: &cpal::Error) -> bool {
    matches!(
        err.kind(),
        cpal::ErrorKind::DeviceNotAvailable
            | cpal::ErrorKind::StreamInvalidated
            | cpal::ErrorKind::HostUnavailable
    )
}

/// Outcome of polling `IAudioCaptureClient::GetNextPacketSize` in the WASAPI loopback loop.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WasapiPollOutcome {
    Packet(u32),
    Empty,
    Fatal,
}

/// Classifies the `Result<u32, E>` returned by WASAPI `GetNextPacketSize`:
/// `Err(_)` (e.g. `AUDCLNT_E_DEVICE_INVALIDATED` or `AUDCLNT_E_SERVICE_NOT_RUNNING`) must
/// terminate the capture loop so `running` clears and daemon recovery can restart audio.
#[allow(dead_code)]
pub(crate) fn classify_wasapi_next_packet<E>(result: &Result<u32, E>) -> WasapiPollOutcome {
    match result {
        Ok(0) => WasapiPollOutcome::Empty,
        Ok(frames) => WasapiPollOutcome::Packet(*frames),
        Err(_) => WasapiPollOutcome::Fatal,
    }
}

/// Returns `true` when WASAPI `GetBuffer` returned a fatal HRESULT requiring loop exit.
#[allow(dead_code)]
pub(crate) fn is_wasapi_get_buffer_fatal<E>(result: &Result<(), E>) -> bool {
    result.is_err()
}

/// Case-insensitive, `.exe`-agnostic voice-chat executable matcher shared by all ChatMix backends.
pub(crate) fn is_voice_chat_app(process_name: &str, voice_apps: &[String]) -> bool {
    let norm = normalize_process_name(process_name);
    if norm.is_empty() {
        return false;
    }
    voice_apps.iter().any(|v| normalize_process_name(v) == norm)
}

/// Escapes an executable path per the XDG Desktop Entry Specification `Exec` quoting rules
/// and rejects control characters (`\r`, `\n`, `\0`) to prevent `.desktop` key/command injection.
#[allow(dead_code)]
pub(crate) fn format_xdg_autostart_entry(exe: &str) -> Result<String, PlatformError> {
    if exe.is_empty() || exe.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(PlatformError::Backend(
            "autostart executable path cannot be empty or contain control characters".into(),
        ));
    }
    let mut escaped = String::with_capacity(exe.len() + 8);
    for ch in exe.chars() {
        match ch {
            '\\' | '"' | '`' | '$' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            '%' => escaped.push_str("%%"),
            _ => escaped.push(ch),
        }
    }
    Ok(format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=GamePods\n\
         Exec=\"{escaped}\" run\n\
         X-GNOME-Autostart-enabled=true\n"
    ))
}

/// Sanitizes a PulseAudio/PipeWire property string value (`device.description="..."`)
/// by removing quotes, backslashes, and control characters.
#[allow(dead_code)]
pub(crate) fn sanitize_pulseaudio_prop_value(value: &str) -> String {
    value
        .chars()
        .filter(|&c| !c.is_control() && c != '"' && c != '\\')
        .collect()
}

/// Reaps a spawned notification child process in a detached background thread so Unix
/// daemons do not accumulate `<defunct>` zombie processes.
#[allow(dead_code)]
pub(crate) fn reap_child_in_background(mut child: std::process::Child) {
    let _ = std::thread::Builder::new()
        .name("gamepods-notify-reaper".into())
        .spawn(move || {
            let _ = child.wait();
        });
}

/// Standard OS virtual key codes supported by [`InputDispatcher`] (1:1 transparent OS input).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyCode {
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
    I,
    J,
    K,
    L,
    M,
    N,
    O,
    P,
    Q,
    R,
    S,
    T,
    U,
    V,
    W,
    X,
    Y,
    Z,
    Digit0,
    Digit1,
    Digit2,
    Digit3,
    Digit4,
    Digit5,
    Digit6,
    Digit7,
    Digit8,
    Digit9,
    F1,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    F12,
    Space,
    Tab,
    Enter,
    Escape,
    LeftShift,
    LeftCtrl,
    LeftAlt,
    MediaPlayPause,
    MediaNextTrack,
    MediaPrevTrack,
    VolumeMute,
}

impl KeyCode {
    /// Parses a human-friendly key token (case-insensitive), e.g. `"Q"`, `"E"`, `"F9"`, `"Ctrl"`.
    pub fn parse(token: &str) -> Option<Self> {
        match token.trim().to_ascii_lowercase().as_str() {
            "a" => Some(Self::A),
            "b" => Some(Self::B),
            "c" => Some(Self::C),
            "d" => Some(Self::D),
            "e" => Some(Self::E),
            "f" => Some(Self::F),
            "g" => Some(Self::G),
            "h" => Some(Self::H),
            "i" => Some(Self::I),
            "j" => Some(Self::J),
            "k" => Some(Self::K),
            "l" => Some(Self::L),
            "m" => Some(Self::M),
            "n" => Some(Self::N),
            "o" => Some(Self::O),
            "p" => Some(Self::P),
            "q" => Some(Self::Q),
            "r" => Some(Self::R),
            "s" => Some(Self::S),
            "t" => Some(Self::T),
            "u" => Some(Self::U),
            "v" => Some(Self::V),
            "w" => Some(Self::W),
            "x" => Some(Self::X),
            "y" => Some(Self::Y),
            "z" => Some(Self::Z),
            "0" | "digit0" => Some(Self::Digit0),
            "1" | "digit1" => Some(Self::Digit1),
            "2" | "digit2" => Some(Self::Digit2),
            "3" | "digit3" => Some(Self::Digit3),
            "4" | "digit4" => Some(Self::Digit4),
            "5" | "digit5" => Some(Self::Digit5),
            "6" | "digit6" => Some(Self::Digit6),
            "7" | "digit7" => Some(Self::Digit7),
            "8" | "digit8" => Some(Self::Digit8),
            "9" | "digit9" => Some(Self::Digit9),
            "f1" => Some(Self::F1),
            "f2" => Some(Self::F2),
            "f3" => Some(Self::F3),
            "f4" => Some(Self::F4),
            "f5" => Some(Self::F5),
            "f6" => Some(Self::F6),
            "f7" => Some(Self::F7),
            "f8" => Some(Self::F8),
            "f9" => Some(Self::F9),
            "f10" => Some(Self::F10),
            "f11" => Some(Self::F11),
            "f12" => Some(Self::F12),
            "space" => Some(Self::Space),
            "tab" => Some(Self::Tab),
            "enter" | "return" => Some(Self::Enter),
            "esc" | "escape" => Some(Self::Escape),
            "shift" | "lshift" | "leftshift" | "left_shift" => Some(Self::LeftShift),
            "ctrl" | "control" | "lctrl" | "leftctrl" | "left_ctrl" => Some(Self::LeftCtrl),
            "alt" | "option" | "lalt" | "leftalt" | "left_alt" => Some(Self::LeftAlt),
            "media_play_pause" | "playpause" => Some(Self::MediaPlayPause),
            "media_next_track" | "nexttrack" => Some(Self::MediaNextTrack),
            "media_prev_track" | "prevtrack" => Some(Self::MediaPrevTrack),
            "volume_mute" | "mute" => Some(Self::VolumeMute),
            _ => None,
        }
    }
}

/// Parsed keyboard shortcut (optional modifiers + primary key), e.g. `"Ctrl+Shift+M"` or `"Q"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyChord {
    pub modifiers: Vec<KeyCode>,
    pub key: KeyCode,
}

impl KeyChord {
    /// Parses a `+`-delimited keybind string such as `"Q"` or `"Ctrl+Shift+M"`.
    pub fn parse(spec: &str) -> Option<Self> {
        let parts: Vec<&str> = spec
            .split('+')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if parts.is_empty() {
            return None;
        }
        let key = KeyCode::parse(parts.last()?)?;
        let mut modifiers = Vec::with_capacity(parts.len() - 1);
        for &m in &parts[..parts.len() - 1] {
            modifiers.push(KeyCode::parse(m)?);
        }
        Some(Self { modifiers, key })
    }
}

/// Cross-platform OS Spatial Sound detection & toggle (Windows Sonic / Dolby Atmos / DTS:X)
/// with built-in double-spatialization guard.
pub trait SpatialSoundControl: Send + Sync {
    /// Lists spatial audio engines installed on this host.
    fn installed_engines(&self) -> Result<Vec<WindowsSpatialEngine>, PlatformError>;

    /// Returns the currently active OS spatial audio engine (`Off` if disabled/unsupported).
    fn active_engine(&self) -> Result<WindowsSpatialEngine, PlatformError>;

    /// Attempts to switch the active OS spatial audio engine.
    fn set_engine(&self, engine: WindowsSpatialEngine) -> Result<(), PlatformError>;

    /// Returns `true` when an OS-level spatial engine is active so GamePods's built-in HRTF
    /// binauralizer must bypass itself to avoid double-spatialization.
    fn should_bypass_builtin_hrtf(&self) -> bool {
        self.active_engine()
            .map(should_bypass_builtin_hrtf_for)
            .unwrap_or(false)
    }
}

/// Cross-platform running process enumerator powering the user-selectable Auto-Gaming watchlist.
pub trait ProcessEnumerator: Send + Sync {
    /// Lists currently running desktop processes (deduplicated by process name).
    fn list_running_processes(&self) -> Result<Vec<RunningProcessInfo>, PlatformError>;
}

/// Cross-platform desktop microphone enumeration & selection for Smart Desktop Mic Pairing.
pub trait DesktopMicManager: Send + Sync {
    /// Lists available desktop capture/microphone endpoints.
    fn list_microphones(&self) -> Result<Vec<AudioDeviceInfo>, PlatformError>;

    /// Returns the currently active default microphone endpoint.
    fn default_microphone(&self) -> Result<AudioDeviceInfo, PlatformError>;

    /// Selects the preferred default desktop microphone by device ID or name.
    fn set_default_microphone(&self, device_id: &str) -> Result<(), PlatformError>;
}

/// Cross-platform workstation/screen lock observer for Smart Walk-Away Handoff.
pub trait SessionLockObserver: Send + Sync {
    /// Returns `true` if the user's desktop session / lock screen is currently locked.
    fn is_screen_locked(&self) -> Result<bool, PlatformError>;
}

/// Cross-platform Start-at-Login registration manager.
pub trait StartupManager: Send + Sync {
    /// Returns `true` if GamePods is configured to launch automatically at user login.
    fn is_start_at_login(&self) -> Result<bool, PlatformError>;

    /// Enables or disables Start-at-Login using `executable_path` (defaults to `current_exe()`).
    fn set_start_at_login(
        &self,
        enabled: bool,
        executable_path: Option<&str>,
    ) -> Result<(), PlatformError>;
}

/// Strictly transparent 1:1 OS keyboard & mouse-button state adapter for Head-Tilt Lean
/// and Nod/Shake gesture bindings. Uses standard public OS input APIs only.
pub trait InputDispatcher: Send + Sync {
    /// Sends a standard OS key-down event for `key`.
    fn key_down(&self, key: KeyCode) -> Result<(), PlatformError>;

    /// Sends a standard OS key-up event for `key`.
    fn key_up(&self, key: KeyCode) -> Result<(), PlatformError>;

    /// Sends a clean key-down followed by key-up for `key`.
    fn tap_key(&self, key: KeyCode) -> Result<(), PlatformError> {
        self.key_down(key)?;
        self.key_up(key)
    }

    /// Dispatches a modifier+key chord transparently (`modifiers down -> key tap -> modifiers up`).
    fn tap_chord(&self, chord: &KeyChord) -> Result<(), PlatformError> {
        let mut pressed = Vec::with_capacity(chord.modifiers.len());
        for &m in &chord.modifiers {
            if let Err(err) = self.key_down(m) {
                for p in pressed.into_iter().rev() {
                    let _ = self.key_up(p);
                }
                return Err(err);
            }
            pressed.push(m);
        }
        let res = self.tap_key(chord.key);
        for p in pressed.into_iter().rev() {
            let _ = self.key_up(p);
        }
        res
    }

    /// Queries whether the primary right mouse button (ADS gate) is currently held down.
    fn is_right_mouse_down(&self) -> Result<bool, PlatformError>;
}

/// Summary returned by [`ChatMixController::apply_chatmix`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ChatMixApplied {
    pub balance: f32,
    pub game_gain: f32,
    pub chat_gain: f32,
    pub voice_sessions_updated: usize,
    pub game_sessions_updated: usize,
}

/// Pure helper computing `(game_gain, chat_gain)` for a ChatMix balance in `-1.0..=1.0`:
/// - `0.0`: `(1.0, 1.0)` (equal full volume)
/// - `-1.0` (Game focus): `(1.0, 0.0)` (attenuates voice chat)
/// - `+1.0` (Chat focus): `(0.0, 1.0)` (attenuates game/media)
pub fn chatmix_gains(balance: f32) -> (f32, f32) {
    let b = if balance.is_finite() {
        balance.clamp(-1.0, 1.0)
    } else {
        0.0
    };
    if b < 0.0 {
        (1.0, (1.0 + b).clamp(0.0, 1.0))
    } else {
        ((1.0 - b).clamp(0.0, 1.0), 1.0)
    }
}

/// Cross-platform Game / Voice Chat volume mixer (WASAPI per-session on Windows,
/// PipeWire/PulseAudio sink-inputs on Linux, graceful state tracker on macOS/Mock).
pub trait ChatMixController: Send + Sync {
    /// Applies Game ↔ Voice Chat balance (`-1.0..=1.0`) across active audio sessions.
    fn apply_chatmix(
        &self,
        balance: f32,
        voice_apps: &[String],
    ) -> Result<ChatMixApplied, PlatformError>;

    /// Returns the most recently applied ChatMix balance (`-1.0..=1.0`).
    fn current_balance(&self) -> f32;
}

/// Cross-platform OS idle keyboard/mouse input observer powering AFK / Bedtime fade-out.
pub trait IdleInputObserver: Send + Sync {
    /// Returns elapsed seconds since the last user keyboard or mouse input event.
    fn seconds_since_last_input(&self) -> Result<u64, PlatformError>;
}

/// Cross-platform non-blocking native desktop notification dispatcher.
pub trait NativeNotifier: Send + Sync {
    /// Dispatches a native OS notification (`title`, `body`) safely without shell interpolation.
    fn notify(&self, title: &str, body: &str) -> Result<(), PlatformError>;
}

/// Cross-platform reversible USB Bluetooth driver / udev setup inspector.
pub trait DriverSetupHelper: Send + Sync {
    /// Inspects current OS USB/WinUSB/udev readiness and returns actionable setup & rollback hints.
    fn inspect_driver_setup(&self) -> Result<DriverSetupStatus, PlatformError>;
}

/// Convenience bundle holding boxed trait objects for all OS platform subsystems.
pub struct PlatformBundle {
    pub capture: Box<dyn AudioCaptureSource>,
    pub volume: Box<dyn SystemVolumeSync>,
    pub media: Box<dyn MediaSessionControl>,
    pub renamer: Box<dyn EndpointRenamer>,
    pub pico_hid: Box<dyn PicoHidBackend>,
    pub spatial_sound: Box<dyn SpatialSoundControl>,
    pub processes: Box<dyn ProcessEnumerator>,
    pub microphones: Box<dyn DesktopMicManager>,
    pub session_lock: Box<dyn SessionLockObserver>,
    pub startup: Box<dyn StartupManager>,
    pub input: Box<dyn InputDispatcher>,
    pub chatmix: Box<dyn ChatMixController>,
    pub idle_observer: Box<dyn IdleInputObserver>,
    pub notifier: Box<dyn NativeNotifier>,
    pub driver_setup: Box<dyn DriverSetupHelper>,
}

/// Strips invisible Unicode format/control characters (such as zero-width spaces and bidi
/// markers that anti-cheat systems like Call of Duty Ricochet inject into window titles) and
/// collapses redundant whitespace.
#[allow(dead_code)]
pub(crate) fn sanitize_window_title(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{00AD}'
                        | '\u{034F}'
                        | '\u{061C}'
                        | '\u{115F}'
                        | '\u{1160}'
                        | '\u{17B4}'
                        | '\u{17B5}'
                        | '\u{180E}'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2060}'..='\u{206F}'
                        | '\u{3164}'
                        | '\u{FE00}'..='\u{FE0F}'
                        | '\u{FEFF}'
                        | '\u{FFA0}'
                )
        })
        .collect();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Derives a friendly game title from a known PC game-library install path (Steam, Xbox,
/// Epic, Riot, GOG, EA, Ubisoft) when a fullscreen/anti-cheat game does not expose a readable
/// window title. Skips crash handlers, anti-cheat helpers, and redistributable utilities.
#[allow(dead_code)]
pub(crate) fn extract_game_library_title(exe_path: &str, exe_name: &str) -> Option<String> {
    let lower_exe = exe_name.to_ascii_lowercase();
    for skip in [
        "crashhandler",
        "crashreport",
        "crashpad",
        "anti-cheat",
        "anticheat",
        "battleye",
        "easyanticheat",
        "vcredist",
        "redist",
        "updater",
        "launcher",
        "bootstrapper",
        "broker",
        "helper",
        "service",
        "overlay",
        "uninstall",
        "setup",
    ] {
        if lower_exe.contains(skip) {
            return None;
        }
    }

    let parts: Vec<&str> = exe_path
        .split(['\\', '/'])
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() < 3 {
        return None;
    }

    // Two-segment library roots: <...>/steamapps/common/<GameName>/<...>/<exe>
    for pair in [
        ("steamapps", "common"),
        ("gog galaxy", "games"),
        ("ubisoft game launcher", "games"),
    ] {
        for i in 0..parts.len().saturating_sub(3) {
            if parts[i].eq_ignore_ascii_case(pair.0) && parts[i + 1].eq_ignore_ascii_case(pair.1) {
                let title = parts[i + 2].trim();
                if !title.is_empty() && !title.eq_ignore_ascii_case("steamworks shared") {
                    return Some(title.to_string());
                }
            }
        }
    }

    // Single-segment library roots: <...>/XboxGames/<GameName>/<...>/<exe>
    for root in ["xboxgames", "epic games", "riot games", "ea games"] {
        for i in 0..parts.len().saturating_sub(2) {
            if parts[i].eq_ignore_ascii_case(root) {
                let title = parts[i + 1].trim();
                if !title.is_empty()
                    && !title.eq_ignore_ascii_case("launcher")
                    && !title.eq_ignore_ascii_case("riot client")
                {
                    return Some(title.to_string());
                }
            }
        }
    }

    None
}

/// Constructs the native OS platform bundle for the current target OS.
pub fn native_platform() -> PlatformBundle {
    #[cfg(target_os = "windows")]
    {
        PlatformBundle {
            capture: Box::new(windows::WindowsAudioCapture::new()),
            volume: Box::new(windows::WindowsVolumeSync::new()),
            media: Box::new(windows::WindowsMediaControl::new()),
            renamer: Box::new(windows::WindowsEndpointRenamer::new()),
            pico_hid: Box::new(windows::WindowsPicoHid::new()),
            spatial_sound: Box::new(windows::WindowsSpatialSoundControl::new()),
            processes: Box::new(windows::WindowsProcessEnumerator::new()),
            microphones: Box::new(windows::WindowsDesktopMicManager::new()),
            session_lock: Box::new(windows::WindowsSessionLockObserver::new()),
            startup: Box::new(windows::WindowsStartupManager::new()),
            input: Box::new(windows::WindowsInputDispatcher::new()),
            chatmix: Box::new(windows::WindowsChatMixController::new()),
            idle_observer: Box::new(windows::WindowsIdleInputObserver::new()),
            notifier: Box::new(windows::WindowsNativeNotifier::new()),
            driver_setup: Box::new(windows::WindowsDriverSetupHelper::new()),
        }
    }
    #[cfg(target_os = "macos")]
    {
        PlatformBundle {
            capture: Box::new(macos::MacOsAudioCapture::new()),
            volume: Box::new(macos::MacOsVolumeSync::new()),
            media: Box::new(macos::MacOsMediaControl::new()),
            renamer: Box::new(macos::MacOsEndpointRenamer::new()),
            pico_hid: Box::new(macos::MacOsPicoHid::new()),
            spatial_sound: Box::new(macos::MacOsSpatialSoundControl::new()),
            processes: Box::new(macos::MacOsProcessEnumerator::new()),
            microphones: Box::new(macos::MacOsDesktopMicManager::new()),
            session_lock: Box::new(macos::MacOsSessionLockObserver::new()),
            startup: Box::new(macos::MacOsStartupManager::new()),
            input: Box::new(macos::MacOsInputDispatcher::new()),
            chatmix: Box::new(macos::MacOsChatMixController::new()),
            idle_observer: Box::new(macos::MacOsIdleInputObserver::new()),
            notifier: Box::new(macos::MacOsNativeNotifier::new()),
            driver_setup: Box::new(macos::MacOsDriverSetupHelper::new()),
        }
    }
    #[cfg(target_os = "linux")]
    {
        PlatformBundle {
            capture: Box::new(linux::LinuxAudioCapture::new()),
            volume: Box::new(linux::LinuxVolumeSync::new()),
            media: Box::new(linux::LinuxMediaControl::new()),
            renamer: Box::new(linux::LinuxEndpointRenamer::new()),
            pico_hid: Box::new(linux::LinuxPicoHid::new()),
            spatial_sound: Box::new(linux::LinuxSpatialSoundControl::new()),
            processes: Box::new(linux::LinuxProcessEnumerator::new()),
            microphones: Box::new(linux::LinuxDesktopMicManager::new()),
            session_lock: Box::new(linux::LinuxSessionLockObserver::new()),
            startup: Box::new(linux::LinuxStartupManager::new()),
            input: Box::new(linux::LinuxInputDispatcher::new()),
            chatmix: Box::new(linux::LinuxChatMixController::new()),
            idle_observer: Box::new(linux::LinuxIdleInputObserver::new()),
            notifier: Box::new(linux::LinuxNativeNotifier::new()),
            driver_setup: Box::new(linux::LinuxDriverSetupHelper::new()),
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        mock_platform()
    }
}

/// Constructs a deterministic in-memory mock platform bundle (works on every OS).
pub fn mock_platform() -> PlatformBundle {
    PlatformBundle {
        capture: Box::new(mock::MockAudioCapture::new()),
        volume: Box::new(mock::MockVolumeSync::new(0.5, false)),
        media: Box::new(mock::MockMediaControl::new(false)),
        renamer: Box::new(mock::MockEndpointRenamer::new("AirPods Pro")),
        pico_hid: Box::new(mock::MockPicoHid::new()),
        spatial_sound: Box::new(mock::MockSpatialSoundControl::new()),
        processes: Box::new(mock::MockProcessEnumerator::new()),
        microphones: Box::new(mock::MockDesktopMicManager::new()),
        session_lock: Box::new(mock::MockSessionLockObserver::new(false)),
        startup: Box::new(mock::MockStartupManager::new(false)),
        input: Box::new(mock::MockInputDispatcher::new()),
        chatmix: Box::new(mock::MockChatMixController::new()),
        idle_observer: Box::new(mock::MockIdleInputObserver::new(0)),
        notifier: Box::new(mock::MockNativeNotifier::new()),
        driver_setup: Box::new(mock::MockDriverSetupHelper::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_guard_suppresses_matching_writes_within_window() {
        let guard = EchoGuard::new(Duration::from_millis(300), 0.02);
        let t0 = Instant::now();
        guard.record_write_at(0.65, Some(false), t0);

        // Matching echo within window -> suppressed.
        assert!(guard.should_suppress_at(0.66, false, t0 + Duration::from_millis(120)));
        // Different volume (user turned knob) -> NOT suppressed.
        assert!(!guard.should_suppress_at(0.80, false, t0 + Duration::from_millis(120)));
        // Different mute state -> NOT suppressed.
        assert!(!guard.should_suppress_at(0.65, true, t0 + Duration::from_millis(120)));
        // Expired window -> NOT suppressed.
        assert!(!guard.should_suppress_at(0.65, false, t0 + Duration::from_millis(400)));
    }

    #[test]
    fn avrcp_volume_conversion_bounds() {
        assert_eq!(
            VolumeState {
                level: 0.0,
                muted: false
            }
            .to_avrcp_volume(),
            0
        );
        assert_eq!(
            VolumeState {
                level: 1.0,
                muted: false
            }
            .to_avrcp_volume(),
            127
        );
        assert!((VolumeState::from_avrcp_volume(127) - 1.0).abs() < 1e-6);
        assert!((VolumeState::from_avrcp_volume(200) - 1.0).abs() < 1e-6);
    }

    #[test]
    fn wasapi_and_cpal_fatal_capture_errors_signal_stream_stop() {
        // AUDCLNT_E_DEVICE_INVALIDATED = 0x88890004u32 as i32
        const AUDCLNT_E_DEVICE_INVALIDATED: i32 = 0x8889_0004_u32 as i32;
        assert_eq!(
            classify_wasapi_next_packet::<i32>(&Ok(0)),
            WasapiPollOutcome::Empty
        );
        assert_eq!(
            classify_wasapi_next_packet::<i32>(&Ok(480)),
            WasapiPollOutcome::Packet(480)
        );
        assert_eq!(
            classify_wasapi_next_packet(&Err(AUDCLNT_E_DEVICE_INVALIDATED)),
            WasapiPollOutcome::Fatal
        );
        assert!(!is_wasapi_get_buffer_fatal::<i32>(&Ok(())));
        assert!(is_wasapi_get_buffer_fatal(&Err(
            AUDCLNT_E_DEVICE_INVALIDATED
        )));

        assert!(is_fatal_cpal_stream_error(&cpal::Error::with_message(
            cpal::ErrorKind::DeviceNotAvailable,
            "unplugged"
        )));
        assert!(is_fatal_cpal_stream_error(&cpal::Error::with_message(
            cpal::ErrorKind::StreamInvalidated,
            "format changed"
        )));
        assert!(is_fatal_cpal_stream_error(&cpal::Error::with_message(
            cpal::ErrorKind::HostUnavailable,
            "daemon restarted"
        )));
        assert!(!is_fatal_cpal_stream_error(&cpal::Error::with_message(
            cpal::ErrorKind::UnsupportedConfig,
            "transient"
        )));
    }

    #[test]
    fn xdg_autostart_escaping_and_pulseaudio_prop_sanitization() {
        // Control characters (newline/CR/NUL) must be rejected to prevent .desktop injection.
        assert!(format_xdg_autostart_entry("").is_err());
        assert!(format_xdg_autostart_entry("/usr/bin/app\nExec=/bin/evil").is_err());
        assert!(format_xdg_autostart_entry("/usr/bin/app\rfoo").is_err());
        assert!(format_xdg_autostart_entry("/usr/bin/app\0foo").is_err());

        // Special characters per XDG Exec quoting spec must be escaped.
        let entry =
            format_xdg_autostart_entry(r#"/opt/Game "Pods"/$HOME/`id`/100%\bin/gamepods"#).unwrap();
        assert!(
            entry.contains(r#"Exec="/opt/Game \"Pods\"/\$HOME/\`id\`/100%%\\bin/gamepods" run"#)
        );

        // PulseAudio property values strip quotes, backslashes, and control chars.
        assert_eq!(
            sanitize_pulseaudio_prop_value("Luke's \"AirPods\"\\Pro\n\t3"),
            "Luke's AirPodsPro3"
        );
    }

    #[test]
    fn chatmix_matches_uppercase_exe_and_mixed_case_voice_apps() {
        let voice_apps = vec![
            "Discord.exe".to_owned(),
            "TS3Client_Win64.EXE".to_owned(),
            "mumble".to_owned(),
        ];
        assert!(is_voice_chat_app("DISCORD.EXE", &voice_apps));
        assert!(is_voice_chat_app("discord", &voice_apps));
        assert!(is_voice_chat_app("C:\\Apps\\Discord.EXE", &voice_apps));
        assert!(is_voice_chat_app("ts3client_win64.exe", &voice_apps));
        assert!(is_voice_chat_app("Mumble.EXE", &voice_apps));
        assert!(!is_voice_chat_app("WARDOGS.EXE", &voice_apps));

        let mock = mock::MockChatMixController::new();
        mock.set_sessions(vec!["DISCORD.EXE".into(), "WARDOGS.EXE".into()]);
        let applied = mock.apply_chatmix(0.5, &voice_apps).unwrap();
        assert_eq!(applied.voice_sessions_updated, 1);
        assert_eq!(applied.game_sessions_updated, 1);
    }

    #[test]
    fn extract_game_library_title_identifies_games_and_skips_helpers() {
        assert_eq!(
            extract_game_library_title(
                r"C:\Program Files (x86)\Steam\steamapps\common\Call of Duty HQ\cod.exe",
                "cod.exe"
            )
            .as_deref(),
            Some("Call of Duty HQ")
        );
        assert_eq!(
            extract_game_library_title(
                r"C:\Program Files (x86)\Steam\steamapps\common\Call of Duty HQ\codCrashHandler.exe",
                "codCrashHandler.exe"
            ),
            None
        );
        assert_eq!(
            extract_game_library_title(
                r"C:\XboxGames\Forza Horizon 5\Content\ForzaHorizon5.exe",
                "ForzaHorizon5.exe"
            )
            .as_deref(),
            Some("Forza Horizon 5")
        );
        assert_eq!(
            extract_game_library_title(
                r"C:\Program Files\Epic Games\Fortnite\FortniteGame\Binaries\Win64\FortniteClient-Win64-Shipping.exe",
                "FortniteClient-Win64-Shipping.exe"
            )
            .as_deref(),
            Some("Fortnite")
        );
        assert_eq!(
            extract_game_library_title(r"C:\Windows\System32\svchost.exe", "svchost.exe"),
            None
        );

        // Strips Ricochet-style zero-width format characters injected into window titles.
        let obf = "\u{200B}C\u{200B}a\u{200B}l\u{200B}l\u{200B} \u{200B}o\u{200B}f\u{200B} \u{200B}D\u{200B}u\u{200B}t\u{200B}y\u{00AE}\u{200B}\u{200C}\u{FEFF}";
        assert_eq!(sanitize_window_title(obf), "Call of Duty\u{00AE}");
    }

    #[test]
    fn tap_chord_releases_pressed_modifiers_in_reverse_order_on_partial_failure() {
        struct FailingDispatcher {
            fail_down_on: Option<KeyCode>,
            events: Mutex<Vec<(&'static str, KeyCode)>>,
        }

        impl InputDispatcher for FailingDispatcher {
            fn key_down(&self, key: KeyCode) -> Result<(), PlatformError> {
                self.events.lock().unwrap().push(("down", key));
                if self.fail_down_on == Some(key) {
                    return Err(PlatformError::Backend("simulated key_down failure".into()));
                }
                Ok(())
            }

            fn key_up(&self, key: KeyCode) -> Result<(), PlatformError> {
                self.events.lock().unwrap().push(("up", key));
                Ok(())
            }

            fn is_right_mouse_down(&self) -> Result<bool, PlatformError> {
                Ok(false)
            }
        }

        // Failure on the third modifier must release the first two in reverse order and skip the main key.
        let dispatcher = FailingDispatcher {
            fail_down_on: Some(KeyCode::LeftAlt),
            events: Mutex::new(Vec::new()),
        };
        let chord = KeyChord {
            modifiers: vec![KeyCode::LeftCtrl, KeyCode::LeftShift, KeyCode::LeftAlt],
            key: KeyCode::Q,
        };
        assert!(dispatcher.tap_chord(&chord).is_err());
        assert_eq!(
            *dispatcher.events.lock().unwrap(),
            vec![
                ("down", KeyCode::LeftCtrl),
                ("down", KeyCode::LeftShift),
                ("down", KeyCode::LeftAlt),
                ("up", KeyCode::LeftShift),
                ("up", KeyCode::LeftCtrl),
            ]
        );

        // Failure on the main key must still release all pressed modifiers in reverse order.
        let dispatcher_key_fail = FailingDispatcher {
            fail_down_on: Some(KeyCode::Q),
            events: Mutex::new(Vec::new()),
        };
        assert!(dispatcher_key_fail.tap_chord(&chord).is_err());
        assert_eq!(
            *dispatcher_key_fail.events.lock().unwrap(),
            vec![
                ("down", KeyCode::LeftCtrl),
                ("down", KeyCode::LeftShift),
                ("down", KeyCode::LeftAlt),
                ("down", KeyCode::Q),
                ("up", KeyCode::LeftAlt),
                ("up", KeyCode::LeftShift),
                ("up", KeyCode::LeftCtrl),
            ]
        );
    }
}
