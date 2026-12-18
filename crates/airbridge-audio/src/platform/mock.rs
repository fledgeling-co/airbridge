//! Deterministic in-memory mock platform backend for cross-OS unit and integration tests.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;

use airbridge_protocol::aacp::{EarState, ListeningMode};
use airbridge_protocol::latency::{AudioCodec, LatencyMode};
use airbridge_protocol::pico::{
    decode_report2_command, encode_report2_status, encode_report3, PicoAudioProfile,
    PicoCachedModelEarReport, PicoCommand, PicoFirmwareVersion, PicoLinkState,
    PicoPerformanceReport, PicoRpcStatus, PicoStatusReport, PicoTelemetryPage, PicoTelemetryReport,
    PICO_PID_STANDARD, PICO_REPORT_SIZE, PICO_USB_VID, REPORT_ID_CONTROL, REPORT_ID_TELEMETRY,
};

use super::{
    chatmix_gains, is_voice_chat_app, AudioCaptureSource, AudioDeviceInfo, CaptureSessionInfo,
    ChatMixApplied, ChatMixController, DesktopMicManager, DriverSetupHelper, DriverSetupStatus,
    EchoGuard, EndpointRenamer, IdleInputObserver, InputDispatcher, KeyCode, MediaSessionControl,
    NativeNotifier, PicoDeviceInfo, PicoHidBackend, PlatformError, ProcessEnumerator,
    RunningProcessInfo, SessionLockObserver, SpatialSoundControl, StartupManager, SystemVolumeSync,
    VolumeState, WindowsSpatialEngine,
};
use crate::ring::{AudioProducer, CHANNELS, SAMPLE_RATE};

/// Deterministic in-memory [`AudioCaptureSource`].
pub struct MockAudioCapture {
    devices: Vec<AudioDeviceInfo>,
    running: bool,
    producer: Option<AudioProducer>,
    active_device: Option<AudioDeviceInfo>,
}

impl Default for MockAudioCapture {
    fn default() -> Self {
        Self::new()
    }
}

impl MockAudioCapture {
    pub fn new() -> Self {
        Self {
            devices: vec![AudioDeviceInfo {
                id: "mock-default-out".to_string(),
                name: "Mock Stereo Loopback".to_string(),
                is_default: true,
                is_loopback: true,
                sample_rate: SAMPLE_RATE,
                channels: CHANNELS as u16,
            }],
            running: false,
            producer: None,
            active_device: None,
        }
    }

    /// Injects deterministic interleaved stereo `i16` samples into the active capture ring.
    pub fn inject_pcm(&mut self, samples: &[i16]) -> Result<usize, PlatformError> {
        let prod = self
            .producer
            .as_mut()
            .ok_or_else(|| PlatformError::Backend("mock capture is not running".into()))?;
        Ok(prod.push_i16(samples))
    }

    /// Injects deterministic stereo sine-wave frames into the active capture ring.
    pub fn inject_sine_frames(
        &mut self,
        frames_per_ch: usize,
        freq_hz: f64,
        amplitude: i16,
    ) -> Result<usize, PlatformError> {
        let mut buf = vec![0i16; frames_per_ch * CHANNELS];
        for i in 0..frames_per_ch {
            let s = ((2.0 * std::f64::consts::PI * freq_hz * i as f64 / SAMPLE_RATE as f64).sin()
                * amplitude as f64)
                .round() as i16;
            buf[2 * i] = s;
            buf[2 * i + 1] = s;
        }
        self.inject_pcm(&buf)
    }

    pub fn active_device(&self) -> Option<&AudioDeviceInfo> {
        self.active_device.as_ref()
    }
}

impl AudioCaptureSource for MockAudioCapture {
    fn list_devices(&self) -> Result<Vec<AudioDeviceInfo>, PlatformError> {
        Ok(self.devices.clone())
    }

    fn default_output_device(&self) -> Result<AudioDeviceInfo, PlatformError> {
        self.devices
            .iter()
            .find(|d| d.is_default)
            .cloned()
            .ok_or_else(|| PlatformError::DeviceNotFound("no mock default output".into()))
    }

    fn start_loopback(
        &mut self,
        device_id: Option<&str>,
        producer: AudioProducer,
    ) -> Result<CaptureSessionInfo, PlatformError> {
        let dev = match device_id {
            Some(id) => self
                .devices
                .iter()
                .find(|d| d.id == id)
                .cloned()
                .ok_or_else(|| PlatformError::DeviceNotFound(id.to_string()))?,
            None => self.default_output_device()?,
        };
        let info = CaptureSessionInfo {
            device_id: dev.id.clone(),
            device_name: dev.name.clone(),
            native_sample_rate: dev.sample_rate,
            native_channels: dev.channels,
            loopback: dev.is_loopback,
        };
        self.active_device = Some(dev);
        self.producer = Some(producer);
        self.running = true;
        Ok(info)
    }

    fn stop(&mut self) -> Result<(), PlatformError> {
        self.running = false;
        self.producer = None;
        self.active_device = None;
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.running
    }
}

/// Deterministic in-memory [`SystemVolumeSync`] with [`EchoGuard`].
pub struct MockVolumeSync {
    state: Mutex<VolumeState>,
    guard: EchoGuard,
    history: Mutex<Vec<VolumeState>>,
}

impl MockVolumeSync {
    pub fn new(level: f32, muted: bool) -> Self {
        Self {
            state: Mutex::new(VolumeState {
                level: level.clamp(0.0, 1.0),
                muted,
            }),
            guard: EchoGuard::default(),
            history: Mutex::new(Vec::new()),
        }
    }

    pub fn history(&self) -> Vec<VolumeState> {
        self.history.lock().map(|h| h.clone()).unwrap_or_default()
    }
}

impl SystemVolumeSync for MockVolumeSync {
    fn get_volume(&self) -> Result<VolumeState, PlatformError> {
        self.state
            .lock()
            .map(|s| *s)
            .map_err(|_| PlatformError::Backend("mock volume mutex poisoned".into()))
    }

    fn set_volume(&self, level: f32) -> Result<(), PlatformError> {
        let clamped = level.clamp(0.0, 1.0);
        let mut s = self
            .state
            .lock()
            .map_err(|_| PlatformError::Backend("mock volume mutex poisoned".into()))?;
        s.level = clamped;
        self.guard.record_write(clamped, Some(s.muted));
        if let Ok(mut hist) = self.history.lock() {
            hist.push(*s);
        }
        Ok(())
    }

    fn set_muted(&self, muted: bool) -> Result<(), PlatformError> {
        let mut s = self
            .state
            .lock()
            .map_err(|_| PlatformError::Backend("mock volume mutex poisoned".into()))?;
        s.muted = muted;
        self.guard.record_write(s.level, Some(muted));
        if let Ok(mut hist) = self.history.lock() {
            hist.push(*s);
        }
        Ok(())
    }

    fn echo_guard(&self) -> &EchoGuard {
        &self.guard
    }
}

/// Media transport commands recorded by [`MockMediaControl`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockMediaCommand {
    Play,
    Pause,
    PlayPause,
    NextTrack,
    PreviousTrack,
}

/// Deterministic in-memory [`MediaSessionControl`].
pub struct MockMediaControl {
    playing: Mutex<bool>,
    commands: Mutex<Vec<MockMediaCommand>>,
}

impl MockMediaControl {
    pub fn new(initially_playing: bool) -> Self {
        Self {
            playing: Mutex::new(initially_playing),
            commands: Mutex::new(Vec::new()),
        }
    }

    pub fn commands(&self) -> Vec<MockMediaCommand> {
        self.commands.lock().map(|c| c.clone()).unwrap_or_default()
    }
}

impl MediaSessionControl for MockMediaControl {
    fn is_media_playing(&self) -> Result<bool, PlatformError> {
        self.playing
            .lock()
            .map(|p| *p)
            .map_err(|_| PlatformError::Backend("mock media mutex poisoned".into()))
    }

    fn pause(&self) -> Result<(), PlatformError> {
        if let Ok(mut p) = self.playing.lock() {
            *p = false;
        }
        if let Ok(mut c) = self.commands.lock() {
            c.push(MockMediaCommand::Pause);
        }
        Ok(())
    }

    fn play(&self) -> Result<(), PlatformError> {
        if let Ok(mut p) = self.playing.lock() {
            *p = true;
        }
        if let Ok(mut c) = self.commands.lock() {
            c.push(MockMediaCommand::Play);
        }
        Ok(())
    }

    fn play_pause(&self) -> Result<(), PlatformError> {
        if let Ok(mut p) = self.playing.lock() {
            *p = !*p;
        }
        if let Ok(mut c) = self.commands.lock() {
            c.push(MockMediaCommand::PlayPause);
        }
        Ok(())
    }

    fn next_track(&self) -> Result<(), PlatformError> {
        if let Ok(mut c) = self.commands.lock() {
            c.push(MockMediaCommand::NextTrack);
        }
        Ok(())
    }

    fn previous_track(&self) -> Result<(), PlatformError> {
        if let Ok(mut c) = self.commands.lock() {
            c.push(MockMediaCommand::PreviousTrack);
        }
        Ok(())
    }
}

/// Deterministic in-memory [`EndpointRenamer`].
pub struct MockEndpointRenamer {
    names: Mutex<BTreeMap<String, String>>,
    default_id: String,
}

impl MockEndpointRenamer {
    pub fn new(initial_name: impl Into<String>) -> Self {
        let mut names = BTreeMap::new();
        names.insert("default".to_string(), initial_name.into());
        Self {
            names: Mutex::new(names),
            default_id: "default".to_string(),
        }
    }
}

impl EndpointRenamer for MockEndpointRenamer {
    fn supports_rename(&self) -> bool {
        true
    }

    fn get_endpoint_name(&self, device_id: Option<&str>) -> Result<String, PlatformError> {
        let key = device_id.unwrap_or(&self.default_id);
        let map = self
            .names
            .lock()
            .map_err(|_| PlatformError::Backend("mock renamer mutex poisoned".into()))?;
        map.get(key)
            .cloned()
            .ok_or_else(|| PlatformError::DeviceNotFound(key.to_string()))
    }

    fn rename_endpoint(
        &self,
        device_id: Option<&str>,
        new_name: &str,
    ) -> Result<(), PlatformError> {
        let key = device_id.unwrap_or(&self.default_id).to_string();
        let mut map = self
            .names
            .lock()
            .map_err(|_| PlatformError::Backend("mock renamer mutex poisoned".into()))?;
        map.insert(key, new_name.to_string());
        Ok(())
    }
}

/// Deterministic in-memory Raspberry Pi Pico 2 W HID Feature Report 2 & 3 responder.
pub struct MockPicoHid {
    connected: bool,
    last_seq: u8,
    selected_page: PicoTelemetryPage,
    pub status: PicoStatusReport,
    pub performance: PicoPerformanceReport,
    pub firmware: PicoFirmwareVersion,
    pub cached_model: PicoCachedModelEarReport,
    pub received_commands: Vec<PicoCommand>,
}

impl Default for MockPicoHid {
    fn default() -> Self {
        Self::new()
    }
}

impl MockPicoHid {
    pub fn new() -> Self {
        Self {
            connected: false,
            last_seq: 0,
            selected_page: PicoTelemetryPage::Performance,
            status: PicoStatusReport {
                rpc_status: PicoRpcStatus::Ok,
                link_state: PicoLinkState::Streaming,
                profile: PicoAudioProfile {
                    codec: AudioCodec::AacEld,
                    latency_mode: LatencyMode::Gaming,
                    target_ms: 30,
                    eld_bitrate_kbps: 256,
                },
                listening_mode: ListeningMode::NoiseCancellation,
                left_battery: Some(92),
                right_battery: Some(90),
                case_battery: Some(80),
                left_charging: false,
                right_charging: false,
                case_charging: false,
                primary_ear: EarState::InEar,
                secondary_ear: EarState::InEar,
                audio_owned: true,
                muted: false,
                volume_127: 84,
                rssi_dbm: -48,
                paired_address: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
            },
            performance: PicoPerformanceReport {
                acl_p50_tenths_ms: 42,
                acl_p95_tenths_ms: 88,
                acl_max_tenths_ms: 140,
                bud_delay_tenths_ms: 180,
                tx_packets: 10_000,
                tx_drops: 2,
                underruns: 0,
                overruns: 0,
                usb_iso_errors: 0,
                rssi_dbm: -48,
                link_quality: 255,
                active_bitrate_kbps: 256,
                ring_fill_tenths_ms: 100,
            },
            firmware: PicoFirmwareVersion {
                major: 1,
                minor: 2,
                patch: 0,
                protocol_version: 1,
                capabilities: 0x0000_000F,
                git_hash: "cleanroom".into(),
                board_name: "pico2w-mock".into(),
            },
            cached_model: PicoCachedModelEarReport {
                model_pid: 0x2027,
                model_number: "A3063".into(),
                device_name: "AirPods Pro 3".into(),
                primary_ear: EarState::InEar,
                secondary_ear: EarState::InEar,
                lid_open: false,
                left_battery: Some(92),
                right_battery: Some(90),
                case_battery: Some(80),
                charging_mask: 0,
                heart_rate_bpm: Some(72),
                heart_rate_confidence: 95,
            },
            received_commands: Vec::new(),
        }
    }
}

impl PicoHidBackend for MockPicoHid {
    fn enumerate_devices(&self) -> Result<Vec<PicoDeviceInfo>, PlatformError> {
        Ok(vec![PicoDeviceInfo {
            vid: PICO_USB_VID,
            pid: PICO_PID_STANDARD,
            path: "mock://pico2w/0".to_string(),
            product_name: "GamePods Pico 2 W (Mock)".to_string(),
            serial: Some("MOCK0001".to_string()),
        }])
    }

    fn open(&mut self) -> Result<PicoDeviceInfo, PlatformError> {
        self.connected = true;
        Ok(self.enumerate_devices()?[0].clone())
    }

    fn close(&mut self) {
        self.connected = false;
    }

    fn is_connected(&self) -> bool {
        self.connected
    }

    fn set_feature_report(&mut self, report: &[u8; PICO_REPORT_SIZE]) -> Result<(), PlatformError> {
        if !self.connected {
            return Err(PlatformError::Hid("mock Pico HID is not open".into()));
        }
        let (seq, cmd) = decode_report2_command(report)?;
        self.last_seq = seq;
        self.received_commands.push(cmd);

        match cmd {
            PicoCommand::GetStatus => {}
            PicoCommand::Connect { address } => {
                if address != [0; 6] {
                    self.status.paired_address = address;
                }
                self.status.link_state = PicoLinkState::Streaming;
            }
            PicoCommand::Disconnect => {
                self.status.link_state = PicoLinkState::Disconnected;
            }
            PicoCommand::SetPairing { enabled } => {
                self.status.link_state = if enabled {
                    PicoLinkState::Scanning
                } else {
                    PicoLinkState::Disconnected
                };
            }
            PicoCommand::SetListeningMode(mode) => {
                self.status.listening_mode = mode;
            }
            PicoCommand::SetAudioProfile(profile) => {
                self.status.profile = profile;
            }
            PicoCommand::SetVolume { volume_127, muted } => {
                self.status.volume_127 = volume_127.min(127);
                self.status.muted = muted;
            }
            PicoCommand::SetAudioOwnership { claim } => {
                self.status.audio_owned = claim;
            }
            PicoCommand::RestartStream => {
                self.status.link_state = PicoLinkState::Streaming;
            }
            PicoCommand::SetHeartRate { .. } => {}
            PicoCommand::SelectTelemetryPage(page) => {
                self.selected_page = page;
            }
            PicoCommand::Reset { .. } => {
                self.status.link_state = PicoLinkState::Disconnected;
            }
        }
        Ok(())
    }

    fn get_feature_report(
        &mut self,
        report_id: u8,
    ) -> Result<[u8; PICO_REPORT_SIZE], PlatformError> {
        if !self.connected {
            return Err(PlatformError::Hid("mock Pico HID is not open".into()));
        }
        match report_id {
            REPORT_ID_CONTROL => Ok(encode_report2_status(self.last_seq, &self.status)),
            REPORT_ID_TELEMETRY => {
                let payload = match self.selected_page {
                    PicoTelemetryPage::Performance => {
                        PicoTelemetryReport::Performance(self.performance)
                    }
                    PicoTelemetryPage::FirmwareVersion => {
                        PicoTelemetryReport::FirmwareVersion(self.firmware.clone())
                    }
                    PicoTelemetryPage::CachedModelAndEar => {
                        PicoTelemetryReport::CachedModelAndEar(self.cached_model.clone())
                    }
                };
                Ok(encode_report3(self.last_seq, &payload))
            }
            other => Err(PlatformError::Hid(format!(
                "unsupported mock HID feature report id 0x{other:02X}"
            ))),
        }
    }
}

/// Deterministic in-memory [`SpatialSoundControl`] mock.
pub struct MockSpatialSoundControl {
    installed: Mutex<Vec<WindowsSpatialEngine>>,
    active: Mutex<WindowsSpatialEngine>,
}

impl Default for MockSpatialSoundControl {
    fn default() -> Self {
        Self::new()
    }
}

impl MockSpatialSoundControl {
    pub fn new() -> Self {
        Self {
            installed: Mutex::new(vec![
                WindowsSpatialEngine::WindowsSonic,
                WindowsSpatialEngine::DolbyAtmos,
                WindowsSpatialEngine::DtsHeadphoneX,
            ]),
            active: Mutex::new(WindowsSpatialEngine::Off),
        }
    }

    pub fn set_installed(&self, engines: Vec<WindowsSpatialEngine>) {
        if let Ok(mut guard) = self.installed.lock() {
            *guard = engines;
        }
    }
}

impl SpatialSoundControl for MockSpatialSoundControl {
    fn installed_engines(&self) -> Result<Vec<WindowsSpatialEngine>, PlatformError> {
        self.installed
            .lock()
            .map(|v| v.clone())
            .map_err(|_| PlatformError::Backend("mock spatial mutex poisoned".into()))
    }

    fn active_engine(&self) -> Result<WindowsSpatialEngine, PlatformError> {
        self.active
            .lock()
            .map(|v| *v)
            .map_err(|_| PlatformError::Backend("mock spatial mutex poisoned".into()))
    }

    fn set_engine(&self, engine: WindowsSpatialEngine) -> Result<(), PlatformError> {
        if engine != WindowsSpatialEngine::Off {
            let inst = self.installed_engines()?;
            if !inst.contains(&engine) {
                return Err(PlatformError::Unsupported(format!(
                    "spatial engine {engine:?} not installed"
                )));
            }
        }
        let mut guard = self
            .active
            .lock()
            .map_err(|_| PlatformError::Backend("mock spatial mutex poisoned".into()))?;
        *guard = engine;
        Ok(())
    }
}

/// Deterministic in-memory [`ProcessEnumerator`] mock.
pub struct MockProcessEnumerator {
    processes: Mutex<Vec<RunningProcessInfo>>,
}

impl Default for MockProcessEnumerator {
    fn default() -> Self {
        Self::new()
    }
}

impl MockProcessEnumerator {
    pub fn new() -> Self {
        Self {
            processes: Mutex::new(vec![
                RunningProcessInfo {
                    process_name: "explorer.exe".into(),
                    pid: 1024,
                    display_title: Some("Desktop".into()),
                },
                RunningProcessInfo {
                    process_name: "chrome.exe".into(),
                    pid: 2048,
                    display_title: Some("Browser".into()),
                },
            ]),
        }
    }

    pub fn set_processes(&self, procs: Vec<RunningProcessInfo>) {
        if let Ok(mut guard) = self.processes.lock() {
            *guard = procs;
        }
    }

    pub fn add_process(&self, proc: RunningProcessInfo) {
        if let Ok(mut guard) = self.processes.lock() {
            guard.push(proc);
        }
    }

    pub fn remove_process_by_name(&self, name: &str) {
        if let Ok(mut guard) = self.processes.lock() {
            guard.retain(|p| !p.process_name.eq_ignore_ascii_case(name));
        }
    }
}

impl ProcessEnumerator for MockProcessEnumerator {
    fn list_running_processes(&self) -> Result<Vec<RunningProcessInfo>, PlatformError> {
        self.processes
            .lock()
            .map(|v| v.clone())
            .map_err(|_| PlatformError::Backend("mock process mutex poisoned".into()))
    }
}

/// Deterministic in-memory [`DesktopMicManager`] mock.
pub struct MockDesktopMicManager {
    mics: Mutex<Vec<AudioDeviceInfo>>,
}

impl Default for MockDesktopMicManager {
    fn default() -> Self {
        Self::new()
    }
}

impl MockDesktopMicManager {
    pub fn new() -> Self {
        Self {
            mics: Mutex::new(vec![
                AudioDeviceInfo {
                    id: "mic-usb-desk".into(),
                    name: "USB Desk Condenser Mic".into(),
                    is_default: true,
                    is_loopback: false,
                    sample_rate: SAMPLE_RATE,
                    channels: 1,
                },
                AudioDeviceInfo {
                    id: "mic-webcam".into(),
                    name: "Webcam Array Mic".into(),
                    is_default: false,
                    is_loopback: false,
                    sample_rate: SAMPLE_RATE,
                    channels: 2,
                },
            ]),
        }
    }
}

impl DesktopMicManager for MockDesktopMicManager {
    fn list_microphones(&self) -> Result<Vec<AudioDeviceInfo>, PlatformError> {
        self.mics
            .lock()
            .map(|m| m.clone())
            .map_err(|_| PlatformError::Backend("mock mic mutex poisoned".into()))
    }

    fn default_microphone(&self) -> Result<AudioDeviceInfo, PlatformError> {
        let list = self.list_microphones()?;
        list.into_iter()
            .find(|m| m.is_default)
            .ok_or_else(|| PlatformError::DeviceNotFound("no default mock microphone".into()))
    }

    fn set_default_microphone(&self, device_id: &str) -> Result<(), PlatformError> {
        let mut mics = self
            .mics
            .lock()
            .map_err(|_| PlatformError::Backend("mock mic mutex poisoned".into()))?;
        if !mics
            .iter()
            .any(|m| m.id == device_id || m.name == device_id)
        {
            return Err(PlatformError::DeviceNotFound(device_id.to_string()));
        }
        for m in mics.iter_mut() {
            m.is_default = m.id == device_id || m.name == device_id;
        }
        Ok(())
    }
}

/// Deterministic in-memory [`SessionLockObserver`] mock.
pub struct MockSessionLockObserver {
    locked: AtomicBool,
}

impl MockSessionLockObserver {
    pub fn new(initially_locked: bool) -> Self {
        Self {
            locked: AtomicBool::new(initially_locked),
        }
    }

    pub fn set_locked(&self, locked: bool) {
        self.locked.store(locked, Ordering::Release);
    }
}

impl SessionLockObserver for MockSessionLockObserver {
    fn is_screen_locked(&self) -> Result<bool, PlatformError> {
        Ok(self.locked.load(Ordering::Acquire))
    }
}

/// Deterministic in-memory [`StartupManager`] mock.
pub struct MockStartupManager {
    enabled: AtomicBool,
    executable: Mutex<Option<String>>,
}

impl MockStartupManager {
    pub fn new(initially_enabled: bool) -> Self {
        Self {
            enabled: AtomicBool::new(initially_enabled),
            executable: Mutex::new(None),
        }
    }

    pub fn registered_executable(&self) -> Option<String> {
        self.executable.lock().ok().and_then(|e| e.clone())
    }
}

impl StartupManager for MockStartupManager {
    fn is_start_at_login(&self) -> Result<bool, PlatformError> {
        Ok(self.enabled.load(Ordering::Acquire))
    }

    fn set_start_at_login(
        &self,
        enabled: bool,
        executable_path: Option<&str>,
    ) -> Result<(), PlatformError> {
        self.enabled.store(enabled, Ordering::Release);
        if let Ok(mut guard) = self.executable.lock() {
            *guard = if enabled {
                executable_path.map(str::to_owned)
            } else {
                None
            };
        }
        Ok(())
    }
}

/// Recorded OS input event from [`MockInputDispatcher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockInputEvent {
    KeyDown(KeyCode),
    KeyUp(KeyCode),
}

/// Deterministic in-memory [`InputDispatcher`] mock.
pub struct MockInputDispatcher {
    events: Mutex<Vec<MockInputEvent>>,
    right_mouse_down: AtomicBool,
}

impl Default for MockInputDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl MockInputDispatcher {
    pub fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            right_mouse_down: AtomicBool::new(false),
        }
    }

    pub fn set_right_mouse_down(&self, down: bool) {
        self.right_mouse_down.store(down, Ordering::Release);
    }

    pub fn events(&self) -> Vec<MockInputEvent> {
        self.events.lock().map(|e| e.clone()).unwrap_or_default()
    }

    pub fn clear_events(&self) {
        if let Ok(mut guard) = self.events.lock() {
            guard.clear();
        }
    }
}

impl InputDispatcher for MockInputDispatcher {
    fn key_down(&self, key: KeyCode) -> Result<(), PlatformError> {
        if let Ok(mut guard) = self.events.lock() {
            guard.push(MockInputEvent::KeyDown(key));
        }
        Ok(())
    }

    fn key_up(&self, key: KeyCode) -> Result<(), PlatformError> {
        if let Ok(mut guard) = self.events.lock() {
            guard.push(MockInputEvent::KeyUp(key));
        }
        Ok(())
    }

    fn is_right_mouse_down(&self) -> Result<bool, PlatformError> {
        Ok(self.right_mouse_down.load(Ordering::Acquire))
    }
}

/// Deterministic in-memory [`ChatMixController`] mock.
pub struct MockChatMixController {
    balance_bits: AtomicU32,
    sessions: Mutex<Vec<String>>,
    last_applied: Mutex<Option<ChatMixApplied>>,
}

impl Default for MockChatMixController {
    fn default() -> Self {
        Self::new()
    }
}

impl MockChatMixController {
    pub fn new() -> Self {
        Self {
            balance_bits: AtomicU32::new(0.0f32.to_bits()),
            sessions: Mutex::new(vec!["Discord.exe".into(), "WARDOGS.exe".into()]),
            last_applied: Mutex::new(None),
        }
    }

    pub fn set_sessions(&self, apps: Vec<String>) {
        if let Ok(mut g) = self.sessions.lock() {
            *g = apps;
        }
    }

    pub fn last_applied(&self) -> Option<ChatMixApplied> {
        self.last_applied.lock().ok().and_then(|g| *g)
    }
}

impl ChatMixController for MockChatMixController {
    fn apply_chatmix(
        &self,
        balance: f32,
        voice_apps: &[String],
    ) -> Result<ChatMixApplied, PlatformError> {
        let clamped = if balance.is_finite() {
            balance.clamp(-1.0, 1.0)
        } else {
            0.0
        };
        let (game_gain, chat_gain) = chatmix_gains(clamped);
        let sessions = self.sessions.lock().map(|s| s.clone()).unwrap_or_default();
        let mut voice_count = 0usize;
        let mut game_count = 0usize;
        for app in &sessions {
            let is_voice = is_voice_chat_app(app, voice_apps);
            if is_voice {
                voice_count += 1;
            } else {
                game_count += 1;
            }
        }
        self.balance_bits
            .store(clamped.to_bits(), Ordering::Release);
        let applied = ChatMixApplied {
            balance: clamped,
            game_gain,
            chat_gain,
            voice_sessions_updated: voice_count,
            game_sessions_updated: game_count,
        };
        if let Ok(mut last) = self.last_applied.lock() {
            *last = Some(applied);
        }
        Ok(applied)
    }

    fn current_balance(&self) -> f32 {
        f32::from_bits(self.balance_bits.load(Ordering::Acquire))
    }
}

/// Deterministic in-memory [`IdleInputObserver`] mock.
pub struct MockIdleInputObserver {
    idle_secs: AtomicU64,
}

impl MockIdleInputObserver {
    pub fn new(initial_secs: u64) -> Self {
        Self {
            idle_secs: AtomicU64::new(initial_secs),
        }
    }

    pub fn set_idle_seconds(&self, secs: u64) {
        self.idle_secs.store(secs, Ordering::Release);
    }
}

impl IdleInputObserver for MockIdleInputObserver {
    fn seconds_since_last_input(&self) -> Result<u64, PlatformError> {
        Ok(self.idle_secs.load(Ordering::Acquire))
    }
}

/// Deterministic in-memory [`NativeNotifier`] mock.
pub struct MockNativeNotifier {
    sent: Mutex<Vec<(String, String)>>,
}

impl Default for MockNativeNotifier {
    fn default() -> Self {
        Self::new()
    }
}

impl MockNativeNotifier {
    pub fn new() -> Self {
        Self {
            sent: Mutex::new(Vec::new()),
        }
    }

    pub fn notifications(&self) -> Vec<(String, String)> {
        self.sent.lock().map(|v| v.clone()).unwrap_or_default()
    }
}

impl NativeNotifier for MockNativeNotifier {
    fn notify(&self, title: &str, body: &str) -> Result<(), PlatformError> {
        if let Ok(mut guard) = self.sent.lock() {
            guard.push((title.to_string(), body.to_string()));
        }
        Ok(())
    }
}

/// Deterministic in-memory [`DriverSetupHelper`] mock.
pub struct MockDriverSetupHelper {
    status: Mutex<DriverSetupStatus>,
}

impl Default for MockDriverSetupHelper {
    fn default() -> Self {
        Self::new()
    }
}

impl MockDriverSetupHelper {
    pub fn new() -> Self {
        Self {
            status: Mutex::new(DriverSetupStatus {
                platform: "mock".into(),
                winusb_bound: true,
                driver_name: Some("WinUSB (Mock)".into()),
                install_hint: "Mock driver already active".into(),
                rollback_hint: "Device Manager -> Roll Back Driver".into(),
                udev_rule: None,
                ..Default::default()
            }),
        }
    }
}

impl DriverSetupHelper for MockDriverSetupHelper {
    fn inspect_driver_setup(&self) -> Result<DriverSetupStatus, PlatformError> {
        self.status
            .lock()
            .map(|s| s.clone())
            .map_err(|_| PlatformError::Backend("mock driver setup mutex poisoned".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{KeyChord, PicoHidClient};
    use crate::ring::{AudioRingBuffer, FRAME_SAMPLES};

    #[test]
    fn mock_capture_pushes_into_ring() {
        let (tx, mut rx) = AudioRingBuffer::with_duration_ms(100);
        let mut cap = MockAudioCapture::new();
        let info = cap.start_loopback(None, tx).unwrap();
        assert!(cap.is_running());
        assert!(info.loopback);

        let pushed = cap.inject_sine_frames(480, 1000.0, 10_000).unwrap();
        assert_eq!(pushed, FRAME_SAMPLES);
        assert_eq!(rx.available_frames(), 1);
        let mut out = vec![0i16; FRAME_SAMPLES];
        assert!(rx.pop_exact(&mut out));
        cap.stop().unwrap();
        assert!(!cap.is_running());
    }

    #[test]
    fn mock_volume_media_and_renamer_work() {
        let vol = MockVolumeSync::new(0.4, false);
        vol.set_volume(0.75).unwrap();
        assert!(vol.echo_guard().should_suppress(0.75, false));
        assert!((vol.get_volume().unwrap().level - 0.75).abs() < 1e-6);

        let media = MockMediaControl::new(true);
        assert!(media.is_media_playing().unwrap());
        media.pause().unwrap();
        assert!(!media.is_media_playing().unwrap());
        media.next_track().unwrap();
        assert_eq!(
            media.commands(),
            vec![MockMediaCommand::Pause, MockMediaCommand::NextTrack]
        );

        let renamer = MockEndpointRenamer::new("Default Output");
        assert!(renamer.supports_rename());
        renamer.rename_endpoint(None, "Luke's AirPods Pro").unwrap();
        assert_eq!(
            renamer.get_endpoint_name(None).unwrap(),
            "Luke's AirPods Pro"
        );
    }

    #[test]
    fn mock_pico_hid_client_roundtrips_report2_and_report3() {
        let mut client = PicoHidClient::new(MockPicoHid::new());
        let info = client.open().unwrap();
        assert_eq!(info.vid, PICO_USB_VID);
        assert_eq!(info.pid, PICO_PID_STANDARD);

        let status = client
            .send_command(&PicoCommand::SetListeningMode(ListeningMode::Transparency))
            .unwrap();
        assert_eq!(status.listening_mode, ListeningMode::Transparency);

        let perf = client
            .read_telemetry(PicoTelemetryPage::Performance)
            .unwrap();
        assert!(matches!(perf, PicoTelemetryReport::Performance(_)));

        let fw = client
            .read_telemetry(PicoTelemetryPage::FirmwareVersion)
            .unwrap();
        assert!(matches!(fw, PicoTelemetryReport::FirmwareVersion(_)));

        let model = client
            .read_telemetry(PicoTelemetryPage::CachedModelAndEar)
            .unwrap();
        match model {
            PicoTelemetryReport::CachedModelAndEar(m) => {
                assert_eq!(m.model_number, "A3063");
                assert_eq!(m.heart_rate_bpm, Some(72));
            }
            other => panic!("unexpected telemetry page: {other:?}"),
        }
    }

    #[test]
    fn mock_phase2_platform_traits_work_deterministically() {
        let spatial = MockSpatialSoundControl::new();
        assert!(!spatial.should_bypass_builtin_hrtf());
        spatial
            .set_engine(WindowsSpatialEngine::DolbyAtmos)
            .unwrap();
        assert!(spatial.should_bypass_builtin_hrtf());
        spatial.set_engine(WindowsSpatialEngine::Off).unwrap();
        assert!(!spatial.should_bypass_builtin_hrtf());

        let procs = MockProcessEnumerator::new();
        procs.add_process(RunningProcessInfo {
            process_name: "WARDOGS.exe".into(),
            pid: 9001,
            display_title: Some("WARDOGS".into()),
        });
        assert!(procs
            .list_running_processes()
            .unwrap()
            .iter()
            .any(|p| p.process_name == "WARDOGS.exe"));

        let mics = MockDesktopMicManager::new();
        mics.set_default_microphone("mic-webcam").unwrap();
        assert_eq!(mics.default_microphone().unwrap().id, "mic-webcam");

        let lock = MockSessionLockObserver::new(false);
        assert!(!lock.is_screen_locked().unwrap());
        lock.set_locked(true);
        assert!(lock.is_screen_locked().unwrap());

        let startup = MockStartupManager::new(false);
        startup
            .set_start_at_login(true, Some("/usr/local/bin/gamepods"))
            .unwrap();
        assert!(startup.is_start_at_login().unwrap());
        assert_eq!(
            startup.registered_executable().as_deref(),
            Some("/usr/local/bin/gamepods")
        );

        let input = MockInputDispatcher::new();
        assert!(!input.is_right_mouse_down().unwrap());
        input.set_right_mouse_down(true);
        assert!(input.is_right_mouse_down().unwrap());
        let chord = KeyChord::parse("Ctrl+Shift+M").unwrap();
        input.tap_chord(&chord).unwrap();
        assert_eq!(
            input.events(),
            vec![
                MockInputEvent::KeyDown(KeyCode::LeftCtrl),
                MockInputEvent::KeyDown(KeyCode::LeftShift),
                MockInputEvent::KeyDown(KeyCode::M),
                MockInputEvent::KeyUp(KeyCode::M),
                MockInputEvent::KeyUp(KeyCode::LeftShift),
                MockInputEvent::KeyUp(KeyCode::LeftCtrl),
            ]
        );

        let chatmix = MockChatMixController::new();
        let applied = chatmix
            .apply_chatmix(-0.5, &["Discord.exe".into(), "Teams.exe".into()])
            .unwrap();
        assert!((applied.game_gain - 1.0).abs() < 1e-6);
        assert!((applied.chat_gain - 0.5).abs() < 1e-6);
        assert_eq!(applied.voice_sessions_updated, 1);
        assert_eq!(applied.game_sessions_updated, 1);

        let idle = MockIdleInputObserver::new(1_850);
        assert_eq!(idle.seconds_since_last_input().unwrap(), 1_850);

        let notifier = MockNativeNotifier::new();
        notifier.notify("GamePods", "Battery at 20%").unwrap();
        assert_eq!(notifier.notifications().len(), 1);

        let driver = MockDriverSetupHelper::new();
        assert!(driver.inspect_driver_setup().unwrap().winusb_bound);
    }
}
