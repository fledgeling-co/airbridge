//! Linux PipeWire / PulseAudio / `cpal` capture adapter, volume sync with `EchoGuard`,
//! MPRIS2 media control hook, sink description helper, and `hidapi` (`linux-native-basic-udev`)
//! Pico 2 W Feature Report 2/3 client.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::SampleFormat;
use gamepods_protocol::pico::{is_pico_device, PICO_REPORT_SIZE};
use hidapi::{HidApi, HidDevice};

use super::{
    chatmix_gains, format_xdg_autostart_entry, is_fatal_cpal_stream_error, is_voice_chat_app,
    reap_child_in_background, sanitize_pulseaudio_prop_value, AudioCaptureSource, AudioDeviceInfo,
    CaptureSessionInfo, ChatMixApplied, ChatMixController, DesktopMicManager, DriverSetupHelper,
    DriverSetupStatus, EchoGuard, EndpointRenamer, IdleInputObserver, InputDispatcher, KeyCode,
    MediaSessionControl, NativeNotifier, PicoDeviceInfo, PicoHidBackend, PlatformError,
    ProcessEnumerator, RunningProcessInfo, SessionLockObserver, SpatialSoundControl,
    StartupManager, SystemVolumeSync, VolumeState, WindowsSpatialEngine,
};
use crate::ring::{AudioProducer, StereoResampler, CHANNELS, SAMPLE_RATE};

fn is_linux_monitor_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("monitor") || lower.contains("loopback")
}

/// Linux PipeWire / PulseAudio / `cpal` audio capture adapter.
pub struct LinuxAudioCapture {
    running: Arc<AtomicBool>,
    stop_tx: Option<mpsc::Sender<()>>,
    worker: Option<JoinHandle<()>>,
    monitor_process: Option<Child>,
}

impl Default for LinuxAudioCapture {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxAudioCapture {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            stop_tx: None,
            worker: None,
            monitor_process: None,
        }
    }

    fn start_server_monitor(
        &mut self,
        monitor: String,
        mut producer: AudioProducer,
    ) -> Result<CaptureSessionInfo, PlatformError> {
        let mut child = Command::new("parec")
            .args([
                "--raw",
                "--format=s16le",
                "--rate=48000",
                "--channels=2",
                "--latency-msec=10",
            ])
            .arg(format!("--device={monitor}"))
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| {
                PlatformError::Backend(format!("could not start PulseAudio monitor capture: {e}"))
            })?;
        let mut output = child.stdout.take().expect("parec stdout was piped");
        let running = Arc::clone(&self.running);
        running.store(true, Ordering::Release);
        let (ready_tx, ready_rx) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("gamepods-linux-monitor".into())
            .spawn(move || {
                let mut bytes = [0_u8; 1920];
                let mut pcm = [0_i16; 960];
                let mut ready = Some(ready_tx);
                while output.read_exact(&mut bytes).is_ok() {
                    for (sample, pair) in pcm.iter_mut().zip(bytes.as_chunks::<2>().0.iter()) {
                        *sample = i16::from_le_bytes([pair[0], pair[1]]);
                    }
                    producer.push_i16(&pcm);
                    if let Some(ready) = ready.take() {
                        let _ = ready.send(());
                    }
                }
                running.store(false, Ordering::Release);
            });
        match worker {
            Ok(worker) => {
                self.worker = Some(worker);
                self.monitor_process = Some(child);
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                self.running.store(false, Ordering::Release);
                return Err(PlatformError::Backend(format!(
                    "could not start monitor reader: {error}"
                )));
            }
        }
        if ready_rx.recv_timeout(Duration::from_secs(3)).is_err() {
            self.stop()?;
            return Err(PlatformError::Backend(
                "The output monitor did not start delivering audio.".into(),
            ));
        }
        Ok(CaptureSessionInfo {
            device_id: monitor.clone(),
            device_name: monitor,
            native_sample_rate: SAMPLE_RATE,
            native_channels: CHANNELS as u16,
            loopback: true,
        })
    }
}

fn server_monitor(requested: Option<&str>) -> Option<String> {
    let monitor = match requested {
        Some(name) if name.ends_with(".monitor") => name.to_owned(),
        Some(_) => return None,
        None => {
            let sink = Command::new("pactl")
                .arg("get-default-sink")
                .output()
                .ok()?;
            let sink_name = std::str::from_utf8(&sink.stdout).ok()?.trim();
            if !sink.status.success() || sink_name.is_empty() {
                return None;
            }
            format!("{sink_name}.monitor")
        }
    };
    let output = Command::new("pactl")
        .args(["list", "short", "sources"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    std::str::from_utf8(&output.stdout)
        .ok()?
        .lines()
        .any(|line| line.split_whitespace().nth(1) == Some(monitor.as_str()))
        .then_some(monitor)
}

impl Drop for LinuxAudioCapture {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

impl AudioCaptureSource for LinuxAudioCapture {
    fn list_devices(&self) -> Result<Vec<AudioDeviceInfo>, PlatformError> {
        let host = cpal::default_host();
        let default_in = host
            .default_input_device()
            .and_then(|d| d.id().ok())
            .map(|id| id.to_string());
        let devices = host
            .input_devices()
            .map_err(|e| PlatformError::Backend(format!("cpal input enumeration failed: {e}")))?;

        let mut out = Vec::new();
        for dev in devices {
            let id = dev
                .id()
                .map(|i| i.to_string())
                .unwrap_or_else(|_| dev.to_string());
            let name = dev
                .description()
                .map(|d| d.name().to_string())
                .unwrap_or_else(|_| dev.to_string());
            let cfg = dev.default_input_config().ok();
            out.push(AudioDeviceInfo {
                is_default: default_in.as_deref() == Some(id.as_str()),
                is_loopback: is_linux_monitor_name(&name),
                id,
                name,
                sample_rate: cfg.as_ref().map_or(SAMPLE_RATE, |c| c.sample_rate()),
                channels: cfg.as_ref().map_or(CHANNELS as u16, |c| c.channels()),
            });
        }
        Ok(out)
    }

    fn default_output_device(&self) -> Result<AudioDeviceInfo, PlatformError> {
        let host = cpal::default_host();
        let dev = host
            .default_output_device()
            .ok_or_else(|| PlatformError::DeviceNotFound("no default Linux audio output".into()))?;
        let id = dev
            .id()
            .map(|i| i.to_string())
            .unwrap_or_else(|_| dev.to_string());
        let name = dev
            .description()
            .map(|d| d.name().to_string())
            .unwrap_or_else(|_| dev.to_string());
        let cfg = dev.default_output_config().ok();
        Ok(AudioDeviceInfo {
            id,
            name,
            is_default: true,
            is_loopback: false,
            sample_rate: cfg.as_ref().map_or(SAMPLE_RATE, |c| c.sample_rate()),
            channels: cfg.as_ref().map_or(CHANNELS as u16, |c| c.channels()),
        })
    }

    fn start_loopback(
        &mut self,
        device_id: Option<&str>,
        mut producer: AudioProducer,
    ) -> Result<CaptureSessionInfo, PlatformError> {
        self.stop()?;

        if let Some(monitor) = server_monitor(device_id) {
            return self.start_server_monitor(monitor, producer);
        }

        let requested = device_id.map(str::to_owned);
        let running = Arc::clone(&self.running);
        let (ready_tx, ready_rx) = mpsc::channel::<Result<CaptureSessionInfo, PlatformError>>();
        let (stop_tx, stop_rx) = mpsc::channel::<()>();

        let handle = thread::Builder::new()
            .name("gamepods-linux-capture".into())
            .spawn(move || {
                let host = cpal::default_host();
                let selected = match requested.as_deref() {
                    Some(target) => host.input_devices().ok().and_then(|mut it| {
                        it.find(|d| {
                            d.description().is_ok_and(|desc| {
                                is_linux_monitor_name(desc.name())
                                    && (desc.name() == target || d.id().is_ok_and(|id| id.to_string() == target))
                            })
                        })
                    }),
                    None => host
                        .input_devices()
                        .ok()
                        .and_then(|mut it| {
                            it.find(|d| {
                                d.description()
                                    .is_ok_and(|desc| is_linux_monitor_name(desc.name()))
                            })
                        }),
                };

                let Some(device) = selected else {
                    let _ = ready_tx.send(Err(PlatformError::DeviceNotFound(
                        "no Linux output monitor found; install pulseaudio-utils or choose an ALSA loopback".into(),
                    )));
                    return;
                };

                let supported = match device.default_input_config() {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = ready_tx.send(Err(PlatformError::Backend(format!(
                            "failed to query Linux input config: {e}"
                        ))));
                        return;
                    }
                };

                let native_rate = supported.sample_rate();
                let native_channels = supported.channels();
                let sample_format = supported.sample_format();
                let stream_cfg = supported.config();

                let dev_id = device
                    .id()
                    .map(|i| i.to_string())
                    .unwrap_or_else(|_| device.to_string());
                let dev_name = device
                    .description()
                    .map(|d| d.name().to_string())
                    .unwrap_or_else(|_| device.to_string());
                let loopback = is_linux_monitor_name(&dev_name);

                let mut resampler = StereoResampler::new(native_rate, native_channels as usize);

                let running_on_error = Arc::clone(&running);
                let error_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let error_count_cb = Arc::clone(&error_count);
                let err_cb = move |err: cpal::Error| {
                    // Real-time audio callback: never allocate or take tracing locks here.
                    error_count_cb.fetch_add(1, Ordering::Relaxed);
                    if is_fatal_cpal_stream_error(&err) {
                        running_on_error.store(false, Ordering::Release);
                    }
                };

                let stream_res = match sample_format {
                    SampleFormat::F32 => device.build_input_stream(
                        stream_cfg,
                        move |data: &[f32], _| {
                            resampler.process_f32_to_producer(data, &mut producer);
                        },
                        err_cb,
                        None,
                    ),
                    SampleFormat::I16 => device.build_input_stream(
                        stream_cfg,
                        move |data: &[i16], _| {
                            resampler.process_i16_to_producer(data, &mut producer);
                        },
                        err_cb,
                        None,
                    ),
                    other => {
                        let _ = ready_tx.send(Err(PlatformError::Unsupported(format!(
                            "unsupported Linux capture sample format: {other:?}"
                        ))));
                        return;
                    }
                };

                let stream = match stream_res {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = ready_tx.send(Err(PlatformError::Backend(format!(
                            "failed to open Linux capture stream: {e}"
                        ))));
                        return;
                    }
                };

                // Set `running` before `stream.play()` so an immediate fatal callback error
                // is never overwritten by a trailing `running.store(true)`.
                running.store(true, Ordering::Release);
                if let Err(e) = stream.play() {
                    running.store(false, Ordering::Release);
                    let _ = ready_tx.send(Err(PlatformError::Backend(format!(
                        "failed to start Linux capture stream: {e}"
                    ))));
                    return;
                }

                let _ = ready_tx.send(Ok(CaptureSessionInfo {
                    device_id: dev_id,
                    device_name: dev_name,
                    native_sample_rate: native_rate,
                    native_channels,
                    loopback,
                }));

                loop {
                    match stop_rx.recv_timeout(std::time::Duration::from_millis(50)) {
                        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            let errs = error_count.swap(0, Ordering::AcqRel);
                            if errs > 0 {
                                tracing::warn!(
                                    count = errs,
                                    "Linux capture stream reported error(s)"
                                );
                            }
                            if !running.load(Ordering::Acquire) {
                                break;
                            }
                        }
                    }
                }
                drop(stream);
                running.store(false, Ordering::Release);
            })
            .map_err(|e| PlatformError::Backend(format!("failed to spawn capture thread: {e}")))?;

        match ready_rx.recv() {
            Ok(Ok(info)) => {
                self.stop_tx = Some(stop_tx);
                self.worker = Some(handle);
                Ok(info)
            }
            Ok(Err(e)) => {
                let _ = handle.join();
                Err(e)
            }
            Err(_) => {
                let _ = handle.join();
                Err(PlatformError::Backend(
                    "Linux capture thread exited before signaling readiness".into(),
                ))
            }
        }
    }

    fn stop(&mut self) -> Result<(), PlatformError> {
        if let Some(mut child) = self.monitor_process.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        self.running.store(false, Ordering::Release);
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }
}

/// Linux PipeWire (`wpctl`) / PulseAudio (`pactl`) volume synchronization with [`EchoGuard`].
pub struct LinuxVolumeSync {
    guard: EchoGuard,
}

impl Default for LinuxVolumeSync {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxVolumeSync {
    pub fn new() -> Self {
        Self {
            guard: EchoGuard::default(),
        }
    }

    fn parse_wpctl_volume(output: &str) -> Option<VolumeState> {
        // Format: `Volume: 0.65` or `Volume: 0.65 [MUTED]`
        let muted = output.contains("[MUTED]");
        let level = output
            .split_whitespace()
            .find_map(|tok| tok.parse::<f32>().ok())?;
        Some(VolumeState {
            level: level.clamp(0.0, 1.0),
            muted,
        })
    }

    fn parse_pactl_percent(output: &str) -> Option<f32> {
        for tok in output.split_whitespace() {
            if let Some(pct) = tok.strip_suffix('%') {
                if let Ok(v) = pct.parse::<f32>() {
                    return Some((v / 100.0).clamp(0.0, 1.0));
                }
            }
        }
        None
    }
}

impl SystemVolumeSync for LinuxVolumeSync {
    fn get_volume(&self) -> Result<VolumeState, PlatformError> {
        if let Ok(out) = Command::new("wpctl")
            .env("LC_ALL", "C")
            .args(["get-volume", "@DEFAULT_AUDIO_SINK@"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(state) = Self::parse_wpctl_volume(&text) {
                    return Ok(state);
                }
            }
        }

        let vol_out = Command::new("pactl")
            .env("LC_ALL", "C")
            .args(["get-sink-volume", "@DEFAULT_SINK@"])
            .output()
            .map_err(|e| PlatformError::Backend(format!("wpctl/pactl unavailable: {e}")))?;
        if !vol_out.status.success() {
            return Err(PlatformError::Backend(
                "pactl get-sink-volume exited with error".into(),
            ));
        }
        let vol_text = String::from_utf8_lossy(&vol_out.stdout);
        let level = Self::parse_pactl_percent(&vol_text).ok_or_else(|| {
            PlatformError::Backend(format!("failed to parse pactl volume: {}", vol_text.trim()))
        })?;
        let muted = Command::new("pactl")
            .env("LC_ALL", "C")
            .args(["get-sink-mute", "@DEFAULT_SINK@"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .is_some_and(|o| String::from_utf8_lossy(&o.stdout).contains("yes"));

        Ok(VolumeState { level, muted })
    }

    fn set_volume(&self, level: f32) -> Result<(), PlatformError> {
        if !level.is_finite() {
            return Err(PlatformError::Backend("volume level must be finite".into()));
        }
        let clamped = level.clamp(0.0, 1.0);
        let wp_ok = Command::new("wpctl")
            .env("LC_ALL", "C")
            .args([
                "set-volume",
                "@DEFAULT_AUDIO_SINK@",
                &format!("{clamped:.3}"),
            ])
            .status()
            .is_ok_and(|s| s.success());
        if !wp_ok {
            let pct = format!("{}%", (clamped * 100.0).round() as u32);
            let status = Command::new("pactl")
                .env("LC_ALL", "C")
                .args(["set-sink-volume", "@DEFAULT_SINK@", &pct])
                .status()
                .map_err(|e| PlatformError::Backend(format!("pactl set-sink-volume: {e}")))?;
            if !status.success() {
                return Err(PlatformError::Backend(
                    "pactl set-sink-volume failed".into(),
                ));
            }
        }
        let muted = self.get_volume().map(|v| v.muted).unwrap_or(false);
        self.guard.record_write(clamped, Some(muted));
        Ok(())
    }

    fn set_muted(&self, muted: bool) -> Result<(), PlatformError> {
        let wp_flag = if muted { "1" } else { "0" };
        let wp_ok = Command::new("wpctl")
            .args(["set-mute", "@DEFAULT_AUDIO_SINK@", wp_flag])
            .status()
            .is_ok_and(|s| s.success());
        if !wp_ok {
            let status = Command::new("pactl")
                .args(["set-sink-mute", "@DEFAULT_SINK@", wp_flag])
                .status()
                .map_err(|e| PlatformError::Backend(format!("pactl set-sink-mute: {e}")))?;
            if !status.success() {
                return Err(PlatformError::Backend("pactl set-sink-mute failed".into()));
            }
        }
        let level = self.get_volume().map(|v| v.level).unwrap_or(0.5);
        self.guard.record_write(level, Some(muted));
        Ok(())
    }

    fn echo_guard(&self) -> &EchoGuard {
        &self.guard
    }
}

/// Linux MPRIS2 (`org.mpris.MediaPlayer2.Player`) media session controller.
pub struct LinuxMediaControl;

impl Default for LinuxMediaControl {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxMediaControl {
    pub fn new() -> Self {
        Self
    }

    fn run_playerctl(arg: &str) -> Result<(), PlatformError> {
        let status = Command::new("playerctl")
            .arg(arg)
            .status()
            .map_err(|e| PlatformError::Backend(format!("playerctl `{arg}` failed: {e}")))?;
        if status.success() {
            Ok(())
        } else {
            Err(PlatformError::Backend(format!(
                "playerctl `{arg}` exited with {status}"
            )))
        }
    }
}

impl MediaSessionControl for LinuxMediaControl {
    fn is_media_playing(&self) -> Result<bool, PlatformError> {
        let out = Command::new("playerctl")
            .args(["--all-players", "status"])
            .output()
            .map_err(|e| PlatformError::Backend(format!("playerctl status failed: {e}")))?;
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(text.lines().any(|line| line.trim() == "Playing"))
    }

    fn pause(&self) -> Result<(), PlatformError> {
        Self::run_playerctl("pause")
    }

    fn play(&self) -> Result<(), PlatformError> {
        Self::run_playerctl("play")
    }

    fn play_pause(&self) -> Result<(), PlatformError> {
        Self::run_playerctl("play-pause")
    }

    fn next_track(&self) -> Result<(), PlatformError> {
        Self::run_playerctl("next")
    }

    fn previous_track(&self) -> Result<(), PlatformError> {
        Self::run_playerctl("previous")
    }
}

/// Linux PulseAudio / PipeWire sink description reader & renamer (`pactl`).
pub struct LinuxEndpointRenamer;

impl Default for LinuxEndpointRenamer {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxEndpointRenamer {
    pub fn new() -> Self {
        Self
    }
}

impl EndpointRenamer for LinuxEndpointRenamer {
    fn supports_rename(&self) -> bool {
        true
    }

    fn get_endpoint_name(&self, device_id: Option<&str>) -> Result<String, PlatformError> {
        if let Some(id) = device_id {
            return Ok(id.to_string());
        }
        let out = Command::new("pactl")
            .args(["get-default-sink"])
            .output()
            .map_err(|e| PlatformError::Backend(format!("pactl get-default-sink failed: {e}")))?;
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    fn rename_endpoint(
        &self,
        device_id: Option<&str>,
        new_name: &str,
    ) -> Result<(), PlatformError> {
        let sink = device_id.unwrap_or("@DEFAULT_SINK@");
        let sanitized = sanitize_pulseaudio_prop_value(new_name);
        let prop = format!("device.description=\"{sanitized}\"");
        let status = Command::new("pactl")
            .args(["update-sink-proplist", "--", sink, &prop])
            .status()
            .map_err(|e| PlatformError::Backend(format!("pactl update-sink-proplist: {e}")))?;
        if status.success() {
            Ok(())
        } else {
            Err(PlatformError::Backend(
                "pactl update-sink-proplist exited with error".into(),
            ))
        }
    }
}

/// Linux `hidapi` (`linux-native-basic-udev`) client for Pico 2 W Feature Reports 2 & 3.
pub struct LinuxPicoHid {
    device: Option<HidDevice>,
}

impl Default for LinuxPicoHid {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxPicoHid {
    pub fn new() -> Self {
        Self { device: None }
    }
}

impl PicoHidBackend for LinuxPicoHid {
    fn enumerate_devices(&self) -> Result<Vec<PicoDeviceInfo>, PlatformError> {
        let api = HidApi::new().map_err(|e| PlatformError::Hid(e.to_string()))?;
        let mut found = Vec::new();
        for info in api.device_list() {
            if is_pico_device(info.vendor_id(), info.product_id())
                && info.usage_page() != 0x000C
                && info.usage_page() != 0x0001
            {
                found.push(PicoDeviceInfo {
                    vid: info.vendor_id(),
                    pid: info.product_id(),
                    path: info.path().to_string_lossy().into_owned(),
                    product_name: info
                        .product_string()
                        .unwrap_or("GamePods Pico 2 W")
                        .to_string(),
                    serial: info.serial_number().map(str::to_owned),
                });
            }
        }
        Ok(found)
    }

    fn open(&mut self) -> Result<PicoDeviceInfo, PlatformError> {
        let api = HidApi::new().map_err(|e| PlatformError::Hid(e.to_string()))?;
        let mut candidates: Vec<_> = api
            .device_list()
            .filter(|info| {
                is_pico_device(info.vendor_id(), info.product_id())
                    && info.usage_page() != 0x000C
                    && info.usage_page() != 0x0001
            })
            .collect();
        candidates.sort_by_key(|info| {
            let is_apdg = info.usage_page() == gamepods_protocol::pico::apdg::USAGE_PAGE
                && info.usage() == gamepods_protocol::pico::apdg::USAGE;
            if is_apdg {
                0u8
            } else {
                1u8
            }
        });
        for info in candidates {
            if let Ok(dev) = info.open_device(&api) {
                let meta = PicoDeviceInfo {
                    vid: info.vendor_id(),
                    pid: info.product_id(),
                    path: info.path().to_string_lossy().into_owned(),
                    product_name: info
                        .product_string()
                        .unwrap_or("GamePods Pico 2 W")
                        .to_string(),
                    serial: info.serial_number().map(str::to_owned),
                };
                self.device = Some(dev);
                return Ok(meta);
            }
        }
        Err(PlatformError::DeviceNotFound(
            "no GamePods Pico 2 W (CAFE:4015 / CAFE:4005) HID bridge connected".into(),
        ))
    }

    fn close(&mut self) {
        self.device = None;
    }

    fn is_connected(&self) -> bool {
        self.device.is_some()
    }

    fn set_feature_report(&mut self, report: &[u8; PICO_REPORT_SIZE]) -> Result<(), PlatformError> {
        let dev = self
            .device
            .as_ref()
            .ok_or_else(|| PlatformError::Hid("Pico 2 W HID device is not open".into()))?;
        dev.send_feature_report(report)
            .map_err(|e| PlatformError::Hid(format!("HID set_feature_report failed: {e}")))
    }

    fn get_feature_report(
        &mut self,
        report_id: u8,
    ) -> Result<[u8; PICO_REPORT_SIZE], PlatformError> {
        let dev = self
            .device
            .as_ref()
            .ok_or_else(|| PlatformError::Hid("Pico 2 W HID device is not open".into()))?;
        let mut buf = [0u8; PICO_REPORT_SIZE];
        buf[0] = report_id;
        let n = dev
            .get_feature_report(&mut buf)
            .map_err(|e| PlatformError::Hid(format!("HID get_feature_report failed: {e}")))?;
        if n < PICO_REPORT_SIZE {
            return Err(PlatformError::Hid(format!(
                "short HID feature report: expected {PICO_REPORT_SIZE} bytes, got {n}"
            )));
        }
        Ok(buf)
    }
}

/// Linux [`SpatialSoundControl`] (Windows Spatial Sound engines are Windows-only).
pub struct LinuxSpatialSoundControl;

impl Default for LinuxSpatialSoundControl {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxSpatialSoundControl {
    pub fn new() -> Self {
        Self
    }
}

impl SpatialSoundControl for LinuxSpatialSoundControl {
    fn installed_engines(&self) -> Result<Vec<WindowsSpatialEngine>, PlatformError> {
        Ok(Vec::new())
    }

    fn active_engine(&self) -> Result<WindowsSpatialEngine, PlatformError> {
        Ok(WindowsSpatialEngine::Off)
    }

    fn set_engine(&self, engine: WindowsSpatialEngine) -> Result<(), PlatformError> {
        if engine == WindowsSpatialEngine::Off {
            Ok(())
        } else {
            Err(PlatformError::Unsupported(
                "Windows Spatial Sound engines are only available on Windows".into(),
            ))
        }
    }
}

/// Linux `/proc` running process enumerator.
pub struct LinuxProcessEnumerator;

impl Default for LinuxProcessEnumerator {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxProcessEnumerator {
    pub fn new() -> Self {
        Self
    }
}

impl ProcessEnumerator for LinuxProcessEnumerator {
    fn list_running_processes(&self) -> Result<Vec<RunningProcessInfo>, PlatformError> {
        let entries = std::fs::read_dir("/proc")
            .map_err(|e| PlatformError::Backend(format!("failed to read /proc: {e}")))?;
        let mut dedup: BTreeMap<String, RunningProcessInfo> = BTreeMap::new();
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Ok(pid) = file_name.to_string_lossy().parse::<u32>() else {
                continue;
            };
            let comm_path = entry.path().join("comm");
            let Ok(comm) = std::fs::read_to_string(comm_path) else {
                continue;
            };
            let name = comm.trim();
            if name.is_empty() {
                continue;
            }
            let key = name.to_ascii_lowercase();
            dedup.entry(key).or_insert_with(|| RunningProcessInfo {
                process_name: name.to_string(),
                pid,
                display_title: None,
            });
        }
        Ok(dedup.into_values().collect())
    }
}

/// Linux PipeWire / PulseAudio / `cpal` desktop microphone manager.
pub struct LinuxDesktopMicManager;

impl Default for LinuxDesktopMicManager {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxDesktopMicManager {
    pub fn new() -> Self {
        Self
    }
}

impl DesktopMicManager for LinuxDesktopMicManager {
    fn list_microphones(&self) -> Result<Vec<AudioDeviceInfo>, PlatformError> {
        // Prefer PulseAudio/PipeWire `pactl list sources` so returned `AudioDeviceInfo.id`
        // values are directly accepted by `set_default_microphone` (`pactl set-default-source`).
        if let Ok(out) = Command::new("pactl")
            .env("LC_ALL", "C")
            .args(["list", "sources"])
            .output()
        {
            if out.status.success() {
                let default_source = Command::new("pactl")
                    .env("LC_ALL", "C")
                    .args(["get-default-source"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .filter(|s| !s.is_empty());

                let text = String::from_utf8_lossy(&out.stdout);
                let mut mics = Vec::new();
                let mut cur_id: Option<String> = None;
                let mut cur_desc: Option<String> = None;
                let mut cur_rate: u32 = SAMPLE_RATE;
                let mut cur_channels: u16 = 1;

                let flush = |mics: &mut Vec<AudioDeviceInfo>,
                             cur_id: &mut Option<String>,
                             cur_desc: &mut Option<String>,
                             cur_rate: &mut u32,
                             cur_channels: &mut u16| {
                    if let Some(id) = cur_id.take() {
                        let name = cur_desc.take().unwrap_or_else(|| id.clone());
                        if !is_linux_monitor_name(&id)
                            && !is_linux_monitor_name(&name)
                            && !super::microphone::is_loopback_microphone_name(&name)
                        {
                            mics.push(AudioDeviceInfo {
                                is_default: default_source.as_deref() == Some(id.as_str()),
                                is_loopback: false,
                                id,
                                name,
                                sample_rate: *cur_rate,
                                channels: *cur_channels,
                            });
                        }
                    } else {
                        *cur_desc = None;
                    }
                    *cur_rate = SAMPLE_RATE;
                    *cur_channels = 1;
                };

                for line in text.lines() {
                    let trimmed = line.trim();
                    if trimmed.starts_with("Source #") {
                        flush(
                            &mut mics,
                            &mut cur_id,
                            &mut cur_desc,
                            &mut cur_rate,
                            &mut cur_channels,
                        );
                    } else if let Some(rest) = trimmed.strip_prefix("Name:") {
                        cur_id = Some(rest.trim().to_string());
                    } else if let Some(rest) = trimmed.strip_prefix("Description:") {
                        cur_desc = Some(rest.trim().to_string());
                    } else if let Some(rest) = trimmed.strip_prefix("Sample Specification:") {
                        for tok in rest.split_whitespace() {
                            if let Some(ch) = tok.strip_suffix("ch").and_then(|s| s.parse().ok()) {
                                cur_channels = ch;
                            } else if let Some(hz) =
                                tok.strip_suffix("Hz").and_then(|s| s.parse().ok())
                            {
                                cur_rate = hz;
                            }
                        }
                    }
                }
                flush(
                    &mut mics,
                    &mut cur_id,
                    &mut cur_desc,
                    &mut cur_rate,
                    &mut cur_channels,
                );
                return Ok(mics);
            }
        }

        let host = cpal::default_host();
        let default_in = host
            .default_input_device()
            .and_then(|d| d.id().ok())
            .map(|id| id.to_string());
        let devices = host
            .input_devices()
            .map_err(|e| PlatformError::Backend(format!("cpal input enumeration failed: {e}")))?;

        let mut mics = Vec::new();
        for dev in devices {
            let id = dev
                .id()
                .map(|i| i.to_string())
                .unwrap_or_else(|_| dev.to_string());
            let name = dev
                .description()
                .map(|d| d.name().to_string())
                .unwrap_or_else(|_| dev.to_string());
            if is_linux_monitor_name(&name) || super::microphone::is_loopback_microphone_name(&name)
            {
                continue;
            }
            let cfg = dev.default_input_config().ok();
            mics.push(AudioDeviceInfo {
                is_default: default_in.as_deref() == Some(id.as_str()),
                is_loopback: false,
                id,
                name,
                sample_rate: cfg.as_ref().map_or(SAMPLE_RATE, |c| c.sample_rate()),
                channels: cfg.as_ref().map_or(1, |c| c.channels()),
            });
        }
        Ok(mics)
    }

    fn default_microphone(&self) -> Result<AudioDeviceInfo, PlatformError> {
        self.list_microphones()?
            .into_iter()
            .find(|m| m.is_default)
            .ok_or_else(|| PlatformError::DeviceNotFound("no default Linux microphone".into()))
    }

    fn set_default_microphone(&self, device_id: &str) -> Result<(), PlatformError> {
        let status = Command::new("pactl")
            .args(["set-default-source", "--", device_id])
            .status()
            .map_err(|e| PlatformError::Backend(format!("pactl set-default-source: {e}")))?;
        if status.success() {
            Ok(())
        } else {
            Err(PlatformError::Backend(
                "pactl set-default-source exited with error".into(),
            ))
        }
    }
}

/// Linux systemd-logind screen-lock observer (`loginctl show-session`).
pub struct LinuxSessionLockObserver;

impl Default for LinuxSessionLockObserver {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxSessionLockObserver {
    pub fn new() -> Self {
        Self
    }
}

impl SessionLockObserver for LinuxSessionLockObserver {
    fn is_screen_locked(&self) -> Result<bool, PlatformError> {
        let session_id = std::env::var("XDG_SESSION_ID").unwrap_or_else(|_| "auto".to_string());
        let Ok(out) = Command::new("loginctl")
            .args(["show-session", &session_id, "-p", "LockedHint", "--value"])
            .output()
        else {
            return Ok(false);
        };
        Ok(String::from_utf8_lossy(&out.stdout).trim() == "yes")
    }
}

/// Linux XDG autostart `.desktop` startup manager.
pub struct LinuxStartupManager;

impl Default for LinuxStartupManager {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxStartupManager {
    pub fn new() -> Self {
        Self
    }

    fn desktop_entry_path() -> Result<PathBuf, PlatformError> {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return Ok(PathBuf::from(xdg)
                    .join("autostart")
                    .join("gamepods.desktop"));
            }
        }
        let home = std::env::var("HOME")
            .map_err(|_| PlatformError::Backend("HOME environment variable unset".into()))?;
        Ok(PathBuf::from(home)
            .join(".config")
            .join("autostart")
            .join("gamepods.desktop"))
    }
}

impl StartupManager for LinuxStartupManager {
    fn is_start_at_login(&self) -> Result<bool, PlatformError> {
        Ok(Self::desktop_entry_path()?.exists())
    }

    fn set_start_at_login(
        &self,
        enabled: bool,
        executable_path: Option<&str>,
    ) -> Result<(), PlatformError> {
        let path = Self::desktop_entry_path()?;
        if !enabled {
            if path.exists() {
                std::fs::remove_file(&path)
                    .map_err(|e| PlatformError::Backend(format!("remove desktop entry: {e}")))?;
            }
            return Ok(());
        }
        let exe = match executable_path {
            Some(p) => p.to_string(),
            None => std::env::current_exe()
                .map_err(|e| PlatformError::Backend(format!("current_exe failed: {e}")))?
                .to_string_lossy()
                .into_owned(),
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| PlatformError::Backend(format!("create autostart dir: {e}")))?;
        }
        let entry = format_xdg_autostart_entry(&exe)?;
        std::fs::write(&path, entry)
            .map_err(|e| PlatformError::Backend(format!("write autostart entry: {e}")))
    }
}

/// Linux standard 1:1 `xdotool` [`InputDispatcher`].
pub struct LinuxInputDispatcher;

impl Default for LinuxInputDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxInputDispatcher {
    pub fn new() -> Self {
        Self
    }

    fn x11_key_name(key: KeyCode) -> &'static str {
        match key {
            KeyCode::A => "a",
            KeyCode::B => "b",
            KeyCode::C => "c",
            KeyCode::D => "d",
            KeyCode::E => "e",
            KeyCode::F => "f",
            KeyCode::G => "g",
            KeyCode::H => "h",
            KeyCode::I => "i",
            KeyCode::J => "j",
            KeyCode::K => "k",
            KeyCode::L => "l",
            KeyCode::M => "m",
            KeyCode::N => "n",
            KeyCode::O => "o",
            KeyCode::P => "p",
            KeyCode::Q => "q",
            KeyCode::R => "r",
            KeyCode::S => "s",
            KeyCode::T => "t",
            KeyCode::U => "u",
            KeyCode::V => "v",
            KeyCode::W => "w",
            KeyCode::X => "x",
            KeyCode::Y => "y",
            KeyCode::Z => "z",
            KeyCode::Digit0 => "0",
            KeyCode::Digit1 => "1",
            KeyCode::Digit2 => "2",
            KeyCode::Digit3 => "3",
            KeyCode::Digit4 => "4",
            KeyCode::Digit5 => "5",
            KeyCode::Digit6 => "6",
            KeyCode::Digit7 => "7",
            KeyCode::Digit8 => "8",
            KeyCode::Digit9 => "9",
            KeyCode::F1 => "F1",
            KeyCode::F2 => "F2",
            KeyCode::F3 => "F3",
            KeyCode::F4 => "F4",
            KeyCode::F5 => "F5",
            KeyCode::F6 => "F6",
            KeyCode::F7 => "F7",
            KeyCode::F8 => "F8",
            KeyCode::F9 => "F9",
            KeyCode::F10 => "F10",
            KeyCode::F11 => "F11",
            KeyCode::F12 => "F12",
            KeyCode::Space => "space",
            KeyCode::Tab => "Tab",
            KeyCode::Enter => "Return",
            KeyCode::Escape => "Escape",
            KeyCode::LeftShift => "Shift_L",
            KeyCode::LeftCtrl => "Control_L",
            KeyCode::LeftAlt => "Alt_L",
            KeyCode::MediaPlayPause => "XF86AudioPlay",
            KeyCode::MediaNextTrack => "XF86AudioNext",
            KeyCode::MediaPrevTrack => "XF86AudioPrev",
            KeyCode::VolumeMute => "XF86AudioMute",
        }
    }

    fn run_xdotool(action: &str, key: KeyCode) -> Result<(), PlatformError> {
        let status = Command::new("xdotool")
            .args([action, Self::x11_key_name(key)])
            .status()
            .map_err(|e| PlatformError::Unsupported(format!("xdotool unavailable: {e}")))?;
        if status.success() {
            Ok(())
        } else {
            Err(PlatformError::Backend(format!(
                "xdotool `{action}` exited with {status}"
            )))
        }
    }
}

impl InputDispatcher for LinuxInputDispatcher {
    fn key_down(&self, key: KeyCode) -> Result<(), PlatformError> {
        Self::run_xdotool("keydown", key)
    }

    fn key_up(&self, key: KeyCode) -> Result<(), PlatformError> {
        Self::run_xdotool("keyup", key)
    }

    fn is_right_mouse_down(&self) -> Result<bool, PlatformError> {
        Ok(false)
    }
}

/// Linux PipeWire / PulseAudio per-sink-input [`ChatMixController`] via explicit `pactl` args.
pub struct LinuxChatMixController {
    balance_bits: AtomicU32,
}

impl Default for LinuxChatMixController {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxChatMixController {
    pub fn new() -> Self {
        Self {
            balance_bits: AtomicU32::new(0.0f32.to_bits()),
        }
    }
}

impl ChatMixController for LinuxChatMixController {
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

        let mut voice_updated = 0usize;
        let mut game_updated = 0usize;

        if let Ok(out) = Command::new("pactl")
            .env("LC_ALL", "C")
            .args(["list", "sink-inputs"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let mut current_id: Option<String> = None;
                let mut current_binary = String::new();
                let mut current_name = String::new();

                let apply_one = |id: &str,
                                 binary: &str,
                                 app_name: &str,
                                 voice_updated: &mut usize,
                                 game_updated: &mut usize| {
                    let is_voice = (!binary.is_empty() && is_voice_chat_app(binary, voice_apps))
                        || (!app_name.is_empty() && is_voice_chat_app(app_name, voice_apps));
                    let pct = format!(
                        "{}%",
                        ((if is_voice { chat_gain } else { game_gain }) * 100.0).round() as u32
                    );
                    if Command::new("pactl")
                        .env("LC_ALL", "C")
                        .args(["set-sink-input-volume", "--", id, &pct])
                        .status()
                        .is_ok_and(|s| s.success())
                    {
                        if is_voice {
                            *voice_updated += 1;
                        } else {
                            *game_updated += 1;
                        }
                    }
                };

                for line in text.lines() {
                    let trimmed = line.trim();
                    if let Some(rest) = trimmed.strip_prefix("Sink Input #") {
                        if let Some(id) = current_id.take() {
                            apply_one(
                                &id,
                                &current_binary,
                                &current_name,
                                &mut voice_updated,
                                &mut game_updated,
                            );
                        }
                        current_id = Some(rest.trim().to_string());
                        current_binary.clear();
                        current_name.clear();
                    } else if let Some(val) = trimmed.strip_prefix("application.process.binary = ")
                    {
                        current_binary = val.trim().trim_matches('"').to_string();
                    } else if let Some(val) = trimmed.strip_prefix("application.name = ") {
                        current_name = val.trim().trim_matches('"').to_string();
                    }
                }
                if let Some(id) = current_id.take() {
                    apply_one(
                        &id,
                        &current_binary,
                        &current_name,
                        &mut voice_updated,
                        &mut game_updated,
                    );
                }
            }
        }

        self.balance_bits
            .store(clamped.to_bits(), Ordering::Release);
        Ok(ChatMixApplied {
            balance: clamped,
            game_gain,
            chat_gain,
            voice_sessions_updated: voice_updated,
            game_sessions_updated: game_updated,
        })
    }

    fn current_balance(&self) -> f32 {
        f32::from_bits(self.balance_bits.load(Ordering::Acquire))
    }
}

/// Linux idle input observer (`xprintidle` with clean fallback).
pub struct LinuxIdleInputObserver;

impl Default for LinuxIdleInputObserver {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxIdleInputObserver {
    pub fn new() -> Self {
        Self
    }
}

impl IdleInputObserver for LinuxIdleInputObserver {
    fn seconds_since_last_input(&self) -> Result<u64, PlatformError> {
        if let Ok(out) = Command::new("xprintidle").output() {
            if out.status.success() {
                if let Ok(ms) = String::from_utf8_lossy(&out.stdout).trim().parse::<u64>() {
                    return Ok(ms / 1_000);
                }
            }
        }
        Ok(0)
    }
}

/// Linux `notify-send` notification dispatcher with strict `--` argument separation.
pub struct LinuxNativeNotifier;

impl Default for LinuxNativeNotifier {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxNativeNotifier {
    pub fn new() -> Self {
        Self
    }
}

impl NativeNotifier for LinuxNativeNotifier {
    fn notify(&self, title: &str, body: &str) -> Result<(), PlatformError> {
        let child = Command::new("notify-send")
            .args(["--app-name=GamePods", "--", title, body])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| PlatformError::Backend(format!("notify-send spawn failed: {e}")))?;
        reap_child_in_background(child);
        Ok(())
    }
}

/// Linux udev rule generator for user-space USB Bluetooth & Pico 2 W HID access.
pub struct LinuxDriverSetupHelper;

impl Default for LinuxDriverSetupHelper {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxDriverSetupHelper {
    pub fn new() -> Self {
        Self
    }
}

const LINUX_UDEV_RULE: &str = "\
# GamePods non-root USB Bluetooth HCI & Pico 2 W HID access (/etc/udev/rules.d/99-gamepods.rules)\n\
SUBSYSTEM==\"usb\", ATTR{idVendor}==\"33fa\", ATTR{idProduct}==\"0012\", MODE=\"0660\", TAG+=\"uaccess\"\n\
SUBSYSTEM==\"usb\", ATTR{idVendor}==\"2b89\", MODE=\"0660\", TAG+=\"uaccess\"\n\
SUBSYSTEM==\"usb\", ATTR{idVendor}==\"0a12\", ATTR{idProduct}==\"0001\", MODE=\"0660\", TAG+=\"uaccess\"\n\
SUBSYSTEM==\"hidraw\", ATTRS{idVendor}==\"cafe\", ATTRS{idProduct}==\"4015\", MODE=\"0660\", TAG+=\"uaccess\"\n\
SUBSYSTEM==\"hidraw\", ATTRS{idVendor}==\"cafe\", ATTRS{idProduct}==\"4005\", MODE=\"0660\", TAG+=\"uaccess\"\n";

impl DriverSetupHelper for LinuxDriverSetupHelper {
    fn inspect_driver_setup(&self) -> Result<DriverSetupStatus, PlatformError> {
        let installed = std::path::Path::new("/etc/udev/rules.d/99-gamepods.rules").exists();
        Ok(DriverSetupStatus {
            platform: "linux".into(),
            winusb_bound: installed,
            driver_name: Some(if installed {
                "udev 99-gamepods.rules installed".into()
            } else {
                "Default kernel btusb/hidraw (udev rule not yet installed)".into()
            }),
            install_hint: "Save rule to /etc/udev/rules.d/99-gamepods.rules, then run: sudo udevadm control --reload-rules && sudo udevadm trigger".into(),
            rollback_hint: "Reversible rollback: sudo rm -f /etc/udev/rules.d/99-gamepods.rules && sudo udevadm control --reload-rules && sudo udevadm trigger".into(),
            udev_rule: Some(LINUX_UDEV_RULE.to_string()),
            ..Default::default()
        })
    }
}
