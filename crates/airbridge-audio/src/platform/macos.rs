//! macOS audio capture (`cpal` + CoreAudio Process Tap), CoreAudio master volume
//! synchronization with `EchoGuard`, CoreAudio/macOS media control, endpoint naming, and
//! `hidapi` Pico 2 W Feature Report 2/3 client.

use std::collections::BTreeMap;
use std::ffi::{c_char, c_void, CStr};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};

use airbridge_protocol::pico::{is_pico_device, PICO_REPORT_SIZE};
use core_foundation_sys::base::{kCFAllocatorDefault, CFRelease};
use core_foundation_sys::dictionary::{CFDictionaryGetValue, CFDictionaryRef};
use core_foundation_sys::number::{CFBooleanGetValue, CFBooleanRef};
use core_foundation_sys::string::{
    kCFStringEncodingUTF8, CFStringCreateWithCString, CFStringGetCString, CFStringRef,
};
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::SampleFormat;
use hidapi::{HidApi, HidDevice};

use super::{
    chatmix_gains, is_fatal_cpal_stream_error, reap_child_in_background, AudioCaptureSource,
    AudioDeviceInfo, CaptureSessionInfo, ChatMixApplied, ChatMixController, DesktopMicManager,
    DriverSetupHelper, DriverSetupStatus, EchoGuard, EndpointRenamer, IdleInputObserver,
    InputDispatcher, KeyCode, MediaSessionControl, NativeNotifier, PicoDeviceInfo, PicoHidBackend,
    PlatformError, ProcessEnumerator, RunningProcessInfo, SessionLockObserver, SpatialSoundControl,
    StartupManager, SystemVolumeSync, VolumeState, WindowsSpatialEngine,
};
use crate::ring::{AudioProducer, StereoResampler, CHANNELS, SAMPLE_RATE};

pub mod headphone_motion;
mod process_tap;
use process_tap::{OutputTap, TapApi};

// CoreAudio HAL constants (`<CoreAudio/AudioHardware.h>`).
const K_AUDIO_OBJECT_SYSTEM_OBJECT: u32 = 1;
const K_AUDIO_HARDWARE_PROPERTY_DEFAULT_OUTPUT_DEVICE: u32 = u32::from_be_bytes(*b"dOut");
const K_AUDIO_DEVICE_PROPERTY_DEVICE_NAME_CFSTRING: u32 = u32::from_be_bytes(*b"lnam");
const K_AUDIO_DEVICE_PROPERTY_MUTE: u32 = u32::from_be_bytes(*b"mute");
const K_AUDIO_DEVICE_PROPERTY_VOLUME_SCALAR: u32 = u32::from_be_bytes(*b"volm");
const K_AUDIO_DEVICE_PROPERTY_IS_RUNNING_SOMEWHERE: u32 = u32::from_be_bytes(*b"gone");
const K_AUDIO_HARDWARE_SERVICE_VIRTUAL_MAIN_VOLUME: u32 = u32::from_be_bytes(*b"vmvc");
const K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL: u32 = u32::from_be_bytes(*b"glob");
const K_AUDIO_OBJECT_PROPERTY_SCOPE_OUTPUT: u32 = u32::from_be_bytes(*b"outp");
const K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN: u32 = 0;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct AudioObjectPropertyAddress {
    m_selector: u32,
    m_scope: u32,
    m_element: u32,
}

#[link(name = "CoreAudio", kind = "framework")]
extern "C" {
    fn AudioObjectHasProperty(
        in_object_id: u32,
        in_address: *const AudioObjectPropertyAddress,
    ) -> u8;

    fn AudioObjectIsPropertySettable(
        in_object_id: u32,
        in_address: *const AudioObjectPropertyAddress,
        out_is_settable: *mut u8,
    ) -> i32;

    fn AudioObjectGetPropertyDataSize(
        in_object_id: u32,
        in_address: *const AudioObjectPropertyAddress,
        in_qualifier_data_size: u32,
        in_qualifier_data: *const c_void,
        out_data_size: *mut u32,
    ) -> i32;

    fn AudioObjectGetPropertyData(
        in_object_id: u32,
        in_address: *const AudioObjectPropertyAddress,
        in_qualifier_data_size: u32,
        in_qualifier_data: *const c_void,
        io_data_size: *mut u32,
        out_data: *mut c_void,
    ) -> i32;

    fn AudioObjectSetPropertyData(
        in_object_id: u32,
        in_address: *const AudioObjectPropertyAddress,
        in_qualifier_data_size: u32,
        in_qualifier_data: *const c_void,
        in_data_size: u32,
        in_data: *const c_void,
    ) -> i32;
}

/// Configuration for a macOS 14.2+ CoreAudio tap on the selected output.
#[derive(Debug, Clone)]
pub struct CoreAudioProcessTapConfig {
    /// Exclude this process from the capture mix to avoid feedback.
    pub exclude_self_pid: bool,
    /// Additional PIDs to exclude from the captured output mix.
    pub excluded_pids: Vec<i32>,
    /// When non-empty, taps ONLY these PIDs (`initStereoMixdownOfProcesses`) instead of the global mix.
    pub included_pids: Vec<i32>,
    /// Tap display name assigned to the private aggregate device.
    pub tap_name: String,
    /// Silence the tapped audio on its original route, for when GamePods plays a processed copy.
    pub mute_original: bool,
}

impl Default for CoreAudioProcessTapConfig {
    fn default() -> Self {
        Self {
            exclude_self_pid: true,
            excluded_pids: Vec::new(),
            included_pids: Vec::new(),
            tap_name: "GamePods System Tap".to_string(),
            mute_original: false,
        }
    }
}

/// Lists applications currently registered with macOS CoreAudio (with `is_playing` indicating active output).
#[must_use]
pub fn list_macos_audio_apps() -> Vec<crate::app_mixer::AudioAppSession> {
    process_tap::list_audio_apps()
}

/// Runtime probe checking whether this macOS host exposes the macOS 14.2+ CoreAudio Process Tap
/// symbol (`AudioHardwareCreateProcessTap`) in `CoreAudio.framework`.
pub fn is_coreaudio_process_tap_supported() -> bool {
    TapApi::load().is_some()
}

fn default_output_device_id() -> Result<u32, PlatformError> {
    let addr = AudioObjectPropertyAddress {
        m_selector: K_AUDIO_HARDWARE_PROPERTY_DEFAULT_OUTPUT_DEVICE,
        m_scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
        m_element: K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
    };
    let mut device_id: u32 = 0;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: Standard CoreAudio HAL property query with exact output buffer size.
    let status = unsafe {
        AudioObjectGetPropertyData(
            K_AUDIO_OBJECT_SYSTEM_OBJECT,
            &addr,
            0,
            ptr::null(),
            &mut size,
            (&mut device_id as *mut u32).cast::<c_void>(),
        )
    };
    if status != 0 || device_id == 0 {
        return Err(PlatformError::DeviceNotFound(format!(
            "CoreAudio default output device query failed (OSStatus {status})"
        )));
    }
    Ok(device_id)
}

fn matches_capture_device(device: &cpal::Device, target: &str) -> bool {
    device.id().is_ok_and(|id| id.to_string() == target)
        || device
            .description()
            .is_ok_and(|description| description.name() == target)
}

fn is_probable_loopback_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("blackhole")
        || lower.contains("loopback")
        || lower.contains("soundflower")
        || lower.contains("gamepods")
        || lower.contains("gamepods")
        || lower.contains("game pods")
        || lower.contains("process tap")
}

struct CaptureInput {
    source: cpal::Device,
    input: cpal::Device,
    tap: Option<OutputTap>,
}

fn open_capture_input(
    host: &cpal::Host,
    requested: Option<&str>,
    config: &CoreAudioProcessTapConfig,
) -> Result<CaptureInput, PlatformError> {
    let output = match requested {
        Some(target) => host
            .output_devices()
            .ok()
            .and_then(|mut devices| devices.find(|device| matches_capture_device(device, target))),
        None => host.default_output_device(),
    };
    let output_id = output.as_ref().and_then(|device| device.id().ok());
    let tap_api = TapApi::load();
    let virtual_input = host.input_devices().ok().and_then(|mut devices| {
        devices.find(|device| {
            let Ok(id) = device.id() else {
                return false;
            };
            let matches_route = match requested {
                Some(target) => matches_capture_device(device, target),
                None => tap_api.is_none() || Some(&id) == output_id.as_ref(),
            };
            let named_loopback = device
                .description()
                .is_ok_and(|description| is_probable_loopback_name(description.name()));
            matches_route && named_loopback && process_tap::is_virtual_device(&id)
        })
    });
    if let Some(input) = virtual_input {
        return Ok(CaptureInput {
            source: input.clone(),
            input,
            tap: None,
        });
    }

    let (Some(source), Some(id)) = (output, output_id) else {
        return Err(PlatformError::DeviceNotFound(
            "no matching CoreAudio output or virtual loopback input".into(),
        ));
    };
    let api = tap_api.ok_or_else(|| {
        PlatformError::Unsupported(
            "CoreAudio output capture requires macOS 14.2 or a virtual loopback input".into(),
        )
    })?;
    let (tap, input) = OutputTap::open(api, host, &id, config)?;
    Ok(CaptureInput {
        source,
        input,
        tap: Some(tap),
    })
}

/// macOS CoreAudio / `cpal` loopback & input audio capture backend.
pub struct MacOsAudioCapture {
    running: Arc<AtomicBool>,
    stop_tx: Option<mpsc::Sender<()>>,
    worker: Option<JoinHandle<()>>,
    process_tap_config: CoreAudioProcessTapConfig,
}

impl Default for MacOsAudioCapture {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsAudioCapture {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            stop_tx: None,
            worker: None,
            process_tap_config: CoreAudioProcessTapConfig::default(),
        }
    }

    /// Sets the name and process exclusions for the next output tap.
    pub fn set_process_tap_config(&mut self, config: CoreAudioProcessTapConfig) {
        self.process_tap_config = config;
    }

    /// Returns the configured [`CoreAudioProcessTapConfig`].
    pub fn process_tap_config(&self) -> &CoreAudioProcessTapConfig {
        &self.process_tap_config
    }

    /// Returns `true` if macOS 14.2+ `AudioHardwareCreateProcessTap` is present on this host.
    pub fn supports_process_tap(&self) -> bool {
        is_coreaudio_process_tap_supported()
    }
}

impl Drop for MacOsAudioCapture {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

impl AudioCaptureSource for MacOsAudioCapture {
    fn list_devices(&self) -> Result<Vec<AudioDeviceInfo>, PlatformError> {
        let host = cpal::default_host();
        let default_in_id = host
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
            let sample_rate = cfg.as_ref().map_or(SAMPLE_RATE, |c| c.sample_rate());
            let channels = cfg.as_ref().map_or(CHANNELS as u16, |c| c.channels());
            out.push(AudioDeviceInfo {
                is_default: default_in_id.as_deref() == Some(id.as_str()),
                is_loopback: is_probable_loopback_name(&name),
                id,
                name,
                sample_rate,
                channels,
            });
        }
        Ok(out)
    }

    fn default_output_device(&self) -> Result<AudioDeviceInfo, PlatformError> {
        let host = cpal::default_host();
        let dev = host
            .default_output_device()
            .ok_or_else(|| PlatformError::DeviceNotFound("no default CoreAudio output".into()))?;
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

        let requested = device_id.map(str::to_owned);
        let tap_config = self.process_tap_config.clone();
        let running = Arc::clone(&self.running);
        let (ready_tx, ready_rx) = mpsc::channel::<Result<CaptureSessionInfo, PlatformError>>();
        let (stop_tx, stop_rx) = mpsc::channel::<()>();

        let handle = thread::Builder::new()
            .name("gamepods-macos-capture".into())
            .spawn(move || {
                let CaptureInput {
                    source,
                    input: device,
                    tap,
                } = match open_capture_input(
                    &cpal::default_host(),
                    requested.as_deref(),
                    &tap_config,
                ) {
                    Ok(capture) => capture,
                    Err(error) => {
                        let _ = ready_tx.send(Err(error));
                        return;
                    }
                };
                let dev_id = source
                    .id()
                    .map_or_else(|_| source.to_string(), |id| id.to_string());
                let dev_name = source.description().map_or_else(
                    |_| source.to_string(),
                    |description| description.name().to_string(),
                );
                let supported = match device.default_input_config() {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = ready_tx.send(Err(PlatformError::Backend(format!(
                            "failed to query CoreAudio input config: {e}"
                        ))));
                        return;
                    }
                };

                let native_rate = supported.sample_rate();
                let native_channels = supported.channels();
                let sample_format = supported.sample_format();
                let stream_cfg = supported.config();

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
                    SampleFormat::U16 => device.build_input_stream(
                        stream_cfg,
                        move |data: &[u16], _| {
                            resampler.process_u16_to_producer(data, &mut producer);
                        },
                        err_cb,
                        None,
                    ),
                    other => {
                        let _ = ready_tx.send(Err(PlatformError::Unsupported(format!(
                            "unsupported CoreAudio sample format: {other:?}"
                        ))));
                        return;
                    }
                };

                let stream = match stream_res {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = ready_tx.send(Err(PlatformError::Backend(format!(
                            "failed to open CoreAudio capture stream: {e}"
                        ))));
                        return;
                    }
                };

                running.store(true, Ordering::Release);
                if let Err(e) = stream.play() {
                    running.store(false, Ordering::Release);
                    let _ = ready_tx.send(Err(PlatformError::Backend(format!(
                        "failed to start CoreAudio capture stream: {e}"
                    ))));
                    return;
                }

                let _ = ready_tx.send(Ok(CaptureSessionInfo {
                    device_id: dev_id,
                    device_name: dev_name,
                    native_sample_rate: native_rate,
                    native_channels,
                    loopback: true,
                }));

                // Park thread keeping `cpal::Stream` and any `OutputTap` alive until `stop()`
                // signals exit OR a fatal CPAL error clears `running` (promptly tearing down
                // muting CoreAudio process taps).
                loop {
                    match stop_rx.recv_timeout(std::time::Duration::from_millis(50)) {
                        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            let errs = error_count.swap(0, Ordering::AcqRel);
                            if errs > 0 {
                                tracing::warn!(
                                    count = errs,
                                    "CoreAudio capture stream reported error(s)"
                                );
                            }
                            if !running.load(Ordering::Acquire) {
                                break;
                            }
                        }
                    }
                }
                drop(stream);
                drop(tap);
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
                    "macOS capture thread exited before signaling readiness".into(),
                ))
            }
        }
    }

    fn stop(&mut self) -> Result<(), PlatformError> {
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

/// CoreAudio HAL master output volume and mute synchronization with [`EchoGuard`].
pub struct MacOsVolumeSync {
    guard: EchoGuard,
}

impl Default for MacOsVolumeSync {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsVolumeSync {
    pub fn new() -> Self {
        Self {
            guard: EchoGuard::default(),
        }
    }

    const fn virtual_main_volume_address() -> AudioObjectPropertyAddress {
        AudioObjectPropertyAddress {
            m_selector: K_AUDIO_HARDWARE_SERVICE_VIRTUAL_MAIN_VOLUME,
            m_scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_OUTPUT,
            m_element: K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
        }
    }

    const fn scalar_volume_address(element: u32) -> AudioObjectPropertyAddress {
        AudioObjectPropertyAddress {
            m_selector: K_AUDIO_DEVICE_PROPERTY_VOLUME_SCALAR,
            m_scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_OUTPUT,
            m_element: element,
        }
    }

    fn has_property(device_id: u32, addr: &AudioObjectPropertyAddress) -> bool {
        // SAFETY: Read-only CoreAudio property presence query.
        unsafe { AudioObjectHasProperty(device_id, addr) != 0 }
    }

    fn is_property_settable(device_id: u32, addr: &AudioObjectPropertyAddress) -> bool {
        if !Self::has_property(device_id, addr) {
            return false;
        }
        let mut settable: u8 = 0;
        // SAFETY: Read-only CoreAudio property settability query.
        let status = unsafe { AudioObjectIsPropertySettable(device_id, addr, &mut settable) };
        status == 0 && settable != 0
    }

    fn read_scalar_property(device_id: u32, addr: &AudioObjectPropertyAddress) -> Result<f32, i32> {
        let mut level: f32 = 0.0;
        let mut size = std::mem::size_of::<f32>() as u32;
        // SAFETY: Querying Float32 scalar volume property on CoreAudio output device.
        let status = unsafe {
            AudioObjectGetPropertyData(
                device_id,
                addr,
                0,
                ptr::null(),
                &mut size,
                (&mut level as *mut f32).cast::<c_void>(),
            )
        };
        if status == 0 {
            Ok(level)
        } else {
            Err(status)
        }
    }

    fn write_scalar_property(
        device_id: u32,
        addr: &AudioObjectPropertyAddress,
        level: f32,
    ) -> Result<(), i32> {
        // SAFETY: Writing Float32 scalar volume property on CoreAudio output device.
        let status = unsafe {
            AudioObjectSetPropertyData(
                device_id,
                addr,
                0,
                ptr::null(),
                std::mem::size_of::<f32>() as u32,
                (&level as *const f32).cast::<c_void>(),
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(status)
        }
    }

    fn read_mute(device_id: u32) -> bool {
        let addr = AudioObjectPropertyAddress {
            m_selector: K_AUDIO_DEVICE_PROPERTY_MUTE,
            m_scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_OUTPUT,
            m_element: K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
        };
        let mut muted: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        // SAFETY: Querying scalar u32 mute property from CoreAudio HAL.
        let status = unsafe {
            AudioObjectGetPropertyData(
                device_id,
                &addr,
                0,
                ptr::null(),
                &mut size,
                (&mut muted as *mut u32).cast::<c_void>(),
            )
        };
        status == 0 && muted != 0
    }
}

impl SystemVolumeSync for MacOsVolumeSync {
    fn get_volume(&self) -> Result<VolumeState, PlatformError> {
        let device_id = default_output_device_id()?;
        let virtual_main = Self::virtual_main_volume_address();
        let master = Self::scalar_volume_address(K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN);

        let level = if Self::has_property(device_id, &virtual_main) {
            Self::read_scalar_property(device_id, &virtual_main)
        } else if Self::has_property(device_id, &master) {
            Self::read_scalar_property(device_id, &master)
        } else {
            let ch1 = Self::scalar_volume_address(1);
            let ch2 = Self::scalar_volume_address(2);
            let v1 = Self::read_scalar_property(device_id, &ch1);
            let v2 = if Self::has_property(device_id, &ch2) {
                Self::read_scalar_property(device_id, &ch2).ok()
            } else {
                None
            };
            match (v1, v2) {
                (Ok(l), Some(r)) => Ok((l + r) * 0.5),
                (Ok(l), None) => Ok(l),
                (Err(_), Some(r)) => Ok(r),
                (Err(status), None) => Err(status),
            }
        }
        .map_err(|status| {
            PlatformError::Backend(format!("CoreAudio volume query failed (OSStatus {status})"))
        })?;

        let muted = Self::read_mute(device_id);
        Ok(VolumeState {
            level: level.clamp(0.0, 1.0),
            muted,
        })
    }

    fn set_volume(&self, level: f32) -> Result<(), PlatformError> {
        let device_id = default_output_device_id()?;
        let clamped = level.clamp(0.0, 1.0);
        let virtual_main = Self::virtual_main_volume_address();
        let master = Self::scalar_volume_address(K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN);

        let write_result = if Self::is_property_settable(device_id, &virtual_main) {
            Self::write_scalar_property(device_id, &virtual_main, clamped)
        } else if Self::is_property_settable(device_id, &master) {
            Self::write_scalar_property(device_id, &master, clamped)
        } else {
            let mut wrote_any = false;
            let mut first_err = None;
            for element in [1u32, 2u32] {
                let addr = Self::scalar_volume_address(element);
                if Self::is_property_settable(device_id, &addr) {
                    match Self::write_scalar_property(device_id, &addr, clamped) {
                        Ok(()) => wrote_any = true,
                        Err(status) if first_err.is_none() => first_err = Some(status),
                        Err(_) => {}
                    }
                }
            }
            if let Some(status) = first_err {
                Err(status)
            } else if wrote_any {
                Ok(())
            } else {
                Self::write_scalar_property(device_id, &Self::scalar_volume_address(1), clamped)
            }
        };

        if let Err(status) = write_result {
            return Err(PlatformError::Backend(format!(
                "CoreAudio volume write failed (OSStatus {status})"
            )));
        }
        let muted = Self::read_mute(device_id);
        self.guard.record_write(clamped, Some(muted));
        Ok(())
    }

    fn set_muted(&self, muted: bool) -> Result<(), PlatformError> {
        let device_id = default_output_device_id()?;
        let addr = AudioObjectPropertyAddress {
            m_selector: K_AUDIO_DEVICE_PROPERTY_MUTE,
            m_scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_OUTPUT,
            m_element: K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
        };
        let val: u32 = u32::from(muted);
        // SAFETY: Writing u32 mute property on CoreAudio output device.
        let status = unsafe {
            AudioObjectSetPropertyData(
                device_id,
                &addr,
                0,
                ptr::null(),
                std::mem::size_of::<u32>() as u32,
                (&val as *const u32).cast::<c_void>(),
            )
        };
        if status != 0 {
            return Err(PlatformError::Backend(format!(
                "CoreAudio mute write failed (OSStatus {status})"
            )));
        }
        let level = self.get_volume().map(|v| v.level).unwrap_or(0.5);
        self.guard.record_write(level, Some(muted));
        Ok(())
    }

    fn echo_guard(&self) -> &EchoGuard {
        &self.guard
    }
}

/// macOS media playback activity and transport control backend.
pub struct MacOsMediaControl;

impl Default for MacOsMediaControl {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsMediaControl {
    pub fn new() -> Self {
        Self
    }

    fn run_osascript(script: &str) -> Result<(), PlatformError> {
        let output = Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(script)
            .output()
            .map_err(|e| PlatformError::Backend(format!("osascript launch failed: {e}")))?;
        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(PlatformError::Backend(format!(
                "osascript failed: {}",
                stderr.trim()
            )))
        }
    }
}

impl MediaSessionControl for MacOsMediaControl {
    fn is_media_playing(&self) -> Result<bool, PlatformError> {
        let device_id = default_output_device_id()?;
        let addr = AudioObjectPropertyAddress {
            m_selector: K_AUDIO_DEVICE_PROPERTY_IS_RUNNING_SOMEWHERE,
            m_scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
            m_element: K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
        };
        let mut running: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        // SAFETY: Querying CoreAudio `kAudioDevicePropertyDeviceIsRunningSomewhere`.
        let status = unsafe {
            AudioObjectGetPropertyData(
                device_id,
                &addr,
                0,
                ptr::null(),
                &mut size,
                (&mut running as *mut u32).cast::<c_void>(),
            )
        };
        if status != 0 {
            return Err(PlatformError::Backend(format!(
                "CoreAudio running-state query failed (OSStatus {status})"
            )));
        }
        Ok(running != 0)
    }

    fn pause(&self) -> Result<(), PlatformError> {
        Self::run_osascript(
            "if application \"Music\" is running then tell application \"Music\" to pause\n\
             if application \"Spotify\" is running then tell application \"Spotify\" to pause",
        )
    }

    fn play(&self) -> Result<(), PlatformError> {
        Self::run_osascript(
            "if application \"Music\" is running then tell application \"Music\" to play\n\
             if application \"Spotify\" is running then tell application \"Spotify\" to play",
        )
    }

    fn play_pause(&self) -> Result<(), PlatformError> {
        Self::run_osascript(
            "if application \"Music\" is running then tell application \"Music\" to playpause\n\
             if application \"Spotify\" is running then tell application \"Spotify\" to playpause",
        )
    }

    fn next_track(&self) -> Result<(), PlatformError> {
        Self::run_osascript(
            "if application \"Music\" is running then tell application \"Music\" to next track\n\
             if application \"Spotify\" is running then tell application \"Spotify\" to next track",
        )
    }

    fn previous_track(&self) -> Result<(), PlatformError> {
        Self::run_osascript(
            "if application \"Music\" is running then tell application \"Music\" to previous track\n\
             if application \"Spotify\" is running then tell application \"Spotify\" to previous track",
        )
    }
}

/// CoreAudio endpoint name reader (`kAudioDevicePropertyDeviceNameCFString`).
/// macOS HAL device names are read-only, so `supports_rename()` returns `false`.
pub struct MacOsEndpointRenamer;

impl Default for MacOsEndpointRenamer {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsEndpointRenamer {
    pub fn new() -> Self {
        Self
    }
}

impl EndpointRenamer for MacOsEndpointRenamer {
    fn supports_rename(&self) -> bool {
        false
    }

    fn get_endpoint_name(&self, _device_id: Option<&str>) -> Result<String, PlatformError> {
        let device_id = default_output_device_id()?;
        let addr = AudioObjectPropertyAddress {
            m_selector: K_AUDIO_DEVICE_PROPERTY_DEVICE_NAME_CFSTRING,
            m_scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
            m_element: K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
        };
        let mut cf_name: CFStringRef = ptr::null();
        let mut size = std::mem::size_of::<CFStringRef>() as u32;
        // SAFETY: CoreAudio writes a retained CFStringRef into `cf_name`.
        let status = unsafe {
            AudioObjectGetPropertyData(
                device_id,
                &addr,
                0,
                ptr::null(),
                &mut size,
                (&mut cf_name as *mut CFStringRef).cast::<c_void>(),
            )
        };
        if status != 0 || cf_name.is_null() {
            return Err(PlatformError::Backend(format!(
                "CoreAudio device name query failed (OSStatus {status})"
            )));
        }

        let mut buf = [0u8; 512];
        // SAFETY: Extracting UTF-8 C string from valid `CFStringRef`, then releasing it.
        let ok = unsafe {
            let res = CFStringGetCString(
                cf_name,
                buf.as_mut_ptr().cast::<c_char>(),
                buf.len() as isize,
                kCFStringEncodingUTF8,
            );
            CFRelease(cf_name.cast::<c_void>());
            res != 0
        };
        if !ok {
            return Err(PlatformError::Backend(
                "failed to decode CoreAudio CFString device name".into(),
            ));
        }
        // SAFETY: `CFStringGetCString` NUL-terminates `buf` when returning non-zero.
        let name = unsafe { CStr::from_ptr(buf.as_ptr().cast::<c_char>()) }
            .to_string_lossy()
            .into_owned();
        Ok(name)
    }

    fn rename_endpoint(
        &self,
        _device_id: Option<&str>,
        _new_name: &str,
    ) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(
            "macOS CoreAudio hardware endpoint names are read-only".into(),
        ))
    }
}

/// macOS `hidapi` client for the Raspberry Pi Pico 2 W USB HID Feature Report 2/3 bridge.
pub struct MacOsPicoHid {
    device: Option<HidDevice>,
}

impl Default for MacOsPicoHid {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsPicoHid {
    pub fn new() -> Self {
        Self { device: None }
    }
}

impl PicoHidBackend for MacOsPicoHid {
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
            let is_apdg = info.usage_page() == airbridge_protocol::pico::apdg::USAGE_PAGE
                && info.usage() == airbridge_protocol::pico::apdg::USAGE;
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

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGSessionCopyCurrentDictionary() -> CFDictionaryRef;
    fn CGEventCreateKeyboardEvent(
        source: *const c_void,
        virtual_key: u16,
        key_down: bool,
    ) -> *mut c_void;
    fn CGEventPost(tap: u32, event: *mut c_void);
    fn CGEventSourceButtonState(state_id: i32, button: u32) -> bool;
    fn CGEventSourceSecondsSinceLastEventType(state_id: i32, event_type: u32) -> f64;
}

const K_CG_ANY_INPUT_EVENT_TYPE: u32 = u32::MAX;

const K_CG_HID_EVENT_TAP: u32 = 0;
const K_CG_EVENT_SOURCE_COMBINED_SESSION: i32 = 0;
const K_CG_MOUSE_BUTTON_RIGHT: u32 = 1;
const K_AUDIO_HARDWARE_PROPERTY_DEFAULT_INPUT_DEVICE: u32 = u32::from_be_bytes(*b"dIn ");

/// macOS [`SpatialSoundControl`] (Windows Spatial Sound engines are Windows-only).
pub struct MacOsSpatialSoundControl;

impl Default for MacOsSpatialSoundControl {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsSpatialSoundControl {
    pub fn new() -> Self {
        Self
    }
}

impl SpatialSoundControl for MacOsSpatialSoundControl {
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

/// macOS running process enumerator (`ps -axo pid=,comm=`).
pub struct MacOsProcessEnumerator;

impl Default for MacOsProcessEnumerator {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsProcessEnumerator {
    pub fn new() -> Self {
        Self
    }
}

impl ProcessEnumerator for MacOsProcessEnumerator {
    fn list_running_processes(&self) -> Result<Vec<RunningProcessInfo>, PlatformError> {
        let mut dedup: BTreeMap<String, RunningProcessInfo> = BTreeMap::new();
        // First collect user-facing macOS GUI apps (with clean localized names) and active audio apps.
        for gui in process_tap::list_running_gui_apps() {
            let key = gui.process_name.to_ascii_lowercase();
            dedup.entry(key).or_insert(gui);
        }
        for audio in process_tap::list_audio_apps() {
            if audio.is_playing {
                let key = audio.process_name.to_ascii_lowercase();
                dedup.entry(key).or_insert_with(|| RunningProcessInfo {
                    pid: audio.pids.first().copied().unwrap_or(0),
                    process_name: audio.process_name,
                    display_title: Some(audio.display_name),
                });
            }
        }
        // Merge `ps` basenames so headless/CLI games or wrappers still match watched rules.
        let out = Command::new("/bin/ps")
            .args(["-axo", "pid=,comm="])
            .output()
            .map_err(|e| PlatformError::Backend(format!("ps execution failed: {e}")))?;
        if !out.status.success() {
            return Err(PlatformError::Backend("ps exited with error".into()));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((pid_str, comm)) = trimmed.split_once(char::is_whitespace) else {
                continue;
            };
            let Ok(pid) = pid_str.trim().parse::<u32>() else {
                continue;
            };
            let full = comm.trim();
            let basename = full.rsplit('/').next().unwrap_or(full).trim();
            if basename.is_empty() {
                continue;
            }
            let key = basename.to_ascii_lowercase();
            dedup.entry(key).or_insert_with(|| RunningProcessInfo {
                process_name: basename.to_string(),
                pid,
                display_title: None,
            });
        }
        Ok(dedup.into_values().collect())
    }
}

/// macOS CoreAudio / `cpal` desktop microphone manager.
pub struct MacOsDesktopMicManager;

impl Default for MacOsDesktopMicManager {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsDesktopMicManager {
    pub fn new() -> Self {
        Self
    }

    fn resolve_device_object_id(device_id: &str) -> Result<u32, PlatformError> {
        let trimmed = device_id.trim();
        if trimmed.is_empty() {
            return Err(PlatformError::DeviceNotFound(device_id.to_string()));
        }
        if let Some(numeric_id) = trimmed.parse::<u32>().ok().filter(|&id| id != 0) {
            return Ok(numeric_id);
        }

        let host = cpal::default_host();
        if let Ok(devices) = host.input_devices() {
            for dev in devices {
                let Ok(cpal_id) = dev.id() else {
                    continue;
                };
                if process_tap::is_tap_input(&cpal_id) {
                    continue;
                }
                let name = dev.description().ok().map(|d| d.name().to_string());
                let matches_id = cpal_id.to_string() == trimmed || cpal_id.id() == trimmed;
                let matches_name = name.as_deref() == Some(trimmed);
                if !matches_id && !matches_name {
                    continue;
                }
                if let Some(obj_id) = process_tap::device_id_for_uid(cpal_id.id()) {
                    return Ok(obj_id);
                }
            }
        }

        let bare_uid = trimmed.strip_prefix("coreaudio:").unwrap_or(trimmed);
        if let Some(obj_id) = process_tap::device_id_for_uid(bare_uid) {
            return Ok(obj_id);
        }

        Err(PlatformError::DeviceNotFound(device_id.to_string()))
    }
}

impl DesktopMicManager for MacOsDesktopMicManager {
    fn list_microphones(&self) -> Result<Vec<AudioDeviceInfo>, PlatformError> {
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
            let id = dev.id().ok();
            if id.as_ref().is_some_and(process_tap::is_tap_input) {
                continue;
            }
            let id = id.map_or_else(|| dev.to_string(), |id| id.to_string());
            let name = dev
                .description()
                .map(|d| d.name().to_string())
                .unwrap_or_else(|_| dev.to_string());
            if is_probable_loopback_name(&name)
                || super::microphone::is_loopback_microphone_name(&name)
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
            .ok_or_else(|| PlatformError::DeviceNotFound("no default macOS microphone".into()))
    }

    fn set_default_microphone(&self, device_id: &str) -> Result<(), PlatformError> {
        let audio_dev_id = Self::resolve_device_object_id(device_id)?;
        let addr = AudioObjectPropertyAddress {
            m_selector: K_AUDIO_HARDWARE_PROPERTY_DEFAULT_INPUT_DEVICE,
            m_scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
            m_element: K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
        };
        // SAFETY: Setting CoreAudio `kAudioHardwarePropertyDefaultInputDevice`.
        let status = unsafe {
            AudioObjectSetPropertyData(
                K_AUDIO_OBJECT_SYSTEM_OBJECT,
                &addr,
                0,
                ptr::null(),
                std::mem::size_of::<u32>() as u32,
                (&audio_dev_id as *const u32).cast::<c_void>(),
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(PlatformError::Backend(format!(
                "CoreAudio set default input failed (OSStatus {status})"
            )))
        }
    }
}

/// macOS CoreGraphics session screen-lock observer (`CGSessionCopyCurrentDictionary`).
pub struct MacOsSessionLockObserver;

impl Default for MacOsSessionLockObserver {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsSessionLockObserver {
    pub fn new() -> Self {
        Self
    }
}

impl SessionLockObserver for MacOsSessionLockObserver {
    fn is_screen_locked(&self) -> Result<bool, PlatformError> {
        // SAFETY: Calling Apple CoreGraphics `CGSessionCopyCurrentDictionary` and reading boolean key.
        unsafe {
            let dict = CGSessionCopyCurrentDictionary();
            if dict.is_null() {
                return Ok(false);
            }
            let key = CFStringCreateWithCString(
                kCFAllocatorDefault,
                c"CGSSessionScreenIsLocked".as_ptr(),
                kCFStringEncodingUTF8,
            );
            let mut locked = false;
            if !key.is_null() {
                let val = CFDictionaryGetValue(dict, key.cast::<c_void>());
                if !val.is_null() {
                    locked = CFBooleanGetValue(val as CFBooleanRef);
                }
                CFRelease(key.cast::<c_void>());
            }
            CFRelease(dict.cast::<c_void>());
            Ok(locked)
        }
    }
}

/// macOS LaunchAgent (`~/Library/LaunchAgents/dev.gamepods.daemon.plist`) startup manager.
pub struct MacOsStartupManager;

impl Default for MacOsStartupManager {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsStartupManager {
    pub fn new() -> Self {
        Self
    }

    fn program_arguments(exe: &str) -> &'static [&'static str] {
        let is_tray_bin = std::path::Path::new(exe)
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|stem| {
                // The bundle executable is `GamePods`; the lowercase `gamepods` is the CLI, so this match is
                // case-sensitive.
                stem.eq_ignore_ascii_case("gamepods-tray")
                    || stem == "GamePods"
                    || stem.eq_ignore_ascii_case("game pods")
            });
        if is_tray_bin {
            &["--hidden"]
        } else {
            &["run", "--tray", "--start-hidden"]
        }
    }

    fn plist_path() -> Result<PathBuf, PlatformError> {
        let home = std::env::var("HOME")
            .map_err(|_| PlatformError::Backend("HOME environment variable unset".into()))?;
        Ok(PathBuf::from(home)
            .join("Library")
            .join("LaunchAgents")
            .join("app.fledgeling.gamepods.daemon.plist"))
    }

    fn legacy_plist_path() -> Result<PathBuf, PlatformError> {
        let home = std::env::var("HOME")
            .map_err(|_| PlatformError::Backend("HOME environment variable unset".into()))?;
        Ok(PathBuf::from(home)
            .join("Library")
            .join("LaunchAgents")
            .join("dev.gamepods.daemon.plist"))
    }
}

impl StartupManager for MacOsStartupManager {
    fn is_start_at_login(&self) -> Result<bool, PlatformError> {
        Ok(Self::plist_path()?.exists() || Self::legacy_plist_path()?.exists())
    }

    fn set_start_at_login(
        &self,
        enabled: bool,
        executable_path: Option<&str>,
    ) -> Result<(), PlatformError> {
        let path = Self::plist_path()?;
        let legacy = Self::legacy_plist_path()?;
        if !enabled {
            for p in [&path, &legacy] {
                if p.exists() {
                    std::fs::remove_file(p)
                        .map_err(|e| PlatformError::Backend(format!("remove plist failed: {e}")))?;
                }
            }
            return Ok(());
        }
        if legacy.exists() {
            let _ = std::fs::remove_file(&legacy);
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
                .map_err(|e| PlatformError::Backend(format!("create LaunchAgents dir: {e}")))?;
        }
        let escaped = exe
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        let mut program_args = format!("<string>{escaped}</string>");
        for arg in Self::program_arguments(&exe) {
            program_args.push_str("<string>");
            program_args.push_str(arg);
            program_args.push_str("</string>");
        }
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\">\n\
             <dict>\n\
               <key>Label</key><string>app.fledgeling.gamepods.daemon</string>\n\
               <key>ProgramArguments</key>\n\
               <array>{program_args}</array>\n\
               <key>RunAtLoad</key><true/>\n\
             </dict>\n\
             </plist>\n"
        );
        std::fs::write(&path, plist)
            .map_err(|e| PlatformError::Backend(format!("write LaunchAgent plist failed: {e}")))
    }
}

/// macOS CoreGraphics 1:1 standard keyboard & mouse-button state [`InputDispatcher`].
pub struct MacOsInputDispatcher;

impl Default for MacOsInputDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsInputDispatcher {
    pub fn new() -> Self {
        Self
    }

    fn mac_keycode(key: KeyCode) -> Option<u16> {
        // Standard Carbon/CoreGraphics virtual key codes (`<HIToolbox/Events.h>`).
        Some(match key {
            KeyCode::A => 0x00,
            KeyCode::S => 0x01,
            KeyCode::D => 0x02,
            KeyCode::F => 0x03,
            KeyCode::H => 0x04,
            KeyCode::G => 0x05,
            KeyCode::Z => 0x06,
            KeyCode::X => 0x07,
            KeyCode::C => 0x08,
            KeyCode::V => 0x09,
            KeyCode::B => 0x0B,
            KeyCode::Q => 0x0C,
            KeyCode::W => 0x0D,
            KeyCode::E => 0x0E,
            KeyCode::R => 0x0F,
            KeyCode::Y => 0x10,
            KeyCode::T => 0x11,
            KeyCode::Digit1 => 0x12,
            KeyCode::Digit2 => 0x13,
            KeyCode::Digit3 => 0x14,
            KeyCode::Digit4 => 0x15,
            KeyCode::Digit6 => 0x16,
            KeyCode::Digit5 => 0x17,
            KeyCode::Digit9 => 0x19,
            KeyCode::Digit7 => 0x1A,
            KeyCode::Digit8 => 0x1C,
            KeyCode::Digit0 => 0x1D,
            KeyCode::O => 0x1F,
            KeyCode::U => 0x20,
            KeyCode::I => 0x22,
            KeyCode::P => 0x23,
            KeyCode::Enter => 0x24,
            KeyCode::L => 0x25,
            KeyCode::J => 0x26,
            KeyCode::K => 0x28,
            KeyCode::N => 0x2D,
            KeyCode::M => 0x2E,
            KeyCode::Tab => 0x30,
            KeyCode::Space => 0x31,
            KeyCode::Escape => 0x35,
            KeyCode::LeftShift => 0x38,
            KeyCode::LeftAlt => 0x3A,
            KeyCode::LeftCtrl => 0x3B,
            KeyCode::F1 => 0x7A,
            KeyCode::F2 => 0x78,
            KeyCode::F3 => 0x63,
            KeyCode::F4 => 0x76,
            KeyCode::F5 => 0x60,
            KeyCode::F6 => 0x61,
            KeyCode::F7 => 0x62,
            KeyCode::F8 => 0x64,
            KeyCode::F9 => 0x65,
            KeyCode::F10 => 0x6D,
            KeyCode::F11 => 0x67,
            KeyCode::F12 => 0x6F,
            KeyCode::MediaPlayPause
            | KeyCode::MediaNextTrack
            | KeyCode::MediaPrevTrack
            | KeyCode::VolumeMute => return None,
        })
    }

    fn post_key(key: KeyCode, down: bool) -> Result<(), PlatformError> {
        let Some(vk) = Self::mac_keycode(key) else {
            return Err(PlatformError::Unsupported(format!(
                "media key {key:?} uses MediaSessionControl on macOS"
            )));
        };
        // SAFETY: Creating and posting a standard CoreGraphics keyboard event, then releasing it.
        unsafe {
            let ev = CGEventCreateKeyboardEvent(ptr::null(), vk, down);
            if ev.is_null() {
                return Err(PlatformError::Backend(
                    "CGEventCreateKeyboardEvent returned null".into(),
                ));
            }
            CGEventPost(K_CG_HID_EVENT_TAP, ev);
            CFRelease(ev);
        }
        Ok(())
    }
}

impl InputDispatcher for MacOsInputDispatcher {
    fn key_down(&self, key: KeyCode) -> Result<(), PlatformError> {
        Self::post_key(key, true)
    }

    fn key_up(&self, key: KeyCode) -> Result<(), PlatformError> {
        Self::post_key(key, false)
    }

    fn is_right_mouse_down(&self) -> Result<bool, PlatformError> {
        // SAFETY: Standard CoreGraphics mouse button state query.
        Ok(unsafe {
            CGEventSourceButtonState(K_CG_EVENT_SOURCE_COMBINED_SESSION, K_CG_MOUSE_BUTTON_RIGHT)
        })
    }
}

/// macOS state-tracked [`ChatMixController`] (CoreAudio does not expose per-app volume sliders).
pub struct MacOsChatMixController {
    balance_bits: AtomicU32,
}

impl Default for MacOsChatMixController {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsChatMixController {
    pub fn new() -> Self {
        Self {
            balance_bits: AtomicU32::new(0.0f32.to_bits()),
        }
    }
}

impl ChatMixController for MacOsChatMixController {
    fn apply_chatmix(
        &self,
        balance: f32,
        _voice_apps: &[String],
    ) -> Result<ChatMixApplied, PlatformError> {
        let clamped = if balance.is_finite() {
            balance.clamp(-1.0, 1.0)
        } else {
            0.0
        };
        let (game_gain, chat_gain) = chatmix_gains(clamped);
        self.balance_bits
            .store(clamped.to_bits(), Ordering::Release);
        Ok(ChatMixApplied {
            balance: clamped,
            game_gain,
            chat_gain,
            voice_sessions_updated: 0,
            game_sessions_updated: 0,
        })
    }

    fn current_balance(&self) -> f32 {
        f32::from_bits(self.balance_bits.load(Ordering::Acquire))
    }
}

/// macOS CoreGraphics idle keyboard/mouse observer (`CGEventSourceSecondsSinceLastEventType`).
pub struct MacOsIdleInputObserver;

impl Default for MacOsIdleInputObserver {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsIdleInputObserver {
    pub fn new() -> Self {
        Self
    }
}

impl IdleInputObserver for MacOsIdleInputObserver {
    fn seconds_since_last_input(&self) -> Result<u64, PlatformError> {
        // SAFETY: Standard CoreGraphics query returning seconds since any HID input event.
        let secs = unsafe {
            CGEventSourceSecondsSinceLastEventType(
                K_CG_EVENT_SOURCE_COMBINED_SESSION,
                K_CG_ANY_INPUT_EVENT_TYPE,
            )
        };
        Ok(if secs.is_finite() && secs >= 0.0 {
            secs.floor() as u64
        } else {
            0
        })
    }
}

/// macOS notification dispatcher passing `title` & `body` strictly via `argv` (zero injection).
pub struct MacOsNativeNotifier;

impl Default for MacOsNativeNotifier {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsNativeNotifier {
    pub fn new() -> Self {
        Self
    }
}

impl NativeNotifier for MacOsNativeNotifier {
    fn notify(&self, title: &str, body: &str) -> Result<(), PlatformError> {
        let child = Command::new("/usr/bin/osascript")
            .args([
                "-e",
                "on run argv",
                "-e",
                "display notification (item 2 of argv) with title (item 1 of argv)",
                "-e",
                "end run",
                "--",
                title,
                body,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| PlatformError::Backend(format!("osascript notify spawn failed: {e}")))?;
        reap_child_in_background(child);
        Ok(())
    }
}

/// macOS USB/CoreAudio driver readiness inspector.
pub struct MacOsDriverSetupHelper;

impl Default for MacOsDriverSetupHelper {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsDriverSetupHelper {
    pub fn new() -> Self {
        Self
    }
}

impl DriverSetupHelper for MacOsDriverSetupHelper {
    fn inspect_driver_setup(&self) -> Result<DriverSetupStatus, PlatformError> {
        let tap_ready = is_coreaudio_process_tap_supported();
        Ok(DriverSetupStatus {
            platform: "macos".into(),
            winusb_bound: true,
            driver_name: Some("IOKit USB + CoreAudio".into()),
            install_hint: if tap_ready {
                "macOS uses a CoreAudio output tap and IOKit USB. Allow system audio recording when prompted.".into()
            } else {
                "Install BlackHole 2ch for system audio loopback capture; USB Bluetooth dongles work via IOKit.".into()
            },
            rollback_hint: "No kernel or system USB driver modifications are made on macOS.".into(),
            udev_rule: None,
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_platform_probes_are_safe() {
        let cap = MacOsAudioCapture::new();
        assert!(!cap.is_running());
        let _ = cap.supports_process_tap();
        assert!(cap.list_devices().is_ok());

        let renamer = MacOsEndpointRenamer::new();
        assert!(!renamer.supports_rename());
        assert!(matches!(
            renamer.rename_endpoint(None, "Test"),
            Err(PlatformError::Unsupported(_))
        ));

        let pico = MacOsPicoHid::new();
        assert!(!pico.is_connected());
        assert!(pico.enumerate_devices().is_ok());

        let spatial = MacOsSpatialSoundControl::new();
        assert_eq!(spatial.active_engine().unwrap(), WindowsSpatialEngine::Off);
        assert!(!spatial.should_bypass_builtin_hrtf());

        let procs = MacOsProcessEnumerator::new();
        assert!(!procs.list_running_processes().unwrap().is_empty());

        let lock = MacOsSessionLockObserver::new();
        assert!(lock.is_screen_locked().is_ok());

        let input = MacOsInputDispatcher::new();
        assert!(input.is_right_mouse_down().is_ok());

        let chatmix = MacOsChatMixController::new();
        let applied = chatmix.apply_chatmix(0.4, &["Discord".into()]).unwrap();
        assert!((applied.game_gain - 0.6).abs() < 1e-5);
        assert!((applied.chat_gain - 1.0).abs() < 1e-5);

        let idle = MacOsIdleInputObserver::new();
        assert!(idle.seconds_since_last_input().is_ok());

        let drv = MacOsDriverSetupHelper::new();
        assert_eq!(drv.inspect_driver_setup().unwrap().platform, "macos");
    }

    #[test]
    fn own_process_tap_is_treated_as_loopback_so_it_is_never_recaptured() {
        // The tap created at startup is named after the app; it must stay out of capture sources.
        assert!(is_probable_loopback_name("GamePods System Tap"));
        assert!(is_probable_loopback_name("Game Pods System Tap"));
        assert!(is_probable_loopback_name("BlackHole 2ch"));
        assert!(!is_probable_loopback_name("MacBook Pro Speakers"));
    }

    #[test]
    fn macos_startup_manager_selects_arguments_by_binary_stem() {
        assert_eq!(
            MacOsStartupManager::program_arguments(
                "/Applications/GamePods.app/Contents/MacOS/gamepods-tray"
            ),
            &["--hidden"]
        );
        assert_eq!(
            MacOsStartupManager::program_arguments(
                "/Applications/GamePods.app/Contents/MacOS/GamePods"
            ),
            &["--hidden"]
        );
        assert_eq!(
            MacOsStartupManager::program_arguments(
                "/Applications/GamePods.app/Contents/MacOS/gamepods"
            ),
            &["run", "--tray", "--start-hidden"]
        );
        assert_eq!(
            MacOsStartupManager::program_arguments("/usr/local/bin/gamepods"),
            &["run", "--tray", "--start-hidden"]
        );
    }

    #[test]
    fn macos_mic_manager_resolves_numeric_and_uid_device_ids() {
        assert_eq!(
            MacOsDesktopMicManager::resolve_device_object_id("42").unwrap(),
            42
        );
        assert!(matches!(
            MacOsDesktopMicManager::resolve_device_object_id(""),
            Err(PlatformError::DeviceNotFound(_))
        ));
        assert!(matches!(
            MacOsDesktopMicManager::resolve_device_object_id("0"),
            Err(PlatformError::DeviceNotFound(_))
        ));
        assert!(matches!(
            MacOsDesktopMicManager::resolve_device_object_id("coreaudio:nonexistent-gamepods-uid"),
            Err(PlatformError::DeviceNotFound(_))
        ));

        if let Some(first) = MacOsDesktopMicManager::new()
            .list_microphones()
            .ok()
            .and_then(|mics| mics.into_iter().next())
        {
            let resolved = MacOsDesktopMicManager::resolve_device_object_id(&first.id)
                .expect("enumerated microphone ID should translate to CoreAudio AudioObjectID");
            assert_ne!(resolved, 0);
        }
    }
}
