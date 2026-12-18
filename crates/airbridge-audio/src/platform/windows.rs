//! Windows WASAPI loopback capture, Core Audio endpoint volume/mute synchronization with
//! `EchoGuard`, `VK_MEDIA_PLAY_PAUSE` + Windows Global System Media Transport Controls session
//! integration, `PKEY_Device_DeviceDesc` endpoint renaming, and `hidapi` (`windows-native`)
//! Pico 2 W Feature Report 2/3 client.

use std::collections::{BTreeMap, HashMap};
use std::ffi::c_void;
use std::path::PathBuf;
use std::process::Command;
use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use airbridge_protocol::pico::{is_pico_device, PICO_REPORT_SIZE};
use hidapi::{HidApi, HidDevice};
use windows::core::{Interface, BOOL, GUID, PCWSTR, PWSTR};
use windows::Media::Control::{
    GlobalSystemMediaTransportControlsSessionManager,
    GlobalSystemMediaTransportControlsSessionPlaybackStatus,
};
use windows::Win32::Devices::Properties::DEVPKEY_Device_DeviceDesc;
use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, HWND, LPARAM, PROPERTYKEY};
use windows::Win32::Media::Audio::Endpoints::{IAudioEndpointVolume, IAudioMeterInformation};
use windows::Win32::Media::Audio::{
    eCapture, eConsole, eRender, AudioSessionStateActive, IAudioCaptureClient, IAudioClient,
    IAudioSessionControl2, IAudioSessionEnumerator, IAudioSessionManager2, IMMDevice,
    IMMDeviceEnumerator, ISimpleAudioVolume, MMDeviceEnumerator, AUDCLNT_BUFFERFLAGS_SILENT,
    AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK, DEVICE_STATE_ACTIVE, WAVEFORMATEX,
    WAVEFORMATEXTENSIBLE,
};
use windows::Win32::Media::KernelStreaming::{KSDATAFORMAT_SUBTYPE_PCM, WAVE_FORMAT_EXTENSIBLE};
use windows::Win32::Media::Multimedia::{KSDATAFORMAT_SUBTYPE_IEEE_FLOAT, WAVE_FORMAT_IEEE_FLOAT};
use windows::Win32::System::Com::StructuredStorage::{PropVariantClear, PROPVARIANT};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_ALL,
    COINIT_MULTITHREADED, STGM_READ, STGM_READWRITE,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_SZ,
};
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetUserObjectInformationW, OpenInputDesktop, DESKTOP_ACCESS_FLAGS,
    DESKTOP_CONTROL_FLAGS, DESKTOP_READOBJECTS, DESKTOP_SWITCHDESKTOP, UOI_NAME,
};
use windows::Win32::System::SystemInformation::GetTickCount;
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, GetLastInputInfo, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT,
    KEYEVENTF_KEYUP, LASTINPUTINFO, VIRTUAL_KEY, VK_ESCAPE, VK_F1, VK_F10, VK_F11, VK_F12, VK_F2,
    VK_F3, VK_F4, VK_F5, VK_F6, VK_F7, VK_F8, VK_F9, VK_LCONTROL, VK_LMENU, VK_LSHIFT,
    VK_MEDIA_NEXT_TRACK, VK_MEDIA_PLAY_PAUSE, VK_MEDIA_PREV_TRACK, VK_RBUTTON, VK_RETURN, VK_SPACE,
    VK_TAB, VK_VOLUME_MUTE,
};
use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindow, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
    IsWindowVisible, GW_OWNER,
};

use super::{
    chatmix_gains, classify_wasapi_next_packet, extract_game_library_title, is_voice_chat_app,
    is_wasapi_get_buffer_fatal, sanitize_window_title, AudioCaptureSource, AudioDeviceInfo,
    CaptureSessionInfo, ChatMixApplied, ChatMixController, DesktopMicManager, DriverSetupHelper,
    DriverSetupStatus, EchoGuard, EndpointRenamer, IdleInputObserver, InputDispatcher, KeyCode,
    MediaSessionControl, NativeNotifier, PicoDeviceInfo, PicoHidBackend, PlatformError,
    ProcessEnumerator, RunningProcessInfo, SessionLockObserver, SpatialSoundControl,
    StartupManager, SystemVolumeSync, VolumeState, WasapiPollOutcome, WindowsSpatialEngine,
};
use crate::ring::{AudioProducer, StereoResampler, CHANNELS, SAMPLE_RATE};

const WAVE_FORMAT_PCM_TAG: u16 = 1;

/// `PKEY_Device_DeviceDesc` (`{a45c254e-df1c-4efd-8020-67d146a850e0}`, pid 2).
const PKEY_DEVICE_DESC: PROPERTYKEY = PROPERTYKEY {
    fmtid: DEVPKEY_Device_DeviceDesc.fmtid,
    pid: DEVPKEY_Device_DeviceDesc.pid,
};

/// `PKEY_Device_FriendlyName` (`{a45c254e-df1c-4efd-8020-67d146a850e0}`, pid 14).
const PKEY_DEVICE_FRIENDLY_NAME: PROPERTYKEY = PROPERTYKEY {
    fmtid: GUID::from_u128(0xa45c254e_df1c_4efd_8020_67d146a850e0),
    pid: 14,
};

struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    fn init() -> Self {
        // SAFETY: Initializing COM apartment on the calling thread; `RPC_E_CHANGED_MODE` means
        // COM is already initialized on this thread so we must not uninitialize it.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        Self {
            should_uninit: hr.is_ok(),
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Balanced with `CoInitializeEx` on the same thread.
            unsafe { CoUninitialize() };
        }
    }
}

fn create_enumerator() -> Result<IMMDeviceEnumerator, PlatformError> {
    // SAFETY: Instantiating standard Windows MMDeviceEnumerator COM class.
    unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }
        .map_err(|e| PlatformError::Backend(format!("MMDeviceEnumerator creation failed: {e}")))
}

fn resolve_render_device(
    enumerator: &IMMDeviceEnumerator,
    device_id: Option<&str>,
) -> Result<IMMDevice, PlatformError> {
    match device_id {
        Some(id) => {
            let wide: Vec<u16> = id.encode_utf16().chain(std::iter::once(0)).collect();
            // SAFETY: Valid NUL-terminated UTF-16 device ID string.
            unsafe { enumerator.GetDevice(PCWSTR(wide.as_ptr())) }
                .map_err(|e| PlatformError::DeviceNotFound(format!("{id}: {e}")))
        }
        None => {
            // SAFETY: Querying default console render endpoint.
            unsafe { enumerator.GetDefaultAudioEndpoint(eRender, eConsole) }.map_err(|e| {
                PlatformError::DeviceNotFound(format!("default render endpoint unavailable: {e}"))
            })
        }
    }
}

fn device_id_string(device: &IMMDevice) -> Result<String, PlatformError> {
    // SAFETY: `IMMDevice::GetId` returns a CoTaskMem-allocated UTF-16 string.
    let pwstr: PWSTR = unsafe { device.GetId() }
        .map_err(|e| PlatformError::Backend(format!("IMMDevice::GetId failed: {e}")))?;
    let text = unsafe { pwstr.to_string() }
        .map_err(|e| PlatformError::Backend(format!("invalid UTF-16 device ID: {e}")));
    unsafe { CoTaskMemFree(Some(pwstr.0.cast())) };
    text
}

fn read_property_string(
    store: &IPropertyStore,
    key: &PROPERTYKEY,
) -> Result<String, PlatformError> {
    // SAFETY: Reading string property from Core Audio `IPropertyStore`.
    let mut pv = unsafe { store.GetValue(key) }
        .map_err(|e| PlatformError::Backend(format!("IPropertyStore::GetValue failed: {e}")))?;
    let val = pv.to_string();
    unsafe {
        let _ = PropVariantClear(&mut pv);
    }
    Ok(val)
}

#[derive(Debug, Clone, Copy)]
enum WasapiSampleKind {
    Float32,
    Int16,
}

unsafe fn classify_wave_format(
    fmt: *const WAVEFORMATEX,
) -> Result<WasapiSampleKind, PlatformError> {
    if fmt.is_null() {
        return Err(PlatformError::Backend(
            "IAudioClient::GetMixFormat returned null WAVEFORMATEX pointer".into(),
        ));
    }
    let wf = ptr::read_unaligned(fmt);
    let tag = wf.wFormatTag;
    let bits = wf.wBitsPerSample;
    let cb_size = wf.cbSize;
    if tag == WAVE_FORMAT_IEEE_FLOAT as u16 && bits == 32 {
        return Ok(WasapiSampleKind::Float32);
    }
    if tag == WAVE_FORMAT_PCM_TAG && bits == 16 {
        return Ok(WasapiSampleKind::Int16);
    }
    if tag == WAVE_FORMAT_EXTENSIBLE as u16 {
        let min_ext_cb_size =
            std::mem::size_of::<WAVEFORMATEXTENSIBLE>() - std::mem::size_of::<WAVEFORMATEX>();
        if usize::from(cb_size) < min_ext_cb_size {
            return Err(PlatformError::Unsupported(format!(
                "WAVEFORMATEXTENSIBLE cbSize {cb_size} is smaller than required {min_ext_cb_size} bytes"
            )));
        }
        let ext_ptr = fmt.cast::<WAVEFORMATEXTENSIBLE>();
        let sub = ptr::addr_of!((*ext_ptr).SubFormat).read_unaligned();
        if sub == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT && bits == 32 {
            return Ok(WasapiSampleKind::Float32);
        }
        if sub == KSDATAFORMAT_SUBTYPE_PCM && bits == 16 {
            return Ok(WasapiSampleKind::Int16);
        }
    }
    Err(PlatformError::Unsupported(format!(
        "unsupported WASAPI mix format (tag=0x{tag:04X}, bits={bits})"
    )))
}

/// Windows WASAPI loopback [`AudioCaptureSource`].
pub struct WindowsAudioCapture {
    running: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Default for WindowsAudioCapture {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsAudioCapture {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            stop_flag: Arc::new(AtomicBool::new(false)),
            worker: None,
        }
    }
}

impl Drop for WindowsAudioCapture {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

impl AudioCaptureSource for WindowsAudioCapture {
    fn list_devices(&self) -> Result<Vec<AudioDeviceInfo>, PlatformError> {
        let _com = ComGuard::init();
        let enumerator = create_enumerator()?;
        let default_id = resolve_render_device(&enumerator, None)
            .ok()
            .and_then(|d| device_id_string(&d).ok());

        // SAFETY: Enumerating active Windows render endpoints for WASAPI loopback.
        let collection = unsafe { enumerator.EnumAudioEndpoints(eRender, DEVICE_STATE_ACTIVE) }
            .map_err(|e| PlatformError::Backend(format!("EnumAudioEndpoints failed: {e}")))?;
        let count = unsafe { collection.GetCount() }
            .map_err(|e| PlatformError::Backend(format!("IMMDeviceCollection::GetCount: {e}")))?;

        let mut devices = Vec::with_capacity(count as usize);
        for idx in 0..count {
            let Ok(dev) = (unsafe { collection.Item(idx) }) else {
                continue;
            };
            let Ok(id) = device_id_string(&dev) else {
                continue;
            };
            let name = unsafe { dev.OpenPropertyStore(STGM_READ) }
                .ok()
                .and_then(|st| {
                    read_property_string(&st, &PKEY_DEVICE_FRIENDLY_NAME)
                        .or_else(|_| read_property_string(&st, &PKEY_DEVICE_DESC))
                        .ok()
                })
                .unwrap_or_else(|| id.clone());

            devices.push(AudioDeviceInfo {
                is_default: default_id.as_deref() == Some(id.as_str()),
                is_loopback: true,
                id,
                name,
                sample_rate: SAMPLE_RATE,
                channels: CHANNELS as u16,
            });
        }
        Ok(devices)
    }

    fn default_output_device(&self) -> Result<AudioDeviceInfo, PlatformError> {
        let _com = ComGuard::init();
        let enumerator = create_enumerator()?;
        let dev = resolve_render_device(&enumerator, None)?;
        let id = device_id_string(&dev)?;
        let name = unsafe { dev.OpenPropertyStore(STGM_READ) }
            .ok()
            .and_then(|st| {
                read_property_string(&st, &PKEY_DEVICE_FRIENDLY_NAME)
                    .or_else(|_| read_property_string(&st, &PKEY_DEVICE_DESC))
                    .ok()
            })
            .unwrap_or_else(|| id.clone());

        Ok(AudioDeviceInfo {
            id,
            name,
            is_default: true,
            is_loopback: true,
            sample_rate: SAMPLE_RATE,
            channels: CHANNELS as u16,
        })
    }

    fn start_loopback(
        &mut self,
        device_id: Option<&str>,
        mut producer: AudioProducer,
    ) -> Result<CaptureSessionInfo, PlatformError> {
        self.stop()?;

        let requested = device_id.map(str::to_owned);
        let running = Arc::clone(&self.running);
        let stop_flag = Arc::clone(&self.stop_flag);
        stop_flag.store(false, Ordering::Release);

        let (ready_tx, ready_rx) = mpsc::channel::<Result<CaptureSessionInfo, PlatformError>>();

        let handle = thread::Builder::new()
            .name("gamepods-wasapi-loopback".into())
            .spawn(move || {
                let _com = ComGuard::init();
                let init = (|| -> Result<
                    (
                        IAudioClient,
                        IAudioCaptureClient,
                        WasapiSampleKind,
                        CaptureSessionInfo,
                    ),
                    PlatformError,
                > {
                    let enumerator = create_enumerator()?;
                    let device = resolve_render_device(&enumerator, requested.as_deref())?;
                    let dev_id = device_id_string(&device)?;
                    let dev_name = unsafe { device.OpenPropertyStore(STGM_READ) }
                        .ok()
                        .and_then(|st| {
                            read_property_string(&st, &PKEY_DEVICE_FRIENDLY_NAME)
                                .or_else(|_| read_property_string(&st, &PKEY_DEVICE_DESC))
                                .ok()
                        })
                        .unwrap_or_else(|| dev_id.clone());

                    // SAFETY: Activating `IAudioClient` in shared loopback mode (`AUDCLNT_STREAMFLAGS_LOOPBACK`).
                    let audio_client: IAudioClient =
                        unsafe { device.Activate(CLSCTX_ALL, None) }.map_err(|e| {
                            PlatformError::Backend(format!("IAudioClient activation failed: {e}"))
                        })?;

                    let mix_fmt = unsafe { audio_client.GetMixFormat() }.map_err(|e| {
                        PlatformError::Backend(format!("IAudioClient::GetMixFormat failed: {e}"))
                    })?;
                    if mix_fmt.is_null() {
                        return Err(PlatformError::Backend(
                            "IAudioClient::GetMixFormat returned null WAVEFORMATEX pointer".into(),
                        ));
                    }

                    let (native_rate, native_channels, sample_kind) = unsafe {
                        let wf = ptr::read_unaligned(mix_fmt);
                        let rate = wf.nSamplesPerSec;
                        let ch = wf.nChannels;
                        let kind = classify_wave_format(mix_fmt);
                        (rate, ch, kind)
                    };
                    let sample_kind = match sample_kind {
                        Ok(k) if native_channels > 0 => k,
                        Ok(_) => {
                            unsafe { CoTaskMemFree(Some(mix_fmt.cast())) };
                            return Err(PlatformError::Unsupported(
                                "WASAPI mix format reported 0 channels".into(),
                            ));
                        }
                        Err(e) => {
                            unsafe { CoTaskMemFree(Some(mix_fmt.cast())) };
                            return Err(e);
                        }
                    };

                    // 20 ms requested buffer duration in 100-ns units (`200_000`).
                    let init_res = unsafe {
                        audio_client.Initialize(
                            AUDCLNT_SHAREMODE_SHARED,
                            AUDCLNT_STREAMFLAGS_LOOPBACK,
                            200_000,
                            0,
                            mix_fmt,
                            None,
                        )
                    };
                    unsafe { CoTaskMemFree(Some(mix_fmt.cast())) };
                    init_res.map_err(|e| {
                        PlatformError::Backend(format!("WASAPI loopback Initialize failed: {e}"))
                    })?;

                    let capture_client: IAudioCaptureClient =
                        unsafe { audio_client.GetService() }.map_err(|e| {
                            PlatformError::Backend(format!("GetService<IAudioCaptureClient>: {e}"))
                        })?;

                    unsafe { audio_client.Start() }.map_err(|e| {
                        PlatformError::Backend(format!("IAudioClient::Start failed: {e}"))
                    })?;

                    Ok((
                        audio_client,
                        capture_client,
                        sample_kind,
                        CaptureSessionInfo {
                            device_id: dev_id,
                            device_name: dev_name,
                            native_sample_rate: native_rate,
                            native_channels,
                            loopback: true,
                        },
                    ))
                })();

                let (audio_client, capture_client, sample_kind, info) = match init {
                    Ok(tuple) => tuple,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };

                let mut resampler =
                    StereoResampler::new(info.native_sample_rate, info.native_channels as usize);
                let channels = info.native_channels as usize;

                running.store(true, Ordering::Release);
                let _ = ready_tx.send(Ok(info));

                'capture: while !stop_flag.load(Ordering::Acquire) {
                    let mut drained_any = false;
                    loop {
                        // SAFETY: Polling WASAPI capture packet queue.
                        let next_res = unsafe { capture_client.GetNextPacketSize() };
                        match classify_wasapi_next_packet(&next_res) {
                            WasapiPollOutcome::Empty => break,
                            WasapiPollOutcome::Fatal => {
                                if let Err(err) = next_res {
                                    tracing::warn!(
                                        error = %err,
                                        "WASAPI loopback GetNextPacketSize failed; stopping capture for recovery"
                                    );
                                }
                                break 'capture;
                            }
                            WasapiPollOutcome::Packet(_) => {}
                        }
                        drained_any = true;
                        let mut data_ptr = ptr::null_mut::<u8>();
                        let mut num_frames = 0u32;
                        let mut flags = 0u32;
                        let hr = unsafe {
                            capture_client.GetBuffer(
                                &mut data_ptr,
                                &mut num_frames,
                                &mut flags,
                                None,
                                None,
                            )
                        };
                        if is_wasapi_get_buffer_fatal(&hr) {
                            if let Err(err) = hr {
                                tracing::warn!(
                                    error = %err,
                                    "WASAPI loopback GetBuffer failed; stopping capture for recovery"
                                );
                            }
                            break 'capture;
                        }

                        let n_frames = num_frames as usize;
                        if let Some(sample_count) = n_frames.checked_mul(channels).filter(|&n| n > 0)
                        {
                            if (flags & AUDCLNT_BUFFERFLAGS_SILENT.0 as u32) != 0
                                || data_ptr.is_null()
                            {
                                resampler.process_frames_to_producer(
                                    n_frames,
                                    &mut producer,
                                    |_| (0.0, 0.0),
                                );
                            } else {
                                match sample_kind {
                                    WasapiSampleKind::Float32 => {
                                        if sample_count
                                            .checked_mul(std::mem::size_of::<f32>())
                                            .is_some_and(|b| b <= isize::MAX as usize)
                                        {
                                            let f32_ptr = data_ptr.cast_const().cast::<f32>();
                                            if f32_ptr.is_aligned() {
                                                // SAFETY: `data_ptr` is non-null, aligned for `f32`,
                                                // and `sample_count * size_of::<f32>() <= isize::MAX`.
                                                let samples = unsafe {
                                                    slice::from_raw_parts(f32_ptr, sample_count)
                                                };
                                                resampler
                                                    .process_f32_to_producer(samples, &mut producer);
                                            } else {
                                                resampler.process_frames_to_producer(
                                                    n_frames,
                                                    &mut producer,
                                                    |f| {
                                                        let base = f * channels;
                                                        // SAFETY: `base + 1 < sample_count` when `channels >= 2`,
                                                        // and `sample_count * size_of::<f32>() <= isize::MAX`.
                                                        unsafe {
                                                            let l = ptr::read_unaligned(
                                                                f32_ptr.add(base),
                                                            );
                                                            let r = if channels >= 2 {
                                                                ptr::read_unaligned(
                                                                    f32_ptr.add(base + 1),
                                                                )
                                                            } else {
                                                                l
                                                            };
                                                            (l, r)
                                                        }
                                                    },
                                                );
                                            }
                                        }
                                    }
                                    WasapiSampleKind::Int16 => {
                                        if sample_count
                                            .checked_mul(std::mem::size_of::<i16>())
                                            .is_some_and(|b| b <= isize::MAX as usize)
                                        {
                                            let i16_ptr = data_ptr.cast_const().cast::<i16>();
                                            if i16_ptr.is_aligned() {
                                                // SAFETY: `data_ptr` is non-null, aligned for `i16`,
                                                // and `sample_count * size_of::<i16>() <= isize::MAX`.
                                                let samples = unsafe {
                                                    slice::from_raw_parts(i16_ptr, sample_count)
                                                };
                                                resampler
                                                    .process_i16_to_producer(samples, &mut producer);
                                            } else {
                                                resampler.process_frames_to_producer(
                                                    n_frames,
                                                    &mut producer,
                                                    |f| {
                                                        let base = f * channels;
                                                        // SAFETY: `base + 1 < sample_count` when `channels >= 2`,
                                                        // and `sample_count * size_of::<i16>() <= isize::MAX`.
                                                        unsafe {
                                                            let l = f32::from(ptr::read_unaligned(
                                                                i16_ptr.add(base),
                                                            )) / 32768.0;
                                                            let r = if channels >= 2 {
                                                                f32::from(ptr::read_unaligned(
                                                                    i16_ptr.add(base + 1),
                                                                )) / 32768.0
                                                            } else {
                                                                l
                                                            };
                                                            (l, r)
                                                        }
                                                    },
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        let _ = unsafe { capture_client.ReleaseBuffer(num_frames) };
                    }
                    if !drained_any {
                        thread::sleep(Duration::from_millis(2));
                    }
                }

                let _ = unsafe { audio_client.Stop() };
                running.store(false, Ordering::Release);
            })
            .map_err(|e| PlatformError::Backend(format!("failed to spawn WASAPI thread: {e}")))?;

        match ready_rx.recv() {
            Ok(Ok(info)) => {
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
                    "WASAPI capture thread exited before signaling readiness".into(),
                ))
            }
        }
    }

    fn stop(&mut self) -> Result<(), PlatformError> {
        self.stop_flag.store(true, Ordering::Release);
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

/// Windows Core Audio `IAudioEndpointVolume` synchronization with [`EchoGuard`].
pub struct WindowsVolumeSync {
    guard: EchoGuard,
}

impl Default for WindowsVolumeSync {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsVolumeSync {
    pub fn new() -> Self {
        Self {
            guard: EchoGuard::default(),
        }
    }

    fn endpoint_volume() -> Result<IAudioEndpointVolume, PlatformError> {
        let enumerator = create_enumerator()?;
        let device = resolve_render_device(&enumerator, None)?;
        // SAFETY: Activating `IAudioEndpointVolume` on the default render device.
        unsafe { device.Activate(CLSCTX_ALL, None) }
            .map_err(|e| PlatformError::Backend(format!("IAudioEndpointVolume failed: {e}")))
    }
}

impl SystemVolumeSync for WindowsVolumeSync {
    fn get_volume(&self) -> Result<VolumeState, PlatformError> {
        let _com = ComGuard::init();
        let vol = Self::endpoint_volume()?;
        let level = unsafe { vol.GetMasterVolumeLevelScalar() }
            .map_err(|e| PlatformError::Backend(format!("GetMasterVolumeLevelScalar: {e}")))?;
        let muted = unsafe { vol.GetMute() }
            .map_err(|e| PlatformError::Backend(format!("GetMute: {e}")))?
            .as_bool();
        Ok(VolumeState {
            level: level.clamp(0.0, 1.0),
            muted,
        })
    }

    fn set_volume(&self, level: f32) -> Result<(), PlatformError> {
        let _com = ComGuard::init();
        let vol = Self::endpoint_volume()?;
        let clamped = level.clamp(0.0, 1.0);
        unsafe { vol.SetMasterVolumeLevelScalar(clamped, ptr::null()) }
            .map_err(|e| PlatformError::Backend(format!("SetMasterVolumeLevelScalar: {e}")))?;
        let muted = unsafe { vol.GetMute() }
            .map(|b| b.as_bool())
            .unwrap_or(false);
        self.guard.record_write(clamped, Some(muted));
        Ok(())
    }

    fn set_muted(&self, muted: bool) -> Result<(), PlatformError> {
        let _com = ComGuard::init();
        let vol = Self::endpoint_volume()?;
        unsafe { vol.SetMute(muted, ptr::null()) }
            .map_err(|e| PlatformError::Backend(format!("SetMute: {e}")))?;
        let level = unsafe { vol.GetMasterVolumeLevelScalar() }.unwrap_or(0.5);
        self.guard.record_write(level, Some(muted));
        Ok(())
    }

    fn echo_guard(&self) -> &EchoGuard {
        &self.guard
    }
}

/// Windows Global System Media Transport Controls + `VK_MEDIA_PLAY_PAUSE` media control backend.
pub struct WindowsMediaControl;

impl Default for WindowsMediaControl {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsMediaControl {
    pub fn new() -> Self {
        Self
    }

    fn send_media_vk(vk: VIRTUAL_KEY) -> Result<(), PlatformError> {
        let inputs = [
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: vk,
                        wScan: 0,
                        dwFlags: Default::default(),
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            },
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: vk,
                        wScan: 0,
                        dwFlags: KEYEVENTF_KEYUP,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            },
        ];
        // SAFETY: Standard Win32 `SendInput` for keyboard virtual key down+up pair.
        let sent = unsafe { SendInput(&inputs, std::mem::size_of::<INPUT>() as i32) };
        if sent == inputs.len() as u32 {
            Ok(())
        } else {
            Err(PlatformError::Backend(format!(
                "SendInput delivered {sent}/{} media key events",
                inputs.len()
            )))
        }
    }

    fn current_session(
    ) -> Option<windows::Media::Control::GlobalSystemMediaTransportControlsSession> {
        let mgr = GlobalSystemMediaTransportControlsSessionManager::RequestAsync()
            .ok()?
            .join()
            .ok()?;
        mgr.GetCurrentSession().ok()
    }
}

impl MediaSessionControl for WindowsMediaControl {
    fn is_output_active(&self) -> Result<bool, PlatformError> {
        let _com = ComGuard::init();
        let enumerator = create_enumerator()?;
        // First check real peak audio across active render endpoints via IAudioMeterInformation.
        // This detects actual playback on both the default speaker and virtual/Pico endpoints while
        // ignoring silent idle sessions (e.g., a paused game or muted comms app).
        let mut meter_checked = false;
        if let Ok(collection) =
            unsafe { enumerator.EnumAudioEndpoints(eRender, DEVICE_STATE_ACTIVE) }
        {
            if let Ok(count) = unsafe { collection.GetCount() } {
                for idx in 0..count {
                    let Ok(dev) = (unsafe { collection.Item(idx) }) else {
                        continue;
                    };
                    if let Ok(meter) =
                        unsafe { dev.Activate::<IAudioMeterInformation>(CLSCTX_ALL, None) }
                    {
                        if let Ok(peak) = unsafe { meter.GetPeakValue() } {
                            meter_checked = true;
                            if peak > 0.001 {
                                return Ok(true);
                            }
                        }
                    }
                }
            }
        }
        if meter_checked {
            return Ok(false);
        }
        let device = resolve_render_device(&enumerator, None)?;
        let my_pid = std::process::id();
        // SAFETY: All calls operate on the default WASAPI render device and its current sessions.
        let active = (|| unsafe {
            let manager: IAudioSessionManager2 = device.Activate(CLSCTX_ALL, None)?;
            let sessions = manager.GetSessionEnumerator()?;
            let mut active = false;
            for index in 0..sessions.GetCount()? {
                if let Ok(session) = sessions.GetSession(index) {
                    if session
                        .GetState()
                        .is_ok_and(|state| state == AudioSessionStateActive)
                    {
                        let is_self = session
                            .cast::<IAudioSessionControl2>()
                            .ok()
                            .and_then(|s2| s2.GetProcessId().ok())
                            .is_some_and(|pid| pid == my_pid);
                        if !is_self {
                            active = true;
                            break;
                        }
                    }
                }
            }
            Ok::<bool, windows::core::Error>(active)
        })();
        active.map_err(|e| PlatformError::Backend(format!("WASAPI output activity: {e}")))
    }

    fn is_media_playing(&self) -> Result<bool, PlatformError> {
        let Some(session) = Self::current_session() else {
            return Ok(false);
        };
        let info = session
            .GetPlaybackInfo()
            .map_err(|e| PlatformError::Backend(format!("GetPlaybackInfo failed: {e}")))?;
        let status = info
            .PlaybackStatus()
            .map_err(|e| PlatformError::Backend(format!("PlaybackStatus failed: {e}")))?;
        Ok(status == GlobalSystemMediaTransportControlsSessionPlaybackStatus::Playing)
    }

    fn pause(&self) -> Result<(), PlatformError> {
        if let Some(session) = Self::current_session() {
            if let Ok(op) = session.TryPauseAsync() {
                if op.join().unwrap_or(false) {
                    return Ok(());
                }
            }
        }
        if self.is_media_playing().unwrap_or(false) {
            Self::send_media_vk(VK_MEDIA_PLAY_PAUSE)
        } else {
            Ok(())
        }
    }

    fn play(&self) -> Result<(), PlatformError> {
        if let Some(session) = Self::current_session() {
            if session
                .GetPlaybackInfo()
                .and_then(|info| info.PlaybackStatus())
                .is_ok_and(|status| {
                    status == GlobalSystemMediaTransportControlsSessionPlaybackStatus::Playing
                })
            {
                return Ok(());
            }
            if session
                .TryPlayAsync()
                .ok()
                .and_then(|op| op.join().ok())
                .unwrap_or(false)
            {
                return Ok(());
            }
        }
        if !self.is_media_playing().unwrap_or(false) {
            Self::send_media_vk(VK_MEDIA_PLAY_PAUSE)
        } else {
            Ok(())
        }
    }

    fn play_pause(&self) -> Result<(), PlatformError> {
        Self::send_media_vk(VK_MEDIA_PLAY_PAUSE)
    }

    fn next_track(&self) -> Result<(), PlatformError> {
        Self::send_media_vk(VK_MEDIA_NEXT_TRACK)
    }

    fn previous_track(&self) -> Result<(), PlatformError> {
        Self::send_media_vk(VK_MEDIA_PREV_TRACK)
    }
}

/// Windows Core Audio endpoint renamer updating `PKEY_Device_DeviceDesc`.
pub struct WindowsEndpointRenamer;

impl Default for WindowsEndpointRenamer {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsEndpointRenamer {
    pub fn new() -> Self {
        Self
    }
}

impl EndpointRenamer for WindowsEndpointRenamer {
    fn supports_rename(&self) -> bool {
        true
    }

    fn get_endpoint_name(&self, device_id: Option<&str>) -> Result<String, PlatformError> {
        let _com = ComGuard::init();
        let enumerator = create_enumerator()?;
        let device = resolve_render_device(&enumerator, device_id)?;
        let store = unsafe { device.OpenPropertyStore(STGM_READ) }
            .map_err(|e| PlatformError::Backend(format!("OpenPropertyStore(STGM_READ): {e}")))?;
        read_property_string(&store, &PKEY_DEVICE_DESC)
            .or_else(|_| read_property_string(&store, &PKEY_DEVICE_FRIENDLY_NAME))
    }

    fn rename_endpoint(
        &self,
        device_id: Option<&str>,
        new_name: &str,
    ) -> Result<(), PlatformError> {
        let _com = ComGuard::init();
        let enumerator = create_enumerator()?;
        let device = resolve_render_device(&enumerator, device_id)?;
        let store = unsafe { device.OpenPropertyStore(STGM_READWRITE) }.map_err(|e| {
            PlatformError::Backend(format!("OpenPropertyStore(STGM_READWRITE) failed: {e}"))
        })?;
        // Core Audio keeps endpoint names as VT_LPWSTR. `PROPVARIANT::from(&str)` is a VT_BSTR, which the
        // store saves as raw bytes and later reads back as no name at all, so convert it first.
        let bstr = PROPVARIANT::from(new_name);
        let mut pv = PROPVARIANT::default();
        unsafe {
            windows::Win32::System::Com::StructuredStorage::PropVariantChangeType(
                &mut pv,
                &bstr,
                windows::Win32::System::Com::StructuredStorage::PVCHF_DEFAULT,
                windows::Win32::System::Variant::VT_LPWSTR,
            )
        }
        .map_err(|e| PlatformError::Backend(format!("PropVariantChangeType(VT_LPWSTR): {e}")))?;
        unsafe { store.SetValue(&PKEY_DEVICE_DESC, &pv) }.map_err(|e| {
            PlatformError::Backend(format!("SetValue(PKEY_Device_DeviceDesc): {e}"))
        })?;
        unsafe { store.Commit() }
            .map_err(|e| PlatformError::Backend(format!("IPropertyStore::Commit failed: {e}")))?;
        Ok(())
    }
}

/// Windows `hidapi` (`windows-native`) client for Raspberry Pi Pico 2 W Feature Reports 2 & 3.
pub struct WindowsPicoHid {
    device: Option<HidDevice>,
}

impl Default for WindowsPicoHid {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsPicoHid {
    pub fn new() -> Self {
        Self { device: None }
    }
}

impl PicoHidBackend for WindowsPicoHid {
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
        // Prefer the exact APDG vendor control collection (usage page 0xFF31, usage 0x0001)
        // and never open the Consumer Control (0x000C) or generic keyboard/mouse (0x0001) collection.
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

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn reg_key_exists(root: HKEY, subkey: &str) -> bool {
    let wide = to_wide_nul(subkey);
    let mut handle = HKEY::default();
    // SAFETY: Read-only registry existence check.
    let status = unsafe { RegOpenKeyExW(root, PCWSTR(wide.as_ptr()), None, KEY_READ, &mut handle) };
    if status == ERROR_SUCCESS {
        unsafe {
            let _ = RegCloseKey(handle);
        }
        true
    } else {
        false
    }
}

/// Windows Spatial Sound detector & controller (Windows Sonic / Dolby Atmos / DTS:X).
pub struct WindowsSpatialSoundControl {
    active_override: Mutex<WindowsSpatialEngine>,
}

impl Default for WindowsSpatialSoundControl {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsSpatialSoundControl {
    pub fn new() -> Self {
        Self {
            active_override: Mutex::new(WindowsSpatialEngine::Off),
        }
    }

    fn detect_dolby_atmos() -> bool {
        reg_key_exists(
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Classes\CLSID\{B5367DF1-CBAC-11CF-95CA-00805F48A192}",
        ) || reg_key_exists(
            HKEY_CURRENT_USER,
            r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages",
        ) && reg_key_exists(HKEY_LOCAL_MACHINE, r"SOFTWARE\Dolby\DolbyAccess")
    }

    fn detect_dts_headphone_x() -> bool {
        reg_key_exists(HKEY_LOCAL_MACHINE, r"SOFTWARE\DTS\DtsSoundUnbound")
            || reg_key_exists(HKEY_LOCAL_MACHINE, r"SOFTWARE\DTS\Audio")
    }
}

impl SpatialSoundControl for WindowsSpatialSoundControl {
    fn installed_engines(&self) -> Result<Vec<WindowsSpatialEngine>, PlatformError> {
        // Windows Sonic for Headphones ships built-in on Windows 10/11.
        let mut engines = vec![WindowsSpatialEngine::WindowsSonic];
        if Self::detect_dolby_atmos() {
            engines.push(WindowsSpatialEngine::DolbyAtmos);
        }
        if Self::detect_dts_headphone_x() {
            engines.push(WindowsSpatialEngine::DtsHeadphoneX);
        }
        Ok(engines)
    }

    fn active_engine(&self) -> Result<WindowsSpatialEngine, PlatformError> {
        self.active_override
            .lock()
            .map(|e| *e)
            .map_err(|_| PlatformError::Backend("Windows spatial mutex poisoned".into()))
    }

    fn set_engine(&self, engine: WindowsSpatialEngine) -> Result<(), PlatformError> {
        if engine != WindowsSpatialEngine::Off {
            let inst = self.installed_engines()?;
            if !inst.contains(&engine) {
                return Err(PlatformError::Unsupported(format!(
                    "Windows Spatial Sound engine {engine:?} is not installed"
                )));
            }
        }
        let mut guard = self
            .active_override
            .lock()
            .map_err(|_| PlatformError::Backend("Windows spatial mutex poisoned".into()))?;
        *guard = engine;
        Ok(())
    }
}

/// Windows running process enumerator using `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)`.
pub struct WindowsProcessEnumerator;

impl Default for WindowsProcessEnumerator {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsProcessEnumerator {
    pub fn new() -> Self {
        Self
    }
}

fn is_ignored_window_title(title: &str) -> bool {
    matches!(
        title,
        "Program Manager"
            | "Default IME"
            | "MSCTFIME UI"
            | "Windows Input Experience"
            | "GDI+ Window"
            | "Microsoft Text Input Application"
    )
}

unsafe extern "system" fn collect_visible_window_title(hwnd: HWND, lparam: LPARAM) -> BOOL {
    if lparam.0 == 0 {
        return BOOL(1);
    }
    // SAFETY: `lparam` points to a stack-owned `HashMap<u32, (bool, String)>` alive for `EnumWindows`.
    let titles = unsafe { &mut *(lparam.0 as *mut HashMap<u32, (bool, String)>) };
    if !unsafe { IsWindowVisible(hwnd) }.as_bool() {
        return BOOL(1);
    }
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    if len <= 0 {
        return BOOL(1);
    }
    let mut pid: u32 = 0;
    unsafe {
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
    }
    if pid == 0 {
        return BOOL(1);
    }
    let mut buf = vec![0u16; (len as usize).min(256) + 1];
    let copied = unsafe { GetWindowTextW(hwnd, &mut buf) };
    if copied <= 0 {
        return BOOL(1);
    }
    let title = sanitize_window_title(&String::from_utf16_lossy(&buf[..copied as usize]));
    if title.is_empty() || is_ignored_window_title(&title) {
        return BOOL(1);
    }
    let unowned = unsafe { GetWindow(hwnd, GW_OWNER) }
        .map(|owner| owner.0.is_null())
        .unwrap_or(true);
    match titles.get_mut(&pid) {
        Some((existing_unowned, existing_title)) => {
            if (unowned && !*existing_unowned)
                || (unowned == *existing_unowned && title.len() > existing_title.len())
            {
                *existing_unowned = unowned;
                *existing_title = title;
            }
        }
        None => {
            titles.insert(pid, (unowned, title));
        }
    }
    BOOL(1)
}

fn enumerate_visible_window_titles() -> HashMap<u32, String> {
    let mut raw: HashMap<u32, (bool, String)> = HashMap::new();
    let ptr = (&mut raw as *mut HashMap<u32, (bool, String)>) as isize;
    // SAFETY: `raw` lives for the synchronous duration of `EnumWindows`.
    let _ = unsafe { EnumWindows(Some(collect_visible_window_title), LPARAM(ptr)) };
    raw.into_iter()
        .map(|(pid, (_, title))| (pid, title))
        .collect()
}

fn query_process_image_path(pid: u32) -> Option<String> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    }
    .is_ok();
    unsafe {
        let _ = CloseHandle(handle);
    }
    if !ok || len == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

impl ProcessEnumerator for WindowsProcessEnumerator {
    fn list_running_processes(&self) -> Result<Vec<RunningProcessInfo>, PlatformError> {
        let window_titles = enumerate_visible_window_titles();

        // SAFETY: Standard ToolHelp32 process snapshot enumeration with guaranteed `CloseHandle`.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
            .map_err(|e| PlatformError::Backend(format!("CreateToolhelp32Snapshot failed: {e}")))?;

        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        let mut dedup: BTreeMap<String, RunningProcessInfo> = BTreeMap::new();
        let first_ok = unsafe { Process32FirstW(snapshot, &mut entry) }.is_ok();
        if first_ok {
            loop {
                let nul = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..nul]);
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    let pid = entry.th32ProcessID;
                    let title = window_titles.get(&pid).cloned().or_else(|| {
                        query_process_image_path(pid)
                            .and_then(|path| extract_game_library_title(&path, trimmed))
                    });
                    let key = trimmed.to_ascii_lowercase();
                    match dedup.get_mut(&key) {
                        Some(existing) => {
                            if existing.display_title.is_none() && title.is_some() {
                                existing.pid = pid;
                                existing.display_title = title;
                            }
                        }
                        None => {
                            dedup.insert(
                                key,
                                RunningProcessInfo {
                                    process_name: trimmed.to_string(),
                                    pid,
                                    display_title: title,
                                },
                            );
                        }
                    }
                }
                if unsafe { Process32NextW(snapshot, &mut entry) }.is_err() {
                    break;
                }
            }
        }
        unsafe {
            let _ = CloseHandle(snapshot);
        }
        Ok(dedup.into_values().collect())
    }
}

/// Windows Core Audio desktop microphone enumerator (`eCapture` endpoints).
pub struct WindowsDesktopMicManager {
    preferred_id: Mutex<Option<String>>,
}

impl Default for WindowsDesktopMicManager {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsDesktopMicManager {
    pub fn new() -> Self {
        Self {
            preferred_id: Mutex::new(None),
        }
    }
}

impl DesktopMicManager for WindowsDesktopMicManager {
    fn list_microphones(&self) -> Result<Vec<AudioDeviceInfo>, PlatformError> {
        let _com = ComGuard::init();
        let enumerator = create_enumerator()?;
        let default_id = unsafe { enumerator.GetDefaultAudioEndpoint(eCapture, eConsole) }
            .ok()
            .and_then(|d| device_id_string(&d).ok());

        let collection = unsafe { enumerator.EnumAudioEndpoints(eCapture, DEVICE_STATE_ACTIVE) }
            .map_err(|e| PlatformError::Backend(format!("EnumAudioEndpoints(eCapture): {e}")))?;
        let count = unsafe { collection.GetCount() }
            .map_err(|e| PlatformError::Backend(format!("GetCount(eCapture): {e}")))?;

        let mut mics = Vec::with_capacity(count as usize);
        for idx in 0..count {
            let Ok(dev) = (unsafe { collection.Item(idx) }) else {
                continue;
            };
            let Ok(id) = device_id_string(&dev) else {
                continue;
            };
            let name = unsafe { dev.OpenPropertyStore(STGM_READ) }
                .ok()
                .and_then(|st| {
                    read_property_string(&st, &PKEY_DEVICE_FRIENDLY_NAME)
                        .or_else(|_| read_property_string(&st, &PKEY_DEVICE_DESC))
                        .ok()
                })
                .unwrap_or_else(|| id.clone());
            if super::microphone::is_loopback_microphone_name(&name) {
                continue;
            }
            mics.push(AudioDeviceInfo {
                is_default: default_id.as_deref() == Some(id.as_str()),
                is_loopback: false,
                id,
                name,
                sample_rate: SAMPLE_RATE,
                channels: 1,
            });
        }
        Ok(mics)
    }

    fn default_microphone(&self) -> Result<AudioDeviceInfo, PlatformError> {
        let mics = self.list_microphones()?;
        if let Ok(pref) = self.preferred_id.lock() {
            if let Some(ref wanted) = *pref {
                if let Some(found) = mics.iter().find(|m| m.id == *wanted || m.name == *wanted) {
                    return Ok(found.clone());
                }
            }
        }
        mics.into_iter()
            .find(|m| m.is_default)
            .ok_or_else(|| PlatformError::DeviceNotFound("no active Windows microphone".into()))
    }

    fn set_default_microphone(&self, device_id: &str) -> Result<(), PlatformError> {
        let mics = self.list_microphones()?;
        let found = mics
            .iter()
            .find(|m| m.id == device_id || m.name == device_id)
            .ok_or_else(|| PlatformError::DeviceNotFound(device_id.to_string()))?;
        if let Ok(mut pref) = self.preferred_id.lock() {
            *pref = Some(found.id.clone());
        }
        Ok(())
    }
}

/// Windows workstation lock observer via `OpenInputDesktop` + `UOI_NAME`.
pub struct WindowsSessionLockObserver;

impl Default for WindowsSessionLockObserver {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsSessionLockObserver {
    pub fn new() -> Self {
        Self
    }
}

impl SessionLockObserver for WindowsSessionLockObserver {
    fn is_screen_locked(&self) -> Result<bool, PlatformError> {
        // SAFETY: Opening current input desktop with read access; failure (e.g. Winlogon desktop)
        // indicates the workstation is locked or at a secure desktop prompt.
        let desk = match unsafe {
            OpenInputDesktop(
                DESKTOP_CONTROL_FLAGS(0),
                false,
                DESKTOP_ACCESS_FLAGS(DESKTOP_READOBJECTS.0 | DESKTOP_SWITCHDESKTOP.0),
            )
        } {
            Ok(d) => d,
            Err(_) => return Ok(true),
        };

        let mut name_buf = [0u16; 128];
        let mut needed = 0u32;
        let ok = unsafe {
            GetUserObjectInformationW(
                HANDLE(desk.0),
                UOI_NAME,
                Some(name_buf.as_mut_ptr().cast::<c_void>()),
                (name_buf.len() * std::mem::size_of::<u16>()) as u32,
                Some(&mut needed),
            )
        }
        .is_ok();
        unsafe {
            let _ = CloseDesktop(desk);
        }
        if !ok {
            return Ok(true);
        }
        let nul = name_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(name_buf.len());
        let desk_name = String::from_utf16_lossy(&name_buf[..nul]);
        Ok(!desk_name.eq_ignore_ascii_case("Default"))
    }
}

const WIN_RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const WIN_RUN_VALUE: &str = "GamePods";

struct RegKeyGuard(HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` was opened by `RegOpenKeyExW` and is closed once on drop.
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

/// Windows HKCU Run registry Start-at-Login manager.
pub struct WindowsStartupManager;

impl Default for WindowsStartupManager {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsStartupManager {
    pub fn new() -> Self {
        Self
    }
}

impl StartupManager for WindowsStartupManager {
    fn is_start_at_login(&self) -> Result<bool, PlatformError> {
        let subkey = to_wide_nul(WIN_RUN_SUBKEY);
        let value = to_wide_nul(WIN_RUN_VALUE);
        let mut hkey = HKEY::default();
        let open_res = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey.as_ptr()),
                None,
                KEY_READ,
                &mut hkey,
            )
        };
        if open_res != ERROR_SUCCESS {
            return Ok(false);
        }
        let mut size = 0u32;
        let query_res = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(value.as_ptr()),
                None,
                None,
                None,
                Some(&mut size),
            )
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        Ok(query_res == ERROR_SUCCESS && size > 0)
    }

    fn set_start_at_login(
        &self,
        enabled: bool,
        executable_path: Option<&str>,
    ) -> Result<(), PlatformError> {
        let wide_cmd = if enabled {
            let exe = match executable_path {
                Some(p) => p.to_string(),
                None => std::env::current_exe()
                    .map_err(|e| PlatformError::Backend(format!("current_exe failed: {e}")))?
                    .to_string_lossy()
                    .into_owned(),
            };
            let is_tray_bin = std::path::Path::new(&exe)
                .file_stem()
                .and_then(|s| s.to_str())
                .is_some_and(|stem| stem.eq_ignore_ascii_case("gamepods-tray"));
            let cmd = if is_tray_bin {
                format!("\"{exe}\" --hidden")
            } else {
                format!("\"{exe}\" run --tray --start-hidden")
            };
            Some(to_wide_nul(&cmd))
        } else {
            None
        };

        let subkey = to_wide_nul(WIN_RUN_SUBKEY);
        let value = to_wide_nul(WIN_RUN_VALUE);
        let mut hkey = HKEY::default();
        let open_res = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey.as_ptr()),
                None,
                KEY_WRITE,
                &mut hkey,
            )
        };
        if open_res != ERROR_SUCCESS {
            return Err(PlatformError::Backend(format!(
                "RegOpenKeyExW(HKCU\\...\\Run) failed: {open_res:?}"
            )));
        }
        let key = RegKeyGuard(hkey);

        if let Some(wide) = wide_cmd {
            // SAFETY: Valid UTF-16 slice viewed as raw LE bytes for `REG_SZ`.
            let bytes = unsafe {
                slice::from_raw_parts(
                    wide.as_ptr().cast::<u8>(),
                    wide.len() * std::mem::size_of::<u16>(),
                )
            };
            let st =
                unsafe { RegSetValueExW(key.0, PCWSTR(value.as_ptr()), None, REG_SZ, Some(bytes)) };
            if st == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(PlatformError::Backend(format!(
                    "RegSetValueExW failed: {st:?}"
                )))
            }
        } else {
            let st = unsafe { RegDeleteValueW(key.0, PCWSTR(value.as_ptr())) };
            // Treat missing value as already disabled.
            if st == ERROR_SUCCESS || st.0 == 2 {
                Ok(())
            } else {
                Err(PlatformError::Backend(format!(
                    "RegDeleteValueW failed: {st:?}"
                )))
            }
        }
    }
}

/// Strictly transparent 1:1 Windows `SendInput` / `GetAsyncKeyState` [`InputDispatcher`].
pub struct WindowsInputDispatcher;

impl Default for WindowsInputDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsInputDispatcher {
    pub fn new() -> Self {
        Self
    }

    fn win_vk(key: KeyCode) -> VIRTUAL_KEY {
        match key {
            KeyCode::A => VIRTUAL_KEY(b'A' as u16),
            KeyCode::B => VIRTUAL_KEY(b'B' as u16),
            KeyCode::C => VIRTUAL_KEY(b'C' as u16),
            KeyCode::D => VIRTUAL_KEY(b'D' as u16),
            KeyCode::E => VIRTUAL_KEY(b'E' as u16),
            KeyCode::F => VIRTUAL_KEY(b'F' as u16),
            KeyCode::G => VIRTUAL_KEY(b'G' as u16),
            KeyCode::H => VIRTUAL_KEY(b'H' as u16),
            KeyCode::I => VIRTUAL_KEY(b'I' as u16),
            KeyCode::J => VIRTUAL_KEY(b'J' as u16),
            KeyCode::K => VIRTUAL_KEY(b'K' as u16),
            KeyCode::L => VIRTUAL_KEY(b'L' as u16),
            KeyCode::M => VIRTUAL_KEY(b'M' as u16),
            KeyCode::N => VIRTUAL_KEY(b'N' as u16),
            KeyCode::O => VIRTUAL_KEY(b'O' as u16),
            KeyCode::P => VIRTUAL_KEY(b'P' as u16),
            KeyCode::Q => VIRTUAL_KEY(b'Q' as u16),
            KeyCode::R => VIRTUAL_KEY(b'R' as u16),
            KeyCode::S => VIRTUAL_KEY(b'S' as u16),
            KeyCode::T => VIRTUAL_KEY(b'T' as u16),
            KeyCode::U => VIRTUAL_KEY(b'U' as u16),
            KeyCode::V => VIRTUAL_KEY(b'V' as u16),
            KeyCode::W => VIRTUAL_KEY(b'W' as u16),
            KeyCode::X => VIRTUAL_KEY(b'X' as u16),
            KeyCode::Y => VIRTUAL_KEY(b'Y' as u16),
            KeyCode::Z => VIRTUAL_KEY(b'Z' as u16),
            KeyCode::Digit0 => VIRTUAL_KEY(b'0' as u16),
            KeyCode::Digit1 => VIRTUAL_KEY(b'1' as u16),
            KeyCode::Digit2 => VIRTUAL_KEY(b'2' as u16),
            KeyCode::Digit3 => VIRTUAL_KEY(b'3' as u16),
            KeyCode::Digit4 => VIRTUAL_KEY(b'4' as u16),
            KeyCode::Digit5 => VIRTUAL_KEY(b'5' as u16),
            KeyCode::Digit6 => VIRTUAL_KEY(b'6' as u16),
            KeyCode::Digit7 => VIRTUAL_KEY(b'7' as u16),
            KeyCode::Digit8 => VIRTUAL_KEY(b'8' as u16),
            KeyCode::Digit9 => VIRTUAL_KEY(b'9' as u16),
            KeyCode::F1 => VK_F1,
            KeyCode::F2 => VK_F2,
            KeyCode::F3 => VK_F3,
            KeyCode::F4 => VK_F4,
            KeyCode::F5 => VK_F5,
            KeyCode::F6 => VK_F6,
            KeyCode::F7 => VK_F7,
            KeyCode::F8 => VK_F8,
            KeyCode::F9 => VK_F9,
            KeyCode::F10 => VK_F10,
            KeyCode::F11 => VK_F11,
            KeyCode::F12 => VK_F12,
            KeyCode::Space => VK_SPACE,
            KeyCode::Tab => VK_TAB,
            KeyCode::Enter => VK_RETURN,
            KeyCode::Escape => VK_ESCAPE,
            KeyCode::LeftShift => VK_LSHIFT,
            KeyCode::LeftCtrl => VK_LCONTROL,
            KeyCode::LeftAlt => VK_LMENU,
            KeyCode::MediaPlayPause => VK_MEDIA_PLAY_PAUSE,
            KeyCode::MediaNextTrack => VK_MEDIA_NEXT_TRACK,
            KeyCode::MediaPrevTrack => VK_MEDIA_PREV_TRACK,
            KeyCode::VolumeMute => VK_VOLUME_MUTE,
        }
    }

    fn send_vk(vk: VIRTUAL_KEY, key_up: bool) -> Result<(), PlatformError> {
        let input = [INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: 0,
                    dwFlags: if key_up {
                        KEYEVENTF_KEYUP
                    } else {
                        Default::default()
                    },
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }];
        // SAFETY: Standard Win32 `SendInput` single keyboard event.
        let sent = unsafe { SendInput(&input, std::mem::size_of::<INPUT>() as i32) };
        if sent == 1 {
            Ok(())
        } else {
            Err(PlatformError::Backend(
                "SendInput did not deliver keyboard event".into(),
            ))
        }
    }
}

impl InputDispatcher for WindowsInputDispatcher {
    fn key_down(&self, key: KeyCode) -> Result<(), PlatformError> {
        Self::send_vk(Self::win_vk(key), false)
    }

    fn key_up(&self, key: KeyCode) -> Result<(), PlatformError> {
        Self::send_vk(Self::win_vk(key), true)
    }

    fn is_right_mouse_down(&self) -> Result<bool, PlatformError> {
        // SAFETY: Standard Win32 `GetAsyncKeyState` checking high-order bit of `VK_RBUTTON`.
        Ok(unsafe { GetAsyncKeyState(i32::from(VK_RBUTTON.0)) } < 0)
    }
}

fn process_exe_basename(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    // SAFETY: Limited read-only process handle query for executable path, always closed via `CloseHandle`.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let mut buf = [0u16; 512];
    let mut len = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    }
    .is_ok();
    unsafe {
        let _ = CloseHandle(handle);
    }
    if !ok || len == 0 {
        return None;
    }
    let full = String::from_utf16_lossy(&buf[..len as usize]);
    full.rsplit(['\\', '/']).next().map(str::to_owned)
}

/// Windows WASAPI per-session Game ↔ Voice Chat volume controller (`IAudioSessionManager2`).
pub struct WindowsChatMixController {
    balance_bits: AtomicU32,
}

impl Default for WindowsChatMixController {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsChatMixController {
    pub fn new() -> Self {
        Self {
            balance_bits: AtomicU32::new(0.0f32.to_bits()),
        }
    }
}

impl ChatMixController for WindowsChatMixController {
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
        let _com = ComGuard::init();
        let enumerator = create_enumerator()?;
        let device = resolve_render_device(&enumerator, None)?;

        // SAFETY: Activating WASAPI `IAudioSessionManager2` on default render endpoint.
        let mgr: IAudioSessionManager2 = unsafe { device.Activate(CLSCTX_ALL, None) }
            .map_err(|e| PlatformError::Backend(format!("IAudioSessionManager2 activate: {e}")))?;
        let sessions: IAudioSessionEnumerator = unsafe { mgr.GetSessionEnumerator() }
            .map_err(|e| PlatformError::Backend(format!("GetSessionEnumerator: {e}")))?;
        let count = unsafe { sessions.GetCount() }.map_err(|e| {
            PlatformError::Backend(format!("IAudioSessionEnumerator::GetCount: {e}"))
        })?;

        let my_pid = std::process::id();
        let mut voice_updated = 0usize;
        let mut game_updated = 0usize;

        for i in 0..count {
            let Ok(ctrl) = (unsafe { sessions.GetSession(i) }) else {
                continue;
            };
            let Ok(ctrl2) = ctrl.cast::<IAudioSessionControl2>() else {
                continue;
            };
            let Ok(vol) = ctrl.cast::<ISimpleAudioVolume>() else {
                continue;
            };
            let Ok(pid) = (unsafe { ctrl2.GetProcessId() }) else {
                continue;
            };
            if pid == 0 || pid == my_pid {
                continue;
            }
            let Some(exe) = process_exe_basename(pid) else {
                continue;
            };
            let is_voice = is_voice_chat_app(&exe, voice_apps);
            let target = if is_voice { chat_gain } else { game_gain };
            if unsafe { vol.SetMasterVolume(target, ptr::null()) }.is_ok() {
                if is_voice {
                    voice_updated += 1;
                } else {
                    game_updated += 1;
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

/// Lists applications currently producing audio (or holding non-default WASAPI volume/mute) on the
/// default Windows playback endpoint via `IAudioSessionManager2`.
#[must_use]
pub fn list_windows_audio_apps() -> Vec<crate::app_mixer::AudioAppSession> {
    let _com = ComGuard::init();
    let Ok(enumerator) = create_enumerator() else {
        return Vec::new();
    };
    let Ok(device) = resolve_render_device(&enumerator, None) else {
        return Vec::new();
    };
    // SAFETY: Standard WASAPI `IAudioSessionManager2` activation on the default render endpoint.
    let Ok(mgr) = (unsafe { device.Activate::<IAudioSessionManager2>(CLSCTX_ALL, None) }) else {
        return Vec::new();
    };
    let Ok(sessions) = (unsafe { mgr.GetSessionEnumerator() }) else {
        return Vec::new();
    };
    let Ok(count) = (unsafe { sessions.GetCount() }) else {
        return Vec::new();
    };
    let my_pid = std::process::id();
    let mut grouped: BTreeMap<String, crate::app_mixer::AudioAppSession> = BTreeMap::new();

    for i in 0..count {
        let Ok(ctrl) = (unsafe { sessions.GetSession(i) }) else {
            continue;
        };
        let state = unsafe { ctrl.GetState() }.ok();
        let is_playing = state == Some(AudioSessionStateActive);
        let Ok(ctrl2) = ctrl.cast::<IAudioSessionControl2>() else {
            continue;
        };
        let Ok(vol_iface) = ctrl.cast::<ISimpleAudioVolume>() else {
            continue;
        };
        let Ok(pid) = (unsafe { ctrl2.GetProcessId() }) else {
            continue;
        };
        if pid == 0 || pid == my_pid {
            continue;
        }
        let Some(exe) = process_exe_basename(pid) else {
            continue;
        };
        let volume = unsafe { vol_iface.GetMasterVolume() }
            .unwrap_or(1.0)
            .clamp(0.0, 1.0);
        let muted = unsafe { vol_iface.GetMute() }
            .map(|b| b.as_bool())
            .unwrap_or(false);
        if !is_playing && !muted && volume >= 0.999 {
            continue;
        }
        let Some((app_id, display_name, process_name)) =
            crate::app_mixer::normalize_app_identity(None, None, &exe)
        else {
            continue;
        };
        let entry =
            grouped
                .entry(app_id.clone())
                .or_insert_with(|| crate::app_mixer::AudioAppSession {
                    app_id,
                    display_name,
                    process_name,
                    pids: Vec::new(),
                    volume,
                    muted,
                    is_playing: false,
                });
        if !entry.pids.contains(&pid) {
            entry.pids.push(pid);
        }
        if is_playing {
            entry.is_playing = true;
            entry.volume = volume;
            entry.muted = muted;
        }
    }

    let mut out: Vec<crate::app_mixer::AudioAppSession> = grouped.into_values().collect();
    out.sort_by(|a, b| {
        b.is_playing.cmp(&a.is_playing).then_with(|| {
            a.display_name
                .to_ascii_lowercase()
                .cmp(&b.display_name.to_ascii_lowercase())
        })
    });
    out
}

/// Applies per-app volume (`0.0..=1.0`) and mute to all matching WASAPI audio sessions on Windows.
pub fn set_windows_app_audio(app_id: &str, volume: f32, muted: bool) -> Result<(), PlatformError> {
    let target_id = app_id.trim().to_ascii_lowercase();
    if target_id.is_empty() {
        return Err(PlatformError::Backend("app_id is required".into()));
    }
    let clamped = if volume.is_finite() {
        volume.clamp(0.0, 1.0)
    } else {
        1.0
    };
    let _com = ComGuard::init();
    let enumerator = create_enumerator()?;
    let device = resolve_render_device(&enumerator, None)?;
    let mgr: IAudioSessionManager2 = unsafe { device.Activate(CLSCTX_ALL, None) }
        .map_err(|e| PlatformError::Backend(format!("IAudioSessionManager2 activate: {e}")))?;
    let sessions: IAudioSessionEnumerator = unsafe { mgr.GetSessionEnumerator() }
        .map_err(|e| PlatformError::Backend(format!("GetSessionEnumerator: {e}")))?;
    let count = unsafe { sessions.GetCount() }
        .map_err(|e| PlatformError::Backend(format!("IAudioSessionEnumerator::GetCount: {e}")))?;
    let my_pid = std::process::id();

    for i in 0..count {
        let Ok(ctrl) = (unsafe { sessions.GetSession(i) }) else {
            continue;
        };
        let Ok(ctrl2) = ctrl.cast::<IAudioSessionControl2>() else {
            continue;
        };
        let Ok(vol_iface) = ctrl.cast::<ISimpleAudioVolume>() else {
            continue;
        };
        let Ok(pid) = (unsafe { ctrl2.GetProcessId() }) else {
            continue;
        };
        if pid == 0 || pid == my_pid {
            continue;
        }
        let Some(exe) = process_exe_basename(pid) else {
            continue;
        };
        let Some((norm_id, _, _)) = crate::app_mixer::normalize_app_identity(None, None, &exe)
        else {
            continue;
        };
        if norm_id == target_id {
            let _ = unsafe { vol_iface.SetMasterVolume(clamped, ptr::null()) };
            let _ = unsafe { vol_iface.SetMute(muted, ptr::null()) };
        }
    }
    Ok(())
}

/// Windows OS idle input observer via `GetLastInputInfo` + `GetTickCount`.
pub struct WindowsIdleInputObserver;

impl Default for WindowsIdleInputObserver {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsIdleInputObserver {
    pub fn new() -> Self {
        Self
    }
}

impl IdleInputObserver for WindowsIdleInputObserver {
    fn seconds_since_last_input(&self) -> Result<u64, PlatformError> {
        let mut lii = LASTINPUTINFO {
            cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        // SAFETY: Standard Win32 `GetLastInputInfo` with exact `cbSize`.
        let ok = unsafe { GetLastInputInfo(&mut lii) }.as_bool();
        if !ok {
            return Err(PlatformError::Backend("GetLastInputInfo failed".into()));
        }
        let now_ms = unsafe { GetTickCount() };
        let elapsed_ms = now_ms.wrapping_sub(lii.dwTime);
        Ok(u64::from(elapsed_ms / 1_000))
    }
}

/// Non-blocking Windows native Toast notification dispatcher passing text strictly via
/// environment variables (zero command or XML injection).
pub struct WindowsNativeNotifier;

impl Default for WindowsNativeNotifier {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsNativeNotifier {
    pub fn new() -> Self {
        Self
    }

    fn powershell_path() -> PathBuf {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        PathBuf::from(root)
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe")
    }
}

impl NativeNotifier for WindowsNativeNotifier {
    fn notify(&self, title: &str, body: &str) -> Result<(), PlatformError> {
        // Static script reads title/body strictly from environment variables and XML-escapes them.
        const TOAST_SCRIPT: &str = r#"[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null;
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] > $null;
$t = [System.Security.SecurityElement]::Escape($env:GAMEPODS_NOTIFY_TITLE);
$b = [System.Security.SecurityElement]::Escape($env:GAMEPODS_NOTIFY_BODY);
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument;
$xml.LoadXml("<toast><visual><binding template='ToastText02'><text id='1'>$t</text><text id='2'>$b</text></binding></visual></toast>");
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml);
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('GamePods').Show($toast);"#;

        let ps = Self::powershell_path();
        let _child = Command::new(ps)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                TOAST_SCRIPT,
            ])
            .env("GAMEPODS_NOTIFY_TITLE", title)
            .env("GAMEPODS_NOTIFY_BODY", body)
            .spawn()
            .map_err(|e| PlatformError::Backend(format!("Windows toast spawn failed: {e}")))?;
        Ok(())
    }
}

/// Windows reversible WinUSB Bluetooth adapter setup & rollback inspector.
pub struct WindowsDriverSetupHelper;

impl Default for WindowsDriverSetupHelper {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsDriverSetupHelper {
    pub fn new() -> Self {
        Self
    }

    fn detect_known_adapter_winusb() -> (bool, Option<String>) {
        let winusb_svc = reg_key_exists(
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\WinUSB",
        );
        let barrot_present = reg_key_exists(
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Enum\USB\VID_33FA&PID_0012",
        );
        let ugreen_present = reg_key_exists(
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Enum\USB\VID_2B89&PID_8761",
        );
        if winusb_svc && barrot_present {
            (true, Some("WinUSB (Barrot 33FA:0012)".into()))
        } else if winusb_svc && ugreen_present {
            (true, Some("WinUSB (UGREEN 2B89:8761)".into()))
        } else if winusb_svc {
            (false, Some("WinUSB service installed (bind dongle)".into()))
        } else {
            (false, Some("Standard Windows Bluetooth (BTHUSB)".into()))
        }
    }
}

/// `PKEY_DeviceInterface_FriendlyName`: the driver's own name for an endpoint ("Steam Streaming Speakers"),
/// which renaming the endpoint does not change.
const PKEY_DEVICE_INTERFACE_FRIENDLY_NAME: PROPERTYKEY = PROPERTYKEY {
    fmtid: windows::core::GUID::from_u128(0x026e516e_b814_414b_83cd_856d6fef4822),
    pid: 2,
};

/// An active render endpoint with its ID, its current name and its driver's interface name.
pub struct RenderEndpoint {
    pub id: String,
    pub name: String,
    pub interface_name: String,
}

/// Lists active render endpoints with their interface names, for finding and restoring virtual speakers.
pub fn active_render_endpoints() -> Result<Vec<RenderEndpoint>, PlatformError> {
    let _com = ComGuard::init();
    let enumerator = create_enumerator()?;
    // SAFETY: Enumerating active render endpoints; each item and property store is released on drop.
    let collection = unsafe { enumerator.EnumAudioEndpoints(eRender, DEVICE_STATE_ACTIVE) }
        .map_err(|e| PlatformError::Backend(format!("EnumAudioEndpoints failed: {e}")))?;
    let count = unsafe { collection.GetCount() }
        .map_err(|e| PlatformError::Backend(format!("IMMDeviceCollection::GetCount: {e}")))?;
    let mut endpoints = Vec::new();
    for idx in 0..count {
        let Ok(dev) = (unsafe { collection.Item(idx) }) else {
            continue;
        };
        let Ok(id) = device_id_string(&dev) else {
            continue;
        };
        let Ok(store) = (unsafe { dev.OpenPropertyStore(STGM_READ) }) else {
            continue;
        };
        let read = |key| read_property_string(&store, key).unwrap_or_default();
        endpoints.push(RenderEndpoint {
            name: read(&PKEY_DEVICE_DESC),
            interface_name: read(&PKEY_DEVICE_INTERFACE_FRIENDLY_NAME),
            id,
        });
    }
    Ok(endpoints)
}

/// Virtual render endpoints GamePods can capture from without the audio also playing through the PC's own
/// speakers. Steam's is the one the installer requires; the others are accepted when someone already uses them.
const VIRTUAL_OUTPUT_MARKERS: [&str; 3] = [
    "Steam Streaming Speakers",
    "VB-Audio Virtual Cable",
    "VB-Audio VoiceMeeter",
];

/// Finds the active virtual speaker endpoint (e.g. Steam Streaming Speakers) and renames its Windows
/// endpoint label (`PKEY_Device_DeviceDesc`) to `new_name` (for example `"GamePods Max 2"` or
/// `"GamePods Pro 3"`), returning the full Windows display label `"<name> (<interface>)"`.
pub fn rename_virtual_output(new_name: &str) -> Result<Option<String>, PlatformError> {
    let trimmed = new_name.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let endpoints = active_render_endpoints()?;
    let Some(ep) = endpoints.into_iter().find(|e| {
        let iface = e.interface_name.to_ascii_lowercase();
        VIRTUAL_OUTPUT_MARKERS
            .iter()
            .any(|marker| iface.contains(&marker.to_ascii_lowercase()))
    }) else {
        return Ok(None);
    };
    if ep.name != trimmed {
        WindowsEndpointRenamer::new().rename_endpoint(Some(&ep.id), trimmed)?;
    }
    Ok(Some(format!("{trimmed} ({})", ep.interface_name)))
}

/// Default Windows endpoint description restored on the Pico 2 W USBPods audio output
/// whenever no AirPods/Beats headset is connected.
pub const PICO_OUTPUT_DEFAULT_NAME: &str = "Headphones";

/// Finds the active Raspberry Pi Pico 2 W (`USBPods` / `USBPods Lite`) render endpoint and
/// renames its Windows endpoint label (`PKEY_Device_DeviceDesc`) to `new_name` when `Some(...)`
/// (for example `"GamePods Pro 3"` or `"GamePods Max 2"`), or reverts it to
/// [`PICO_OUTPUT_DEFAULT_NAME`] (`"Headphones"`) when `None`.
///
/// Returns the resulting Windows display label `"<name> (<interface>)"`, or `None` if no
/// USBPods audio endpoint is currently active.
pub fn rename_pico_output(new_name: Option<&str>) -> Result<Option<String>, PlatformError> {
    let target = new_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(PICO_OUTPUT_DEFAULT_NAME);
    let endpoints = active_render_endpoints()?;
    let Some(ep) = endpoints.into_iter().find(|e| {
        let lower = e.interface_name.to_ascii_lowercase();
        lower.contains("usbpods") || lower.contains("airpods dongle")
    }) else {
        return Ok(None);
    };
    if ep.name != target {
        WindowsEndpointRenamer::new().rename_endpoint(Some(&ep.id), target)?;
    }
    Ok(Some(format!("{target} ({})", ep.interface_name)))
}

#[cfg(test)]
mod pico_endpoint_tests {
    use super::*;

    /// Live-hardware smoke test: renames an attached Windows `USBPods` endpoint to
    /// `"GamePods Pro 3"` and immediately reverts it back to `"Headphones"`.
    #[test]
    #[ignore]
    fn live_rename_and_revert_pico_output() {
        let renamed = rename_pico_output(Some("GamePods Pro 3"))
            .expect("rename_pico_output(Some) failed")
            .expect("no active USBPods render endpoint found");
        assert!(
            renamed.starts_with("GamePods Pro 3 (")
                && renamed.to_ascii_lowercase().contains("usbpods"),
            "unexpected renamed label: {renamed}"
        );
        let after_rename = active_render_endpoints()
            .unwrap()
            .into_iter()
            .find(|e| e.interface_name.to_ascii_lowercase().contains("usbpods"))
            .expect("endpoint disappeared after rename");
        assert_eq!(after_rename.name, "GamePods Pro 3");

        let reverted = rename_pico_output(None)
            .expect("rename_pico_output(None) failed")
            .expect("no active USBPods render endpoint found on revert");
        assert!(
            reverted.starts_with("Headphones (")
                && reverted.to_ascii_lowercase().contains("usbpods"),
            "unexpected reverted label: {reverted}"
        );
        let after_revert = active_render_endpoints()
            .unwrap()
            .into_iter()
            .find(|e| e.interface_name.to_ascii_lowercase().contains("usbpods"))
            .expect("endpoint disappeared after revert");
        assert_eq!(after_revert.name, PICO_OUTPUT_DEFAULT_NAME);
        println!("VERIFIED LIVE RENAME: {renamed} -> {reverted}");
    }
}

/// Returns the current display name (`"<desc> (<interface>)"`) of the active virtual speaker, if any.
#[must_use]
pub fn current_virtual_output_display() -> Option<String> {
    let endpoints = active_render_endpoints().ok()?;
    endpoints.into_iter().find_map(|e| {
        let iface = e.interface_name.to_ascii_lowercase();
        VIRTUAL_OUTPUT_MARKERS
            .iter()
            .any(|marker| iface.contains(&marker.to_ascii_lowercase()))
            .then(|| {
                if e.name.trim().is_empty() {
                    e.interface_name
                } else {
                    format!("{} ({})", e.name, e.interface_name)
                }
            })
    })
}

impl WindowsDriverSetupHelper {
    fn steam_installed() -> bool {
        reg_key_exists(HKEY_CURRENT_USER, r"Software\Valve\Steam")
            || reg_key_exists(HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam")
            || reg_key_exists(HKEY_LOCAL_MACHINE, r"SOFTWARE\Valve\Steam")
    }

    fn find_virtual_output() -> Option<String> {
        active_render_endpoints().ok()?.into_iter().find_map(|e| {
            let iface = e.interface_name.to_ascii_lowercase();
            VIRTUAL_OUTPUT_MARKERS
                .iter()
                .any(|marker| iface.contains(&marker.to_ascii_lowercase()))
                .then(|| e.interface_name.clone())
        })
    }

    fn virtual_output_hint(steam: bool, output: Option<&str>) -> String {
        match (steam, output) {
            (_, Some(_)) => String::new(),
            (false, None) => "Install Steam (store.steampowered.com). GamePods plays games into Steam's virtual \
                              Streaming Speakers so the sound goes to your AirPods and not the PC's speakers."
                .into(),
            (true, None) => "Steam is installed but its Streaming Speakers are missing. In Steam, open Settings > \
                             Remote Play and turn it on once, which installs them, then restart GamePods."
                .into(),
        }
    }
}

impl DriverSetupHelper for WindowsDriverSetupHelper {
    fn inspect_driver_setup(&self) -> Result<DriverSetupStatus, PlatformError> {
        let (winusb_bound, driver_name) = Self::detect_known_adapter_winusb();
        let steam = Self::steam_installed();
        let virtual_output = Self::find_virtual_output();
        let virtual_output_hint = Self::virtual_output_hint(steam, virtual_output.as_deref());
        Ok(DriverSetupStatus {
            steam_installed: Some(steam),
            virtual_output,
            virtual_output_hint,
            platform: "windows".into(),
            winusb_bound,
            driver_name,
            install_hint: if winusb_bound {
                String::new()
            } else {
                "Plug in your USB Bluetooth adapter, then run the GamePods installer again (Repair) to set it up. \
                 Use a dedicated dongle, never the PC's built-in Bluetooth."
                    .into()
            },
            rollback_hint: "Uninstalling GamePods gives the adapter back to Windows Bluetooth."
                .into(),
            udev_rule: None,
        })
    }
}
