//! System-audio EQ and spatial processing for headphones the operating system connected itself.
//!
//! Without a dedicated GamePods adapter the OS owns the AirPods and carries their audio. To still
//! apply GamePods' EQ and spatial audio, the desktop audio is captured (a muting Core Audio tap on
//! macOS, the virtual output's loopback on Windows), run through [`ParametricEq`] and
//! [`BinauralSpatializer`], and played to the headphones' OS output device.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{SampleFormat, SampleRate};

use crate::app_mixer::{AppMixSmoother, AppMixerControl};
use crate::chime::{generate_ping_chime, ChimeMixer, OrbitingSpatialTestSession, PingBudTarget};
use crate::eq::{EqControl, ParametricEq};
use crate::platform::{AudioCaptureSource, PlatformError};
use crate::ring::{
    AudioConsumer, AudioProducer, AudioRingBuffer, CHANNELS, FRAME_SAMPLES, SAMPLE_RATE,
};
use crate::sidetone::{SidetoneAndDuckProcessor, SidetoneControl};
use crate::spatial::{BinauralSpatializer, SpatialControl};

/// Capture-to-playback buffer for wireless OS Bluetooth outputs.
const RING_MS_WIRELESS: usize = 80;
/// Frames held back before playback starts on wireless OS Bluetooth outputs.
const PREROLL_MS_WIRELESS: usize = 20;
/// Tighter capture-to-playback buffer for wired USB-C audio outputs (e.g. AirPods Max 2 USB Audio).
const RING_MS_USB: usize = 48;
/// Lower preroll for wired USB-C audio outputs so wired latency stays crisp.
const PREROLL_MS_USB: usize = 10;
/// Maximum stereo frames processed per chunk inside real-time `cpal` output callbacks.
const MAX_CALLBACK_CHUNK_FRAMES: usize = 1024;
/// Fixed pre-allocated interleaved stereo sample count (`L, R`) per real-time callback chunk.
const MAX_CALLBACK_CHUNK_SAMPLES: usize = MAX_CALLBACK_CHUNK_FRAMES * CHANNELS;

/// Live DSP control handles shared between the daemon and [`SystemDsp`].
#[derive(Clone)]
pub struct SystemDspControls {
    pub eq: EqControl,
    pub spatial: SpatialControl,
    pub balance: Arc<AtomicU32>,
    pub sidetone: SidetoneControl,
    pub chime_mixer: Arc<Mutex<ChimeMixer>>,
    pub orbit_session: Arc<Mutex<Option<OrbitingSpatialTestSession>>>,
    pub mic_consumer: Arc<Mutex<Option<AudioConsumer>>>,
    pub app_mixer: AppMixerControl,
    pub is_usb_audio: bool,
}

impl SystemDspControls {
    /// Minimal controls carrying EQ and spatial audio (defaults for balance/sidetone/chimes).
    pub fn basic(eq: EqControl, spatial: SpatialControl) -> Self {
        Self {
            eq,
            spatial,
            balance: Arc::new(AtomicU32::new(0.0f32.to_bits())),
            sidetone: SidetoneControl::new(),
            chime_mixer: Arc::new(Mutex::new(ChimeMixer::new())),
            orbit_session: Arc::new(Mutex::new(None)),
            mic_consumer: Arc::new(Mutex::new(None)),
            app_mixer: AppMixerControl::new(),
            is_usb_audio: false,
        }
    }
}

struct LiveAppChannel {
    consumer: AudioConsumer,
    gain_bits: Arc<AtomicU32>,
    smoother: AppMixSmoother,
    eq: ParametricEq,
    primed: bool,
}

/// What the processor is running, for status reporting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemDspInfo {
    pub capture_device: String,
    pub output_device: String,
}

/// A running capture → EQ/spatial/balance/sidetone/chimes → output chain. Dropping it stops the
/// chain and, on macOS, removes the tap so audio returns to its normal route.
pub struct SystemDsp {
    stop_tx: Option<mpsc::Sender<()>>,
    worker: Option<JoinHandle<()>>,
    running: Arc<AtomicBool>,
    info: SystemDspInfo,
}

impl SystemDsp {
    /// Starts the chain with EQ and spatial controls (`None` capture = platform loopback mix,
    /// `None` output = default playback device).
    pub fn start(
        capture: Box<dyn AudioCaptureSource>,
        capture_device: Option<String>,
        output_device: Option<String>,
        eq: EqControl,
        spatial: SpatialControl,
    ) -> Result<Self, PlatformError> {
        Self::start_with_controls(
            capture,
            capture_device,
            output_device,
            SystemDspControls::basic(eq, spatial),
        )
    }

    /// Starts the full DSP chain (EQ, Spatial, L/R Balance, Sidetone/Voice Ducking/Bedtime Fade,
    /// Ping My Bud chime, and Orbit 360° spatial test).
    pub fn start_with_controls(
        mut capture: Box<dyn AudioCaptureSource>,
        capture_device: Option<String>,
        output_device: Option<String>,
        controls: SystemDspControls,
    ) -> Result<Self, PlatformError> {
        let running = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = mpsc::channel::<Result<SystemDspInfo, PlatformError>>();
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let worker_running = Arc::clone(&running);

        let worker = thread::Builder::new()
            .name("gamepods-system-dsp".into())
            .spawn(move || {
                let fail = |error: PlatformError| {
                    let _ = ready_tx.send(Err(error));
                };
                let host = cpal::default_host();
                let device = match pick_output(&host, output_device.as_deref()) {
                    Ok(device) => device,
                    Err(error) => return fail(error),
                };
                let output_name = device
                    .description()
                    .ok()
                    .map(|d| d.name().to_string())
                    .or(output_device)
                    .unwrap_or_else(|| "System audio output".into());
                let (config, format) = match output_config_48k(&device) {
                    Ok(found) => found,
                    Err(error) => return fail(error),
                };
                let out_channels = usize::from(config.channels).max(1);

                let (ring_ms, preroll_ms) = if controls.is_usb_audio {
                    (RING_MS_USB, PREROLL_MS_USB)
                } else {
                    (RING_MS_WIRELESS, PREROLL_MS_WIRELESS)
                };
                let (producer, consumer) = AudioRingBuffer::with_duration_ms(ring_ms);
                let session = match capture.start_loopback(capture_device.as_deref(), producer) {
                    Ok(session) => session,
                    Err(error) => return fail(error),
                };

                let global_eq_ctrl = controls.eq.clone();
                let app_mixer_ctrl = controls.app_mixer.clone();
                #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
                let mut applied_mix_version = app_mixer_ctrl.topology_version();
                let main_consumer_slot: Arc<Mutex<Option<(AudioConsumer, bool)>>> =
                    Arc::new(Mutex::new(Some((consumer, false))));
                let app_channels_slot: Arc<Mutex<Vec<LiveAppChannel>>> =
                    Arc::new(Mutex::new(Vec::new()));
                #[cfg(target_os = "macos")]
                let mut extra_captures = {
                    let (caps, chans, _started_pids) = spawn_macos_app_taps(
                        &app_mixer_ctrl,
                        &global_eq_ctrl,
                        capture_device.as_deref(),
                        ring_ms,
                    );
                    if let Ok(mut guard) = app_channels_slot.lock() {
                        *guard = chans;
                    }
                    caps
                };
                #[cfg(target_os = "macos")]
                let mut hotswap_retry: Option<(u64, std::time::Instant)> = None;

                let spatial_ctrl = controls.spatial.clone();
                let mut eq = ParametricEq::with_control(SAMPLE_RATE, controls.eq);
                let mut spatial = BinauralSpatializer::with_control(SAMPLE_RATE, controls.spatial);
                let mut sidetone =
                    SidetoneAndDuckProcessor::with_control(SAMPLE_RATE, controls.sidetone);
                let balance_bits = controls.balance;
                let mut smooth_bal_l = 1.0f32;
                let mut smooth_bal_r = 1.0f32;
                let bal_slew = 1.0 - (-1.0 / (0.005 * SAMPLE_RATE as f32)).exp();
                let chime_mixer = controls.chime_mixer;
                let orbit_session = controls.orbit_session;
                let mic_slot = controls.mic_consumer;
                let main_slot_cb = Arc::clone(&main_consumer_slot);
                let app_slot_cb = Arc::clone(&app_channels_slot);
                let preroll = preroll_ms * SAMPLE_RATE as usize / 1000 * CHANNELS;
                // Fixed pre-allocated scratch buffers (never resized in real-time callbacks).
                let mut scratch: Box<[i16]> =
                    vec![0i16; MAX_CALLBACK_CHUNK_SAMPLES].into_boxed_slice();
                let mut app_scratch: Box<[i16]> =
                    vec![0i16; MAX_CALLBACK_CHUNK_SAMPLES].into_boxed_slice();
                let mut mic_scratch: Box<[i16]> =
                    vec![0i16; MAX_CALLBACK_CHUNK_SAMPLES].into_boxed_slice();
                let mut overlay_buf = [0i16; FRAME_SAMPLES];
                let mut overlay_pos = FRAME_SAMPLES;
                let mut overlay_replaces = false;

                // Processes up to `MAX_CALLBACK_CHUNK_FRAMES` stereo frames in-place inside fixed
                // pre-allocated `scratch` with zero heap allocations and invokes `emit(&scratch[..wanted])`.
                let mut render_into = move |frames: usize, emit: &mut dyn FnMut(&[i16])| {
                    let frames = frames.min(MAX_CALLBACK_CHUNK_FRAMES);
                    let wanted = frames * CHANNELS;
                    let buf = &mut scratch[..wanted];
                    let mut got_main = false;
                    if let Ok(mut main_guard) = main_slot_cb.try_lock() {
                        if let Some((consumer, primed)) = main_guard.as_mut() {
                            if !*primed {
                                if consumer.available_samples() < preroll {
                                    buf.fill(0);
                                } else {
                                    *primed = true;
                                }
                            }
                            if *primed {
                                let got = consumer.pop_up_to(buf);
                                if got < wanted {
                                    buf[got..].fill(0);
                                    if got == 0 {
                                        *primed = false;
                                    }
                                }
                                let excess = consumer.available_samples().saturating_sub(preroll * 3);
                                if excess > 0 {
                                    consumer.discard(excess - excess % CHANNELS);
                                }
                            }
                            got_main = true;
                        }
                    }
                    if !got_main {
                        buf.fill(0);
                    }

                    eq.process_i16_in_place(buf);

                    if let Ok(mut app_guard) = app_slot_cb.try_lock() {
                        if !app_guard.is_empty() {
                            let abuf = &mut app_scratch[..wanted];
                            for ch in app_guard.iter_mut() {
                                if !ch.primed {
                                    if ch.consumer.available_samples() < preroll {
                                        continue;
                                    }
                                    ch.primed = true;
                                }
                                let got = ch.consumer.pop_up_to(abuf);
                                if got < wanted {
                                    abuf[got..].fill(0);
                                    if got == 0 {
                                        ch.primed = false;
                                        continue;
                                    }
                                }
                                let excess =
                                    ch.consumer.available_samples().saturating_sub(preroll * 3);
                                if excess > 0 {
                                    ch.consumer.discard(excess - excess % CHANNELS);
                                }
                                let target_gain =
                                    f32::from_bits(ch.gain_bits.load(Ordering::Relaxed));
                                ch.smoother.apply_stereo_i16_in_place(abuf, target_gain);
                                ch.eq.process_i16_in_place(abuf);
                                AppMixSmoother::mix_add_i16(buf, abuf);
                            }
                        }
                    }

                    spatial.process_i16_in_place(buf);

                    let mic_slice = mic_slot.try_lock().ok().and_then(|mut guard| {
                        let mic = guard.as_mut()?;
                        let read = mic.pop_up_to(&mut mic_scratch[..wanted]);
                        mic_scratch[read..wanted].fill(0);
                        (read > 0).then_some(&mic_scratch[..wanted])
                    });
                    sidetone.process_i16_in_place_with_mic(buf, mic_slice);
                    // Only apply `controls.balance` when `SpatialControl` is not already applying
                    // balance, and slew per sample to avoid double-attenuation and zipper noise.
                    let raw_bal = f32::from_bits(balance_bits.load(Ordering::Relaxed));
                    let effective_bal =
                        if spatial_ctrl.balance().abs() <= 1e-4 && raw_bal.is_finite() {
                            raw_bal.clamp(-1.0, 1.0)
                        } else {
                            0.0
                        };
                    let (target_l, target_r) = if effective_bal > 0.0 {
                        (1.0 - effective_bal, 1.0)
                    } else if effective_bal < 0.0 {
                        (1.0, 1.0 + effective_bal)
                    } else {
                        (1.0, 1.0)
                    };
                    if (target_l - 1.0).abs() > 1e-4
                        || (target_r - 1.0).abs() > 1e-4
                        || (smooth_bal_l - 1.0).abs() > 1e-4
                        || (smooth_bal_r - 1.0).abs() > 1e-4
                    {
                        for pair in buf.as_chunks_mut::<CHANNELS>().0 {
                            smooth_bal_l += (target_l - smooth_bal_l) * bal_slew;
                            smooth_bal_r += (target_r - smooth_bal_r) * bal_slew;
                            pair[0] = (f32::from(pair[0]) * smooth_bal_l)
                                .round()
                                .clamp(f32::from(i16::MIN), f32::from(i16::MAX))
                                as i16;
                            pair[1] = (f32::from(pair[1]) * smooth_bal_r)
                                .round()
                                .clamp(f32::from(i16::MIN), f32::from(i16::MAX))
                                as i16;
                        }
                    } else {
                        smooth_bal_l = 1.0;
                        smooth_bal_r = 1.0;
                    }

                    // Mix optional Orbit 360° spatial preview and Ping My Bud chimes.
                    let mut written = 0usize;
                    while written < wanted {
                        if overlay_pos >= FRAME_SAMPLES {
                            overlay_buf.fill(0);
                            overlay_replaces = false;
                            let mut has_overlay = false;
                            if let Ok(mut og) = orbit_session.try_lock() {
                                if let Some(orbit) = og.as_mut() {
                                    let mut orb = [0i16; FRAME_SAMPLES];
                                    orbit.next_frame(&mut orb);
                                    for (dst, src) in overlay_buf.iter_mut().zip(orb) {
                                        *dst = dst.saturating_add(src);
                                    }
                                    has_overlay = true;
                                }
                            }
                            if let Ok(mut mg) = chime_mixer.try_lock() {
                                if mg.has_pending_audio() {
                                    let ping_active = mg.is_ping_active();
                                    mg.mix_into_frame(&mut overlay_buf);
                                    overlay_replaces = ping_active;
                                    has_overlay = true;
                                }
                            }
                            if !has_overlay {
                                break;
                            }
                            overlay_pos = 0;
                        }
                        let take = (wanted - written).min(FRAME_SAMPLES - overlay_pos);
                        if overlay_replaces {
                            buf[written..written + take]
                                .copy_from_slice(&overlay_buf[overlay_pos..overlay_pos + take]);
                        } else {
                            for (dst, &src) in buf[written..written + take]
                                .iter_mut()
                                .zip(&overlay_buf[overlay_pos..overlay_pos + take])
                            {
                                *dst = dst.saturating_add(src);
                            }
                        }
                        written += take;
                        overlay_pos += take;
                    }

                    emit(buf);
                };

                let err_running = Arc::clone(&worker_running);
                let on_error = move |error: cpal::Error| {
                    tracing::warn!(%error, "System EQ output stream error");
                    err_running.store(false, Ordering::Release);
                };

                let stream = match format {
                    SampleFormat::F32 => device.build_output_stream(
                        config,
                        move |out: &mut [f32], _| {
                            render_chunked_output(
                                out,
                                out_channels,
                                &mut render_into,
                                |s| f32::from(s) / 32_768.0,
                                0.0,
                            );
                        },
                        on_error,
                        None,
                    ),
                    SampleFormat::I16 => device.build_output_stream(
                        config,
                        move |out: &mut [i16], _| {
                            render_chunked_output(out, out_channels, &mut render_into, |s| s, 0);
                        },
                        on_error,
                        None,
                    ),
                    other => {
                        return fail(PlatformError::Unsupported(format!(
                            "unsupported output sample format: {other:?}"
                        )))
                    }
                };
                let stream = match stream {
                    Ok(stream) => stream,
                    Err(error) => {
                        return fail(PlatformError::Backend(format!(
                            "could not open the headphone output: {error}"
                        )))
                    }
                };
                if let Err(error) = stream.play() {
                    return fail(PlatformError::Backend(format!(
                        "could not start the headphone output: {error}"
                    )));
                }
                worker_running.store(true, Ordering::Release);
                let _ = ready_tx.send(Ok(SystemDspInfo {
                    capture_device: session.device_name,
                    output_device: output_name,
                }));
                loop {
                    match stop_rx.recv_timeout(Duration::from_millis(150)) {
                        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            #[cfg(target_os = "macos")]
                            {
                                let cur_ver = app_mixer_ctrl.topology_version();
                                let ready_to_attempt = match hotswap_retry {
                                    Some((failed_ver, deadline)) if failed_ver == cur_ver => {
                                        std::time::Instant::now() >= deadline
                                    }
                                    _ => true,
                                };
                                if cur_ver != applied_mix_version && ready_to_attempt {
                                    // Hot-swap per-app CoreAudio taps + global tap exclusions
                                    // without tearing down the AirPods output stream or silencing
                                    // existing captures if replacement startup fails.
                                    let hotswap = run_topology_hotswap(
                                        || {
                                            spawn_macos_app_taps(
                                                &app_mixer_ctrl,
                                                &global_eq_ctrl,
                                                capture_device.as_deref(),
                                                ring_ms,
                                            )
                                        },
                                        |started_pids| {
                                            let mut next_main =
                                                crate::platform::macos::MacOsAudioCapture::new();
                                            next_main.set_process_tap_config(
                                                crate::platform::macos::CoreAudioProcessTapConfig {
                                                    exclude_self_pid: true,
                                                    excluded_pids: started_pids,
                                                    included_pids: Vec::new(),
                                                    tap_name: "GamePods System EQ".into(),
                                                    mute_original: true,
                                                },
                                            );
                                            let (new_prod, new_cons) =
                                                AudioRingBuffer::with_duration_ms(ring_ms);
                                            next_main
                                                .start_loopback(
                                                    capture_device.as_deref(),
                                                    new_prod,
                                                )
                                                .map(|_| (next_main, new_cons))
                                        },
                                        |mut cap| {
                                            let _ = cap.stop();
                                        },
                                    );
                                    match hotswap {
                                        Ok((next_main, new_cons, next_caps, next_chans)) => {
                                            if let Ok(mut g) = main_consumer_slot.lock() {
                                                *g = Some((new_cons, false));
                                            }
                                            if let Ok(mut g) = app_channels_slot.lock() {
                                                *g = next_chans;
                                            }
                                            let _ = capture.stop();
                                            for mut c in extra_captures.drain(..) {
                                                let _ = c.stop();
                                            }
                                            capture = Box::new(next_main);
                                            extra_captures = next_caps;
                                            applied_mix_version = cur_ver;
                                            hotswap_retry = None;
                                        }
                                        Err(error) => {
                                            hotswap_retry = Some((
                                                cur_ver,
                                                std::time::Instant::now() + Duration::from_secs(1),
                                            ));
                                            tracing::warn!(
                                                %error,
                                                "Could not start replacement global tap after mixer topology update; keeping previous capture active"
                                            );
                                        }
                                    }
                                }
                            }
                            #[cfg(not(target_os = "macos"))]
                            {
                                let _ = applied_mix_version;
                                let _ = (&main_consumer_slot, &app_channels_slot, &global_eq_ctrl);
                            }
                        }
                    }
                }
                drop(stream);
                if let Ok(mut g) = main_consumer_slot.lock() {
                    *g = None;
                }
                if let Ok(mut g) = app_channels_slot.lock() {
                    g.clear();
                }
                let _ = capture.stop();
                #[cfg(target_os = "macos")]
                for mut c in extra_captures.drain(..) {
                    let _ = c.stop();
                }
                worker_running.store(false, Ordering::Release);
            })
            .map_err(|e| PlatformError::Backend(format!("could not start system EQ: {e}")))?;

        match ready_rx.recv() {
            Ok(Ok(info)) => Ok(Self {
                stop_tx: Some(stop_tx),
                worker: Some(worker),
                running,
                info,
            }),
            Ok(Err(error)) => {
                let _ = worker.join();
                Err(error)
            }
            Err(_) => {
                let _ = worker.join();
                Err(PlatformError::Backend(
                    "system EQ stopped before it started".into(),
                ))
            }
        }
    }

    #[must_use]
    pub fn info(&self) -> &SystemDspInfo {
        &self.info
    }

    /// `false` once the output device went away (headphones disconnected or switched).
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub fn stop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for SystemDsp {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Low-latency direct PCM playback sink used by the experimental macOS 5 GHz Audio Proxy to play
/// incoming 48 kHz stereo PCM frames directly into the Mac's active AirPods output with adaptive
/// drift trimming and zero extra loopback hop.
pub struct ProxyAudioPlayer {
    producer: AudioProducer,
    stop_tx: Option<mpsc::Sender<()>>,
    worker: Option<JoinHandle<()>>,
    running: Arc<AtomicBool>,
    underruns: Arc<AtomicU64>,
    buffered_samples: Arc<AtomicUsize>,
    output_device: String,
}

impl ProxyAudioPlayer {
    /// Starts a 48 kHz stereo `i16` playback stream to `output_device` (or default output) with
    /// initial preroll `target_buffer_ms` (clamped `6..=28` ms).
    pub fn start(
        output_device: Option<String>,
        target_buffer_ms: usize,
    ) -> Result<Self, PlatformError> {
        let target_ms = target_buffer_ms.clamp(6, 28);
        let (producer, mut consumer) = AudioRingBuffer::with_duration_ms(64);
        let running = Arc::new(AtomicBool::new(false));
        let underruns = Arc::new(AtomicU64::new(0));
        let buffered_samples = Arc::new(AtomicUsize::new(0));
        let (ready_tx, ready_rx) = mpsc::channel::<Result<String, PlatformError>>();
        let (stop_tx, stop_rx) = mpsc::channel::<()>();

        let worker_running = Arc::clone(&running);
        let worker_underruns = Arc::clone(&underruns);
        let worker_buffered = Arc::clone(&buffered_samples);

        let worker = thread::Builder::new()
            .name("gamepods-proxy-out".into())
            .spawn(move || {
                let fail = |err: PlatformError| {
                    let _ = ready_tx.send(Err(err));
                };
                let host = cpal::default_host();
                let device = match pick_output(&host, output_device.as_deref()) {
                    Ok(d) => d,
                    Err(e) => return fail(e),
                };
                let output_name = device
                    .description()
                    .ok()
                    .map(|d| d.name().to_string())
                    .or(output_device)
                    .unwrap_or_else(|| "Default output".into());
                let (config, format) = match output_config_48k(&device) {
                    Ok(c) => c,
                    Err(e) => return fail(e),
                };
                let out_channels = usize::from(config.channels).max(1);

                let preroll = (SAMPLE_RATE as usize * target_ms / 1000) * CHANNELS;
                let max_drift = (preroll * 3).max((SAMPLE_RATE as usize * 30 / 1000) * CHANNELS);
                let mut primed = false;
                // Fixed pre-allocated scratch buffer (never resized in real-time callbacks).
                let mut scratch: Box<[i16]> =
                    vec![0i16; MAX_CALLBACK_CHUNK_SAMPLES].into_boxed_slice();
                let cb_underruns = Arc::clone(&worker_underruns);
                let cb_buffered = Arc::clone(&worker_buffered);

                let mut render_into = move |frames: usize, emit: &mut dyn FnMut(&[i16])| {
                    let frames = frames.min(MAX_CALLBACK_CHUNK_FRAMES);
                    let wanted = frames * CHANNELS;
                    let buf = &mut scratch[..wanted];
                    let avail = consumer.available_samples();
                    cb_buffered.store(avail, Ordering::Relaxed);
                    if !primed {
                        if avail < preroll {
                            buf.fill(0);
                            emit(buf);
                            return;
                        }
                        primed = true;
                    }
                    let got = consumer.pop_up_to(buf);
                    if got < wanted {
                        buf[got..].fill(0);
                        cb_underruns.fetch_add(1, Ordering::Relaxed);
                        if got == 0 {
                            primed = false;
                        }
                    }
                    let after = consumer.available_samples();
                    if after > max_drift {
                        let drop_n = after.saturating_sub(preroll);
                        consumer.discard(drop_n - drop_n % CHANNELS);
                    }
                    cb_buffered.store(consumer.available_samples(), Ordering::Relaxed);
                    emit(buf);
                };

                let err_running = Arc::clone(&worker_running);
                let on_error = move |error: cpal::Error| {
                    tracing::warn!(%error, "Audio proxy output stream error");
                    err_running.store(false, Ordering::Release);
                };

                let stream = match format {
                    SampleFormat::F32 => device.build_output_stream(
                        config,
                        move |out: &mut [f32], _| {
                            render_chunked_output(
                                out,
                                out_channels,
                                &mut render_into,
                                |s| f32::from(s) / 32_768.0,
                                0.0,
                            );
                        },
                        on_error,
                        None,
                    ),
                    SampleFormat::I16 => device.build_output_stream(
                        config,
                        move |out: &mut [i16], _| {
                            render_chunked_output(out, out_channels, &mut render_into, |s| s, 0);
                        },
                        on_error,
                        None,
                    ),
                    other => {
                        return fail(PlatformError::Unsupported(format!(
                            "unsupported proxy output sample format: {other:?}"
                        )));
                    }
                };
                let stream = match stream {
                    Ok(s) => s,
                    Err(e) => {
                        return fail(PlatformError::Backend(format!(
                            "could not open proxy headphone output: {e}"
                        )));
                    }
                };
                if let Err(e) = stream.play() {
                    return fail(PlatformError::Backend(format!(
                        "could not start proxy headphone output: {e}"
                    )));
                }
                worker_running.store(true, Ordering::Release);
                let _ = ready_tx.send(Ok(output_name));
                let _ = stop_rx.recv();
                worker_running.store(false, Ordering::Release);
                drop(stream);
            })
            .map_err(|e| {
                PlatformError::Backend(format!("could not spawn proxy output thread: {e}"))
            })?;

        let output_name = match ready_rx.recv_timeout(Duration::from_secs(4)) {
            Ok(Ok(name)) => name,
            Ok(Err(e)) => {
                let _ = worker.join();
                return Err(e);
            }
            Err(_) => {
                let _ = stop_tx.send(());
                let _ = worker.join();
                return Err(PlatformError::Backend(
                    "proxy audio output did not start in time".into(),
                ));
            }
        };

        Ok(Self {
            producer,
            stop_tx: Some(stop_tx),
            worker: Some(worker),
            running,
            underruns,
            buffered_samples,
            output_device: output_name,
        })
    }

    /// Pushes interleaved 48 kHz stereo `i16` samples into the playback ring buffer.
    pub fn push_pcm(&mut self, samples: &[i16]) {
        if !samples.is_empty() {
            let _ = self.producer.push_i16(samples);
        }
    }

    #[must_use]
    pub fn buffered_ms(&self) -> f32 {
        let samples = self.buffered_samples.load(Ordering::Relaxed);
        (samples as f32) * 1000.0 / (SAMPLE_RATE as f32 * CHANNELS as f32)
    }

    #[must_use]
    pub fn underruns(&self) -> u64 {
        self.underruns.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn output_device(&self) -> &str {
        &self.output_device
    }

    #[must_use]
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub fn stop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

impl Drop for ProxyAudioPlayer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(any(target_os = "macos", test))]
fn run_topology_hotswap<M, A, C, E>(
    spawn_apps: impl FnOnce() -> (Vec<A>, Vec<C>, Vec<i32>),
    start_main: impl FnOnce(Vec<i32>) -> Result<(M, AudioConsumer), E>,
    mut stop_app: impl FnMut(A),
) -> Result<(M, AudioConsumer, Vec<A>, Vec<C>), E> {
    let (next_caps, next_chans, started_pids) = spawn_apps();
    match start_main(started_pids) {
        Ok((next_main, new_cons)) => Ok((next_main, new_cons, next_caps, next_chans)),
        Err(error) => {
            for cap in next_caps {
                stop_app(cap);
            }
            Err(error)
        }
    }
}

#[cfg(target_os = "macos")]
fn spawn_macos_app_taps(
    mixer: &AppMixerControl,
    global_eq: &EqControl,
    capture_device: Option<&str>,
    ring_ms: usize,
) -> (
    Vec<crate::platform::macos::MacOsAudioCapture>,
    Vec<LiveAppChannel>,
    Vec<i32>,
) {
    let mut captures = Vec::new();
    let mut channels = Vec::new();
    let mut started_pids = Vec::new();
    for slot in mixer.active_slots() {
        let included: Vec<i32> = slot
            .pids
            .iter()
            .copied()
            .filter_map(|p| i32::try_from(p).ok())
            .filter(|&p| p > 0)
            .collect();
        if included.is_empty() {
            continue;
        }
        let mut cap = crate::platform::macos::MacOsAudioCapture::new();
        cap.set_process_tap_config(crate::platform::macos::CoreAudioProcessTapConfig {
            exclude_self_pid: false,
            excluded_pids: Vec::new(),
            included_pids: included.clone(),
            tap_name: format!("GamePods Mix: {}", slot.app_id),
            mute_original: true,
        });
        let (prod, cons) = AudioRingBuffer::with_duration_ms(ring_ms);
        match cap.start_loopback(capture_device, prod) {
            Ok(_) => {
                let initial_gain = slot.target_gain();
                let eq_ctrl = slot.custom_eq.clone().unwrap_or_else(|| global_eq.clone());
                captures.push(cap);
                channels.push(LiveAppChannel {
                    consumer: cons,
                    gain_bits: slot.gain_bits,
                    smoother: AppMixSmoother::new(SAMPLE_RATE, initial_gain),
                    eq: ParametricEq::with_control(SAMPLE_RATE, eq_ctrl),
                    primed: false,
                });
                started_pids.extend(included);
            }
            Err(error) => {
                tracing::debug!(app = %slot.app_id, %error, "Per-app CoreAudio tap skipped");
            }
        }
    }
    started_pids.sort_unstable();
    started_pids.dedup();
    (captures, channels, started_pids)
}

/// Name of the OS default output device.
#[must_use]
pub fn default_output_name() -> Option<String> {
    let device = cpal::default_host().default_output_device()?;
    device.description().ok().map(|d| d.name().to_string())
}

/// Virtual outputs GamePods itself plays into or renames. Never a headphone target: playing into
/// one while capturing it would feed audio back into itself.
const VIRTUAL_OUTPUT_MARKERS: [&str; 5] = [
    "steam streaming",
    "gamepods",
    "airbridge",
    "vb-audio",
    "virtual",
];

/// First real output device whose name contains `needle` (case-insensitive), skipping virtual
/// outputs even when GamePods has renamed them after the AirPods.
#[must_use]
pub fn find_output_containing(needle: &str) -> Option<String> {
    let needle = needle.to_lowercase();
    cpal::default_host()
        .output_devices()
        .ok()?
        .filter_map(|d| d.description().ok().map(|x| x.name().to_string()))
        .find(|name| is_headphone_candidate(name, &needle))
}

/// Finds the best OS-managed AirPods playback endpoint, preferring USB-C AirPods Max audio
/// when `prefer_usb_max` is true and always skipping virtual loopback speakers.
#[must_use]
pub fn find_airpods_output(prefer_usb_max: bool) -> Option<String> {
    if prefer_usb_max {
        if let Some(usb) = find_output_containing("airpods max usb")
            .or_else(|| find_output_containing("airpods max"))
        {
            return Some(usb);
        }
    }
    find_output_containing("airpods")
}

/// Applies stereo L/R balance (`-1.0` = full left, `0.0` = center, `+1.0` = full right) in place.
pub fn apply_stereo_balance(pcm: &mut [i16], balance: f32) {
    if !balance.is_finite() {
        return;
    }
    let b = balance.clamp(-1.0, 1.0);
    if b.abs() < 0.001 {
        return;
    }
    let left_gain = if b > 0.0 { 1.0 - b } else { 1.0 };
    let right_gain = if b < 0.0 { 1.0 + b } else { 1.0 };
    for frame in pcm.as_chunks_mut::<CHANNELS>().0 {
        frame[0] = (f32::from(frame[0]) * left_gain)
            .round()
            .clamp(f32::from(i16::MIN), f32::from(i16::MAX)) as i16;
        frame[1] = (f32::from(frame[1]) * right_gain)
            .round()
            .clamp(f32::from(i16::MIN), f32::from(i16::MAX)) as i16;
    }
}

/// Plays a one-shot Left / Right / Both locate chime directly to an OS-connected audio endpoint
/// (e.g., USB-connected AirPods Max 2 in bit-perfect passthrough mode without requiring `SystemDsp`).
pub fn play_chime_to_output(
    output_device: Option<String>,
    target: PingBudTarget,
) -> Result<(), PlatformError> {
    let host = cpal::default_host();
    let device = pick_output(&host, output_device.as_deref())?;
    let (config, format) = output_config_48k(&device)?;
    let out_channels = usize::from(config.channels).max(1);
    let pcm = generate_ping_chime(target, 1);
    let done = Arc::new(AtomicBool::new(false));
    let done_cb = Arc::clone(&done);
    let mut cursor = 0usize;

    let err_cb = |error: cpal::Error| {
        tracing::warn!(%error, "Direct locate chime playback error");
    };

    thread::Builder::new()
        .name("gamepods-os-chime".into())
        .spawn(move || {
            let stream = match format {
                SampleFormat::F32 => device.build_output_stream(
                    config,
                    move |out: &mut [f32], _| {
                        let frames = out.len() / out_channels;
                        let wanted = frames * CHANNELS;
                        let remain = pcm.len().saturating_sub(cursor);
                        if remain == 0 {
                            out.fill(0.0);
                            done_cb.store(true, Ordering::Release);
                            return;
                        }
                        let take = wanted.min(remain);
                        let slice = &pcm[cursor..cursor + take];
                        cursor += take;
                        let filled_frames = take / CHANNELS;
                        write_frames(
                            &mut out[..filled_frames * out_channels],
                            slice,
                            out_channels,
                            |s| f32::from(s) / 32_768.0,
                            0.0,
                        );
                        out[filled_frames * out_channels..].fill(0.0);
                        if cursor >= pcm.len() {
                            done_cb.store(true, Ordering::Release);
                        }
                    },
                    err_cb,
                    None,
                ),
                SampleFormat::I16 => device.build_output_stream(
                    config,
                    move |out: &mut [i16], _| {
                        let frames = out.len() / out_channels;
                        let wanted = frames * CHANNELS;
                        let remain = pcm.len().saturating_sub(cursor);
                        if remain == 0 {
                            out.fill(0);
                            done_cb.store(true, Ordering::Release);
                            return;
                        }
                        let take = wanted.min(remain);
                        let slice = &pcm[cursor..cursor + take];
                        cursor += take;
                        let filled_frames = take / CHANNELS;
                        write_frames(
                            &mut out[..filled_frames * out_channels],
                            slice,
                            out_channels,
                            |s| s,
                            0,
                        );
                        out[filled_frames * out_channels..].fill(0);
                        if cursor >= pcm.len() {
                            done_cb.store(true, Ordering::Release);
                        }
                    },
                    err_cb,
                    None,
                ),
                _ => return,
            };
            if let Ok(stream) = stream {
                if stream.play().is_ok() {
                    for _ in 0..45 {
                        if done.load(Ordering::Acquire) {
                            thread::sleep(Duration::from_millis(60));
                            break;
                        }
                        thread::sleep(Duration::from_millis(25));
                    }
                }
            }
        })
        .map_err(|e| PlatformError::Backend(format!("could not play locate chime: {e}")))?;
    Ok(())
}

fn is_headphone_candidate(name: &str, needle_lower: &str) -> bool {
    let lower = name.to_lowercase();
    lower.contains(needle_lower) && !VIRTUAL_OUTPUT_MARKERS.iter().any(|m| lower.contains(m))
}

fn pick_output(host: &cpal::Host, name: Option<&str>) -> Result<cpal::Device, PlatformError> {
    if let Some(wanted) = name {
        let devices = host
            .output_devices()
            .map_err(|e| PlatformError::Backend(format!("output enumeration failed: {e}")))?;
        for device in devices {
            let Some(label) = device.description().ok().map(|d| d.name().to_string()) else {
                continue;
            };
            if label == wanted {
                return Ok(device);
            }
        }
        return Err(PlatformError::DeviceNotFound(format!(
            "no output named {wanted}"
        )));
    }
    host.default_output_device()
        .ok_or_else(|| PlatformError::DeviceNotFound("no default output".into()))
}

/// The device's 48 kHz configuration, with the channel count and format it prefers.
fn output_config_48k(
    device: &cpal::Device,
) -> Result<(cpal::StreamConfig, SampleFormat), PlatformError> {
    let default = device
        .default_output_config()
        .map_err(|e| PlatformError::Backend(format!("output config unavailable: {e}")))?;
    if default.sample_rate() == SAMPLE_RATE
        && matches!(
            default.sample_format(),
            SampleFormat::F32 | SampleFormat::I16
        )
    {
        return Ok((default.config(), default.sample_format()));
    }
    let ranges = device
        .supported_output_configs()
        .map_err(|e| PlatformError::Backend(format!("output configs unavailable: {e}")))?;
    let rate: SampleRate = SAMPLE_RATE;
    ranges
        .filter(|r| matches!(r.sample_format(), SampleFormat::F32 | SampleFormat::I16))
        .filter(|r| r.min_sample_rate() <= rate && rate <= r.max_sample_rate())
        .min_by_key(|r| (r.channels() != 2, r.sample_format() != SampleFormat::F32))
        .map(|r| {
            let c = r.with_sample_rate(rate);
            (c.config(), c.sample_format())
        })
        .ok_or_else(|| {
            PlatformError::Unsupported("the headphone output does not take 48 kHz".into())
        })
}

/// Processes an arbitrarily sized interleaved `out` buffer in fixed chunks of at most
/// [`MAX_CALLBACK_CHUNK_FRAMES`] frames so real-time `cpal` callbacks never allocate or resize
/// scratch buffers regardless of host callback size or output channel layout.
fn render_chunked_output<T: Copy>(
    out: &mut [T],
    out_channels: usize,
    render_chunk: &mut impl FnMut(usize, &mut dyn FnMut(&[i16])),
    convert: impl Fn(i16) -> T + Copy,
    silence: T,
) {
    let out_channels = out_channels.max(1);
    let out_chunk_len = MAX_CALLBACK_CHUNK_FRAMES * out_channels;
    for out_chunk in out.chunks_mut(out_chunk_len) {
        let frames = out_chunk.len() / out_channels;
        if frames == 0 {
            break;
        }
        render_chunk(frames, &mut |pcm| {
            write_frames(out_chunk, pcm, out_channels, convert, silence);
        });
    }
}

/// Writes stereo `pcm` into an interleaved buffer of `channels`, duplicating or dropping channels.
fn write_frames<T: Copy>(
    out: &mut [T],
    pcm: &[i16],
    channels: usize,
    convert: impl Fn(i16) -> T,
    silence: T,
) {
    for (frame, stereo) in out.chunks_mut(channels).zip(pcm.chunks(CHANNELS)) {
        for (ch, slot) in frame.iter_mut().enumerate() {
            *slot = match ch {
                0 => convert(stereo[0]),
                1 => convert(stereo[1]),
                _ => silence,
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::write_frames;

    /// Live: taps this Mac's output (muting the original), runs EQ, and plays to the default output.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "uses the real audio hardware"]
    fn live_macos_chain_starts_and_keeps_running() {
        use crate::platform::macos::{CoreAudioProcessTapConfig, MacOsAudioCapture};
        let mut capture = MacOsAudioCapture::new();
        capture.set_process_tap_config(CoreAudioProcessTapConfig {
            mute_original: true,
            ..CoreAudioProcessTapConfig::default()
        });
        let dsp = super::SystemDsp::start(
            Box::new(capture),
            None,
            None,
            crate::eq::EqControl::default(),
            crate::spatial::SpatialControl::new(),
        )
        .expect("chain starts");
        eprintln!("{:?}", dsp.info());
        std::thread::sleep(std::time::Duration::from_secs(4));
        assert!(dsp.is_running());
    }

    #[test]
    fn never_picks_a_virtual_output_renamed_after_the_airpods() {
        use super::is_headphone_candidate;
        assert!(is_headphone_candidate(
            "Headphones (Luke’s AirPods Pro)",
            "airpods"
        ));
        assert!(!is_headphone_candidate(
            "AirPods Pro 3 (Steam Streaming Speakers)",
            "airpods"
        ));
        assert!(!is_headphone_candidate("Speakers (AW3926QW)", "airpods"));
    }

    #[test]
    fn writes_stereo_into_mono_stereo_and_surround_layouts() {
        let pcm = [100i16, -100, 200, -200];
        let mut stereo = [0i16; 4];
        write_frames(&mut stereo, &pcm, 2, |s| s, 0);
        assert_eq!(stereo, pcm);
        let mut surround = [9i16; 8];
        write_frames(&mut surround, &pcm, 4, |s| s, 0);
        assert_eq!(surround, [100, -100, 0, 0, 200, -200, 0, 0]);
        let mut mono = [0i16; 2];
        write_frames(&mut mono, &pcm, 1, |s| s, 0);
        assert_eq!(mono, [100, 200]);
    }

    #[test]
    fn apply_stereo_balance_attenuates_opposite_channel() {
        let mut right = [10_000i16, 10_000, -10_000, -10_000];
        super::apply_stereo_balance(&mut right, 0.5);
        assert_eq!(right, [5_000, 10_000, -5_000, -10_000]);

        let mut left = [10_000i16, 10_000];
        super::apply_stereo_balance(&mut left, -1.0);
        assert_eq!(left, [10_000, 0]);
    }

    #[test]
    fn render_chunked_output_handles_oversized_buffers_without_resizing() {
        use super::{
            render_chunked_output, CHANNELS, MAX_CALLBACK_CHUNK_FRAMES, MAX_CALLBACK_CHUNK_SAMPLES,
        };

        for out_channels in [1usize, 2, 6] {
            let total_frames = MAX_CALLBACK_CHUNK_FRAMES * 2 + 452;
            let mut out = vec![0i16; total_frames * out_channels];
            let mut scratch = vec![0i16; MAX_CALLBACK_CHUNK_SAMPLES].into_boxed_slice();
            let mut frame_cursor = 0usize;
            let mut chunk_sizes = Vec::new();

            let mut render_chunk = |frames: usize, emit: &mut dyn FnMut(&[i16])| {
                assert!(
                    frames <= MAX_CALLBACK_CHUNK_FRAMES,
                    "chunk exceeded fixed scratch capacity: {frames} > {MAX_CALLBACK_CHUNK_FRAMES}"
                );
                chunk_sizes.push(frames);
                let wanted = frames * CHANNELS;
                let buf = &mut scratch[..wanted];
                for (i, pair) in buf.as_chunks_mut::<CHANNELS>().0.iter_mut().enumerate() {
                    let idx = (frame_cursor + i) as i16;
                    pair[0] = idx.wrapping_add(1);
                    pair[1] = -(idx.wrapping_add(1));
                }
                frame_cursor += frames;
                emit(buf);
            };

            render_chunked_output(&mut out, out_channels, &mut render_chunk, |s| s, 0);

            assert_eq!(frame_cursor, total_frames);
            assert_eq!(
                chunk_sizes,
                vec![MAX_CALLBACK_CHUNK_FRAMES, MAX_CALLBACK_CHUNK_FRAMES, 452]
            );
            for f in 0..total_frames {
                let expected_l = (f as i16).wrapping_add(1);
                let expected_r = -expected_l;
                let base = f * out_channels;
                assert_eq!(out[base], expected_l);
                if out_channels >= 2 {
                    assert_eq!(out[base + 1], expected_r);
                }
                for ch in 2..out_channels {
                    assert_eq!(out[base + ch], 0);
                }
            }
        }
    }

    #[test]
    fn topology_hotswap_excludes_only_started_app_pids_and_rolls_back_on_main_failure() {
        use super::{run_topology_hotswap, AudioRingBuffer};

        // Case 1: Only PID 100's per-app tap started cleanly (PID 200 failed -> NOT in started_pids).
        let mut received_excluded = Vec::new();
        let mut stopped = Vec::new();
        let res = run_topology_hotswap(
            || (vec!["app-100"], vec!["chan-100"], vec![100]),
            |excluded| {
                received_excluded = excluded;
                let (_p, c) = AudioRingBuffer::with_duration_ms(20);
                Ok::<_, &'static str>(("main-v2", c))
            },
            |cap| stopped.push(cap),
        );
        let (main_cap, _cons, app_caps, app_chans) = res.expect("hotswap succeeds");
        assert_eq!(main_cap, "main-v2");
        assert_eq!(received_excluded, vec![100]);
        assert_eq!(app_caps, vec!["app-100"]);
        assert_eq!(app_chans, vec!["chan-100"]);
        assert!(stopped.is_empty());

        // Case 2: Replacement global tap fails -> newly started per-app taps are torn down cleanly
        // and caller receives Err so the previous global capture stays live.
        let mut rolled_back = Vec::new();
        let err = run_topology_hotswap(
            || (vec!["app-100", "app-300"], vec![1u8, 2u8], vec![100, 300]),
            |_excluded| Err::<(&'static str, _), &'static str>("CoreAudio tap creation failed"),
            |cap| rolled_back.push(cap),
        );
        assert!(err.is_err());
        assert_eq!(rolled_back, vec!["app-100", "app-300"]);
    }
}
