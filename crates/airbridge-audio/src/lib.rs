//! Cross-platform real-time audio capture, codec, OS integration, and latency benchmark crate
//! for GamePods.
//!
//! Modules:
//! - [`ring`]: Lock-free SPSC PCM ring buffer (`rtrb`), stereo resampler, and RMS metrics.
//! - [`pacer`]: Deterministic real-time `10 ms` (`480` stereo frames @ 48 kHz) pacer with
//!   `< 15 ms` jitter grace, coordinated `1.1x`/`0.9x` `BufferAdjuster` pacing, standby pause +
//!   flush, `> 40 ms` host stall watchdog, and RMS active playback detection.
//! - [`codecs`]: Clean-room pure-Rust Bluetooth A2DP SBC encoder (`codecs::sbc`) and optional
//!   runtime-loaded Fraunhofer FDK-AAC Apple AAC-ELD encoder (`codecs::eld`).
//! - [`platform`]: Cross-platform traits (`AudioCaptureSource`, `SystemVolumeSync`,
//!   `MediaSessionControl`, `EndpointRenamer`, `PicoHidBackend`) with Windows, Linux, macOS,
//!   and deterministic in-memory mock implementations.
//! - [`benchmark`]: Self-calibrating microphone-to-speaker latency benchmark core (chirp/impulse
//!   cross-correlation, wired baseline subtraction, atomic JSON cache persistence).

pub mod app_mixer;
pub mod benchmark;
pub mod chime;
pub mod codecs;
pub mod eq;
pub mod pacer;
pub mod platform;
pub mod ring;
pub mod sidetone;
pub mod spatial;
pub mod system_dsp;

pub use benchmark::{
    aggregate_trials, calibrate_wireless, generate_probe, measure_roundtrip_ms,
    AggregatedMeasurement, BenchmarkConfig, BenchmarkError, CalibratedProfile, CalibrationCache,
    ProbeKind, TrialMeasurement, WiredBaseline,
};
pub use chime::{
    generate_ear_cue, generate_ping_chime, ChimeMixer, EarCueKind, OrbitingSpatialTestSession,
    PingBudTarget, PingSession, PingTarget, EAR_CUE_FRAMES_PER_CH, EAR_CUE_SAMPLES,
    MAX_PING_ESCALATION_STEP,
};
pub use codecs::eld::{
    harden_process_dll_search_order, AacLcEncoder, EldAvailability, EldBitrate, EldConfig,
    EldEncoder,
};
pub use codecs::sbc::{
    SbcAllocationMethod, SbcBlocks, SbcChannelMode, SbcConfig, SbcEncoder, SbcSampleRate,
    SbcSubbands, SBC_SYNCWORD,
};
pub use codecs::{CodecError, CodecKind};
pub use eq::{
    EqBand, EqConfig, EqControl, EqPreset, LateNightCompressor, ParametricEq, EQ_BAND_COUNT,
};
pub use pacer::{
    FramePacer, HostStallEvent, PacedFrame, PacerConfig, PacerControl, PacerTick,
    DEFAULT_ACTIVE_RMS_THRESHOLD, DEFAULT_JITTER_GRACE_MS, DEFAULT_STALL_THRESHOLD_MS,
};
pub use platform::{
    chatmix_gains, mock_platform, native_platform, should_bypass_builtin_hrtf_for,
    AudioCaptureSource, AudioDeviceInfo, CaptureSessionInfo, ChatMixApplied, ChatMixController,
    DesktopMicManager, DriverSetupHelper, DriverSetupStatus, EchoGuard, EndpointRenamer,
    IdleInputObserver, InputDispatcher, KeyChord, KeyCode, MediaSessionControl, NativeNotifier,
    PicoDeviceInfo, PicoHidBackend, PicoHidClient, PlatformBundle, PlatformError,
    ProcessEnumerator, RunningProcessInfo, SessionLockObserver, SpatialSoundControl,
    StartupManager, SystemVolumeSync, VolumeState, WindowsSpatialEngine,
};
pub use ring::{
    compute_rms_i16, f32_to_i16, rms_to_dbfs, samples_to_ms, AudioConsumer, AudioMetrics,
    AudioMetricsSnapshot, AudioProducer, AudioRingBuffer, StereoResampler, CHANNELS,
    DEFAULT_RING_CAPACITY_MS, FRAME_BYTES, FRAME_DURATION_MS, FRAME_SAMPLES,
    FRAME_SAMPLES_PER_CHANNEL, SAMPLE_RATE,
};
pub use sidetone::{
    detect_voice_activity, SidetoneAndDuckProcessor, SidetoneControl, DEFAULT_VAD_RMS_THRESHOLD,
    DEFAULT_VOICE_DUCK_LEVEL,
};
pub use spatial::{
    woodworth_itd_seconds, BinauralSpatializer, EulerAngles, SpatialControl, SpatialMode,
    SpatialPose, MAX_SPATIAL_LATENCY_MS, PUSH_TO_TRANSPARENCY_DUCK_GAIN,
};
pub use system_dsp::ProxyAudioPlayer;

#[cfg(test)]
mod integration_tests {
    use std::time::{Duration, Instant};

    use airbridge_protocol::latency::{
        AudioCodec, BufferAdjuster, BufferAdjusterConfig, LatencyEstimateInput, LatencyEstimator,
        PaceAction, TransportKind,
    };

    use super::*;
    use crate::platform::mock::MockAudioCapture;

    #[test]
    fn end_to_end_capture_pacer_sbc_and_benchmark_pipeline() {
        let (tx, rx) = AudioRingBuffer::with_duration_ms(200);
        let mut capture = MockAudioCapture::new();
        capture.start_loopback(None, tx).unwrap();

        let t0 = Instant::now();
        let mut adj = BufferAdjuster::new(BufferAdjusterConfig::default());
        adj.set_target_ms(30.0, 180.0);
        let mut pacer = FramePacer::new_at(rx, adj, PacerConfig::default(), t0);
        let mut sbc = SbcEncoder::new(SbcConfig::high_quality_48k()).unwrap();

        // Pre-fill 40 ms of 1 kHz stereo audio, then stream 11 ms / 10 ms per tick.
        capture.inject_sine_frames(480 * 4, 1000.0, 14_000).unwrap();

        // Drive coordinated 1.1x drain first, then normal pacing, encoding every frame into SBC.
        let adj1 = pacer.update_buffer_adjuster(175.0, t0);
        assert_eq!(adj1.action, PaceAction::DrainFast);

        let mut encoded_sbc_frames = Vec::new();
        let mut now = t0;
        for step in 0..10 {
            if step == 3 {
                pacer.set_pace_action(PaceAction::Normal);
            }
            capture.inject_sine_frames(528, 1000.0, 14_000).unwrap();
            match pacer.next_frame_at(now) {
                PacerTick::Frame(frame) => {
                    assert!(!frame.is_silence);
                    let frames = sbc.encode_pcm(&frame.pcm);
                    for f in &frames {
                        assert_eq!(f[0], SBC_SYNCWORD);
                        assert_eq!(f.len(), 119);
                    }
                    encoded_sbc_frames.extend(frames);
                    now += frame.step_interval;
                }
                other => panic!("expected paced audio frame on step {step}, got {other:?}"),
            }
        }
        assert!(encoded_sbc_frames.len() >= 36);
        assert!(pacer.is_audio_playing_at(1.0, now));

        // Verify benchmark calibration feeds seamlessly into protocol LatencyEstimator.
        let cfg = BenchmarkConfig::default();
        let probe = generate_probe(&cfg).unwrap();
        let mut rec = vec![0.0f32; SAMPLE_RATE as usize];
        let delay_samples = (62.0 * SAMPLE_RATE as f64 / 1000.0) as usize;
        for (i, &p) in probe.iter().enumerate() {
            rec[delay_samples + i] = p * 0.6;
        }
        let trial = measure_roundtrip_ms(&probe, &rec, &cfg).unwrap();
        let agg = aggregate_trials(&[trial]).unwrap();
        let baseline = WiredBaseline {
            measured_ms: 24.0,
            std_dev_ms: 0.2,
            confidence: 0.95,
            sample_rate: SAMPLE_RATE,
            device_label: "Wired Reference".into(),
            recorded_at_unix: 1_700_000_000,
        };
        let profile = calibrate_wireless("pro3:sbc", "sbc", "AirPods Pro 3", &agg, &baseline, 10.0);
        let range = LatencyEstimator::estimate(&LatencyEstimateInput {
            codec: AudioCodec::Sbc,
            transport: TransportKind::UsbHci,
            bud_ms: Some(45.0),
            acl_p50_ms: Some(4.0),
            acl_p95_ms: Some(9.0),
            host_buffer_ms: 10.0,
            calibration: Some(profile.to_mic_calibration()),
        });
        assert!(range.calibrated);
        assert!(range.typical_ms > 20.0 && range.typical_ms < 80.0);

        capture.stop().unwrap();
        let _ = pacer.record_encode_send_duration(Duration::from_millis(5), now);
        assert_eq!(pacer.stall_count(), 0);
    }

    #[test]
    fn phase2_spatial_chime_double_spatial_guard_and_process_enumerator() {
        let bundle = mock_platform();
        let spatial_ctrl = SpatialControl::new();
        let mut spatializer = BinauralSpatializer::with_control(SAMPLE_RATE, spatial_ctrl.clone());
        let mut mixer = ChimeMixer::new();

        // Enable HeadTracked spatial with protocol EulerAngles.
        spatial_ctrl.set_mode(SpatialMode::HeadTracked);
        spatial_ctrl.set_pose(EulerAngles {
            yaw_deg: -45.0,
            pitch_deg: 5.0,
            roll_deg: 0.0,
        });
        assert!(!bundle.spatial_sound.should_bypass_builtin_hrtf());
        assert_eq!(spatializer.effective_mode(), SpatialMode::HeadTracked);

        // Switching Windows Spatial Sound to Dolby Atmos automatically guards against double-spatialization.
        bundle
            .spatial_sound
            .set_engine(WindowsSpatialEngine::DolbyAtmos)
            .unwrap();
        spatial_ctrl.set_bypass_for_os_spatial(bundle.spatial_sound.should_bypass_builtin_hrtf());
        assert_eq!(spatializer.effective_mode(), SpatialMode::Off);

        // Process a 10 ms frame through spatializer + ChimeMixer (Ping Left isolates right channel).
        let mut frame = [4_000i16; FRAME_SAMPLES];
        spatializer.process_i16_in_place(&mut frame);
        mixer.start_ping(PingBudTarget::Left, 1);
        mixer.mix_into_frame(&mut frame);
        assert!(frame.as_chunks::<CHANNELS>().0.iter().all(|lr| lr[1] == 0));

        // Verify ProcessEnumerator returns protocol RunningProcessInfo entries cleanly.
        let procs = crate::platform::mock::MockProcessEnumerator::new();
        procs.add_process(RunningProcessInfo {
            pid: 4242,
            process_name: "WARDOGS.exe".into(),
            display_title: Some("WARDOGS".into()),
        });
        let running = procs.list_running_processes().unwrap();
        assert!(running
            .iter()
            .any(|p| p.pid == 4242 && p.process_name == "WARDOGS.exe"));
    }
}
