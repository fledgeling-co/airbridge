//! Pure-Rust low-latency USB microphone sidetone mixer, Voice Activity Detector (VAD)
//! background auto-ducking, and smooth AFK / Bedtime fade-out ramp (`48 kHz` stereo `i16`).
//!
//! Designed to run lock-free in-place on every `10 ms` (`480`-frame) audio tick alongside
//! [`crate::spatial::BinauralSpatializer`] and [`crate::eq::ParametricEq`]:
//! - **USB Mic Sidetone:** Mixes a paired desktop microphone tap at `level` (`0.0..=1.0`)
//!   with soft limiting so users hear their own voice naturally while ANC stays active.
//! - **VAD Auto-Ducking:** Lightweight speech-band RMS + zero-crossing Voice Activity Detector
//!   (or explicit external `voice_active` flag) smoothly dips background audio to `voice_duck_level`
//!   (default `0.25`) with a fast `40 ms` attack and gentle `600 ms` release.
//! - **AFK / Bedtime Gentle Fade-Out:** Applies a click-free per-sample slewed master fade gain
//!   (`1.0 -> 0.0` over `30 s`) driven by `airbridge-protocol`'s `AfkBedtimeController`.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

use crate::ring::{f32_to_i16, AudioConsumer, CHANNELS, FRAME_SAMPLES, SAMPLE_RATE};

/// Default background attenuation gain during active speech/call (`25%`).
pub const DEFAULT_VOICE_DUCK_LEVEL: f32 = 0.25;

/// Default VAD RMS threshold (~`-44 dBFS`) tuned to reject desk-fan noise while catching speech.
pub const DEFAULT_VAD_RMS_THRESHOLD: f32 = 0.006;

/// VAD fast attack time constant (`40 ms`).
const VAD_ATTACK_SECS: f32 = 0.040;
/// VAD gentle release time constant (`600 ms`).
const VAD_RELEASE_SECS: f32 = 0.600;
/// Smooth slew time constant for bedtime fade gain changes (`25 ms`).
const BEDTIME_SLEW_SECS: f32 = 0.025;

/// Lock-free atomic control handle shared between the daemon and [`SidetoneAndDuckProcessor`].
#[derive(Debug, Clone)]
pub struct SidetoneControl {
    sidetone_enabled: Arc<AtomicBool>,
    sidetone_level_bits: Arc<AtomicU32>,
    voice_duck_enabled: Arc<AtomicBool>,
    voice_duck_level_bits: Arc<AtomicU32>,
    external_voice_active: Arc<AtomicBool>,
    vad_threshold_bits: Arc<AtomicU32>,
    bedtime_gain_bits: Arc<AtomicU32>,
}

impl Default for SidetoneControl {
    fn default() -> Self {
        Self::new()
    }
}

impl SidetoneControl {
    /// Creates a new lock-free control handle (sidetone off, ducking off, full bedtime gain `1.0`).
    pub fn new() -> Self {
        Self {
            sidetone_enabled: Arc::new(AtomicBool::new(false)),
            sidetone_level_bits: Arc::new(AtomicU32::new(0.35f32.to_bits())),
            voice_duck_enabled: Arc::new(AtomicBool::new(false)),
            voice_duck_level_bits: Arc::new(AtomicU32::new(DEFAULT_VOICE_DUCK_LEVEL.to_bits())),
            external_voice_active: Arc::new(AtomicBool::new(false)),
            vad_threshold_bits: Arc::new(AtomicU32::new(DEFAULT_VAD_RMS_THRESHOLD.to_bits())),
            bedtime_gain_bits: Arc::new(AtomicU32::new(1.0f32.to_bits())),
        }
    }

    pub fn set_sidetone_enabled(&self, enabled: bool) {
        self.sidetone_enabled.store(enabled, Ordering::Release);
    }

    pub fn is_sidetone_enabled(&self) -> bool {
        self.sidetone_enabled.load(Ordering::Acquire)
    }

    pub fn set_sidetone_level(&self, level: f32) {
        let c = if level.is_finite() {
            level.clamp(0.0, 1.0)
        } else {
            0.0
        };
        self.sidetone_level_bits
            .store(c.to_bits(), Ordering::Release);
    }

    pub fn sidetone_level(&self) -> f32 {
        f32::from_bits(self.sidetone_level_bits.load(Ordering::Acquire))
    }

    pub fn set_voice_duck_enabled(&self, enabled: bool) {
        self.voice_duck_enabled.store(enabled, Ordering::Release);
    }

    pub fn is_voice_duck_enabled(&self) -> bool {
        self.voice_duck_enabled.load(Ordering::Acquire)
    }

    pub fn set_voice_duck_level(&self, level: f32) {
        let c = if level.is_finite() {
            level.clamp(0.05, 1.0)
        } else {
            DEFAULT_VOICE_DUCK_LEVEL
        };
        self.voice_duck_level_bits
            .store(c.to_bits(), Ordering::Release);
    }

    pub fn voice_duck_level(&self) -> f32 {
        f32::from_bits(self.voice_duck_level_bits.load(Ordering::Acquire))
    }

    /// Optional external speech/call-active override (e.g. from Discord/Teams session state).
    pub fn set_external_voice_active(&self, active: bool) {
        self.external_voice_active.store(active, Ordering::Release);
    }

    pub fn is_external_voice_active(&self) -> bool {
        self.external_voice_active.load(Ordering::Acquire)
    }

    pub fn set_vad_threshold(&self, rms: f32) {
        let c = if rms.is_finite() {
            rms.clamp(0.0005, 0.5)
        } else {
            DEFAULT_VAD_RMS_THRESHOLD
        };
        self.vad_threshold_bits
            .store(c.to_bits(), Ordering::Release);
    }

    pub fn vad_threshold(&self) -> f32 {
        f32::from_bits(self.vad_threshold_bits.load(Ordering::Acquire))
    }

    /// Sets target AFK / Bedtime fade-out gain (`1.0` = full volume, `0.0` = faded silent).
    /// When `AfkBedtimeController` reports `Fading { progress }` (`0.0..=1.0`), pass `1.0 - progress`.
    pub fn set_bedtime_fade_gain(&self, gain: f32) {
        let c = if gain.is_finite() {
            gain.clamp(0.0, 1.0)
        } else {
            1.0
        };
        self.bedtime_gain_bits.store(c.to_bits(), Ordering::Release);
    }

    pub fn bedtime_fade_gain(&self) -> f32 {
        f32::from_bits(self.bedtime_gain_bits.load(Ordering::Acquire))
    }
}

struct SidetoneDsp {
    sample_rate: f32,
    control: SidetoneControl,
    smooth_duck_gain: f32,
    smooth_sidetone_level: f32,
    smooth_bedtime_gain: f32,
    last_vad_active: bool,
    vad_hold_frames_remaining: usize,
}

impl SidetoneDsp {
    fn process_i16_in_place_with_mic(&mut self, output: &mut [i16], mic_pcm: Option<&[i16]>) {
        let frames = output.len() / CHANNELS;
        if frames == 0 {
            return;
        }

        let sidetone_on = self.control.is_sidetone_enabled();
        let target_sidetone = if sidetone_on {
            self.control.sidetone_level()
        } else {
            0.0
        };
        let duck_enabled = self.control.is_voice_duck_enabled();
        let duck_level = self.control.voice_duck_level();
        let vad_thresh = self.control.vad_threshold();
        let ext_voice = self.control.is_external_voice_active();
        let target_bedtime = self.control.bedtime_fade_gain();

        // Detect voice activity from mic PCM (speech-band RMS + zero-crossing rate) or external flag.
        let mic_speech =
            mic_pcm.is_some_and(|m| detect_voice_activity(m, self.sample_rate, vad_thresh));
        if mic_speech || ext_voice {
            self.last_vad_active = true;
            // Hold VAD active ~120 ms across short consonant gaps between syllables.
            self.vad_hold_frames_remaining = (0.12 * self.sample_rate) as usize;
        } else if self.vad_hold_frames_remaining > frames {
            self.vad_hold_frames_remaining -= frames;
            self.last_vad_active = true;
        } else {
            self.vad_hold_frames_remaining = 0;
            self.last_vad_active = false;
        }

        let target_duck = if duck_enabled && self.last_vad_active {
            duck_level
        } else {
            1.0
        };

        // Bit-transparent fast path when sidetone, voice ducking, and bedtime fade are all
        // inactive and settled within epsilon (avoids soft_limit distortion on full-scale PCM).
        if target_sidetone == 0.0
            && self.smooth_sidetone_level <= 1e-4
            && (target_duck - 1.0).abs() <= 1e-4
            && (self.smooth_duck_gain - 1.0).abs() <= 1e-4
            && (target_bedtime - 1.0).abs() <= 1e-4
            && (self.smooth_bedtime_gain - 1.0).abs() <= 1e-4
        {
            self.smooth_sidetone_level = 0.0;
            self.smooth_duck_gain = 1.0;
            self.smooth_bedtime_gain = 1.0;
            return;
        }

        // Fast attack (40 ms), gentle release (600 ms) for background ducking.
        let attack_coeff = 1.0 - (-1.0 / (VAD_ATTACK_SECS * self.sample_rate)).exp();
        let release_coeff = 1.0 - (-1.0 / (VAD_RELEASE_SECS * self.sample_rate)).exp();
        let bedtime_coeff = 1.0 - (-1.0 / (BEDTIME_SLEW_SECS * self.sample_rate)).exp();

        let mic_len = mic_pcm.map_or(0, |m| m.len());

        for f in 0..frames {
            let duck_coeff = if target_duck < self.smooth_duck_gain {
                attack_coeff
            } else {
                release_coeff
            };
            self.smooth_duck_gain += (target_duck - self.smooth_duck_gain) * duck_coeff;
            self.smooth_sidetone_level +=
                (target_sidetone - self.smooth_sidetone_level) * attack_coeff;
            self.smooth_bedtime_gain += (target_bedtime - self.smooth_bedtime_gain) * bedtime_coeff;

            let bg_gain = self.smooth_duck_gain * self.smooth_bedtime_gain;
            let mut l = (output[f * CHANNELS] as f32 / 32768.0) * bg_gain;
            let mut r = (output[f * CHANNELS + 1] as f32 / 32768.0) * bg_gain;

            if self.smooth_sidetone_level > 1e-4 {
                if let Some(mic) = mic_pcm {
                    let idx = f * CHANNELS;
                    if idx + 1 < mic_len {
                        let ml = mic[idx] as f32 / 32768.0;
                        let mr = mic[idx + 1] as f32 / 32768.0;
                        // Mix mono-summed desk mic cleanly into both ears, attenuated by bedtime fade too.
                        let mono_mic =
                            0.5 * (ml + mr) * self.smooth_sidetone_level * self.smooth_bedtime_gain;
                        l += mono_mic;
                        r += mono_mic;
                    }
                }
            }

            output[f * CHANNELS] = f32_to_i16(soft_limit(l));
            output[f * CHANNELS + 1] = f32_to_i16(soft_limit(r));
        }
    }
}

/// Real-time lock-free USB mic sidetone, VAD auto-duck, and bedtime fade processor.
pub struct SidetoneAndDuckProcessor {
    dsp: SidetoneDsp,
    mic_consumer: Option<AudioConsumer>,
    mic_scratch: Vec<i16>,
}

impl Default for SidetoneAndDuckProcessor {
    fn default() -> Self {
        Self::new(SAMPLE_RATE)
    }
}

impl SidetoneAndDuckProcessor {
    pub fn new(sample_rate: u32) -> Self {
        Self::with_control(sample_rate, SidetoneControl::new())
    }

    pub fn with_control(sample_rate: u32, control: SidetoneControl) -> Self {
        Self {
            dsp: SidetoneDsp {
                sample_rate: sample_rate.max(8_000) as f32,
                control,
                smooth_duck_gain: 1.0,
                smooth_sidetone_level: 0.0,
                smooth_bedtime_gain: 1.0,
                last_vad_active: false,
                vad_hold_frames_remaining: 0,
            },
            mic_consumer: None,
            mic_scratch: vec![0i16; FRAME_SAMPLES],
        }
    }

    /// Attaches a lock-free paired desktop microphone [`AudioConsumer`] tap.
    pub fn attach_mic_consumer(&mut self, consumer: AudioConsumer) {
        self.mic_consumer = Some(consumer);
    }

    /// Detaches any paired desktop microphone tap.
    pub fn detach_mic_consumer(&mut self) {
        self.mic_consumer = None;
    }

    pub fn control(&self) -> SidetoneControl {
        self.dsp.control.clone()
    }

    pub const fn is_vad_active(&self) -> bool {
        self.dsp.last_vad_active
    }

    pub const fn current_duck_gain(&self) -> f32 {
        self.dsp.smooth_duck_gain
    }

    pub const fn current_bedtime_gain(&self) -> f32 {
        self.dsp.smooth_bedtime_gain
    }

    /// Resets smoothing envelopes (call on `AVDTP SUSPEND` flush).
    pub fn reset(&mut self) {
        if let Some(c) = self.mic_consumer.as_mut() {
            let _ = c.clear();
        }
        self.dsp.smooth_duck_gain = 1.0;
        self.dsp.smooth_sidetone_level = 0.0;
        self.dsp.smooth_bedtime_gain = self.dsp.control.bedtime_fade_gain();
        self.dsp.last_vad_active = false;
        self.dsp.vad_hold_frames_remaining = 0;
    }

    /// Processes an interleaved stereo `i16` output frame using any attached lock-free mic ring.
    pub fn process_i16_in_place(&mut self, output: &mut [i16]) {
        let needed = output.len();
        if self.mic_scratch.len() < needed {
            self.mic_scratch.resize(needed, 0);
        }
        let has_mic = if let Some(consumer) = self.mic_consumer.as_mut() {
            if consumer.available_samples() >= needed {
                consumer.pop_exact(&mut self.mic_scratch[..needed])
            } else {
                let n = consumer.pop_up_to(&mut self.mic_scratch[..needed]);
                if n > 0 {
                    self.mic_scratch[n..needed].fill(0);
                    true
                } else {
                    false
                }
            }
        } else {
            false
        };

        let mic_slice = has_mic.then_some(&self.mic_scratch[..needed]);
        self.dsp.process_i16_in_place_with_mic(output, mic_slice);
    }

    /// Zero-allocation variant accepting an explicit paired mic PCM slice (stereo `i16`, matching `output.len()`).
    pub fn process_i16_in_place_with_mic(&mut self, output: &mut [i16], mic_pcm: Option<&[i16]>) {
        self.dsp.process_i16_in_place_with_mic(output, mic_pcm);
    }
}

/// Lightweight RMS + speech-band zero-crossing Voice Activity Detector.
/// Accepts signals exceeding `rms_threshold` whose zero-crossing frequency sits within human
/// voice fundamentals & formants (`70 Hz .. 5500 Hz`), rejecting pure DC offset or ultrasonic hiss.
pub fn detect_voice_activity(mic_pcm: &[i16], sample_rate: f32, rms_threshold: f32) -> bool {
    let frames = mic_pcm.len() / CHANNELS;
    if frames < 16 {
        return false;
    }

    let mut sum_sq = 0.0f64;
    let mut prev = 0.0f32;
    let mut crossings = 0usize;
    for f in 0..frames {
        let s = 0.5 * (mic_pcm[f * CHANNELS] as f32 + mic_pcm[f * CHANNELS + 1] as f32) / 32768.0;
        sum_sq += (s as f64) * (s as f64);
        if f > 0 && ((prev >= 0.0 && s < 0.0) || (prev < 0.0 && s >= 0.0)) {
            crossings += 1;
        }
        prev = s;
    }

    let rms = (sum_sq / frames as f64).sqrt() as f32;
    if rms < rms_threshold {
        return false;
    }

    // Approximate dominant zero-crossing frequency: `zcr_hz = (crossings / 2) / duration_s`.
    let duration_s = frames as f32 / sample_rate.max(8_000.0);
    let zcr_hz = (crossings as f32 * 0.5) / duration_s;
    (70.0..=5_500.0).contains(&zcr_hz)
}

#[inline]
fn soft_limit(x: f32) -> f32 {
    if x.abs() <= 0.92 {
        x
    } else {
        x.signum() * (0.92 + 0.08 * ((x.abs() - 0.92) / 0.08).tanh())
    }
}

#[cfg(test)]
mod tests {
    use std::f32::consts::PI;

    use super::*;
    use crate::ring::{AudioRingBuffer, FRAME_SAMPLES_PER_CHANNEL};

    fn make_tone(freq_hz: f32, amp: f32) -> Vec<i16> {
        let mut out = vec![0i16; FRAME_SAMPLES];
        for i in 0..FRAME_SAMPLES_PER_CHANNEL {
            let s = f32_to_i16((2.0 * PI * freq_hz * i as f32 / SAMPLE_RATE as f32).sin() * amp);
            out[2 * i] = s;
            out[2 * i + 1] = s;
        }
        out
    }

    fn rms_norm(pcm: &[i16]) -> f32 {
        let sum: f64 = pcm
            .iter()
            .map(|&s| {
                let v = s as f64 / 32768.0;
                v * v
            })
            .sum();
        (sum / pcm.len().max(1) as f64).sqrt() as f32
    }

    #[test]
    fn sidetone_mixes_mic_without_clipping() {
        let (mut mic_tx, mic_rx) = AudioRingBuffer::with_duration_ms(100);
        let mut proc = SidetoneAndDuckProcessor::new(SAMPLE_RATE);
        proc.attach_mic_consumer(mic_rx);
        let ctrl = proc.control();
        ctrl.set_sidetone_enabled(true);
        ctrl.set_sidetone_level(0.5);

        let voice = make_tone(300.0, 0.6);
        let mut out = vec![0i16; FRAME_SAMPLES];
        for _ in 0..10 {
            mic_tx.push_i16(&voice);
            out.fill(0);
            proc.process_i16_in_place(&mut out);
        }
        let r = rms_norm(&out);
        assert!(r > 0.15 && r < 0.35, "expected mixed sidetone RMS, got {r}");
    }

    #[test]
    fn vad_auto_ducks_fast_to_25_percent_and_releases_gently() {
        let mut proc = SidetoneAndDuckProcessor::new(SAMPLE_RATE);
        let ctrl = proc.control();
        ctrl.set_voice_duck_enabled(true);
        ctrl.set_voice_duck_level(0.25);

        let music = make_tone(1_000.0, 0.5);
        let speech = make_tone(280.0, 0.25);
        let silence = vec![0i16; FRAME_SAMPLES];

        // Feed 15 frames (150 ms) of active speech -> background ducks near 0.25.
        let mut buf;
        for _ in 0..15 {
            buf = music.clone();
            proc.process_i16_in_place_with_mic(&mut buf, Some(&speech));
        }
        assert!(proc.is_vad_active());
        assert!(
            proc.current_duck_gain() < 0.32,
            "expected duck gain near 0.25, got {:.3}",
            proc.current_duck_gain()
        );

        // Stop speaking for 200 ms -> gentle 600 ms release is still rising smoothly (not instant snap!).
        for _ in 0..20 {
            buf = music.clone();
            proc.process_i16_in_place_with_mic(&mut buf, Some(&silence));
        }
        assert!(proc.current_duck_gain() < 0.75);

        // After 2.5 s of silence -> restored close to 1.0.
        for _ in 0..250 {
            buf = music.clone();
            proc.process_i16_in_place_with_mic(&mut buf, Some(&silence));
        }
        assert!(proc.current_duck_gain() > 0.95);
    }

    #[test]
    fn bedtime_fade_gain_ramps_output_to_silence() {
        let mut proc = SidetoneAndDuckProcessor::new(SAMPLE_RATE);
        let ctrl = proc.control();
        let music = make_tone(440.0, 0.6);

        ctrl.set_bedtime_fade_gain(0.0);
        let mut buf = music.clone();
        for _ in 0..20 {
            buf = music.clone();
            proc.process_i16_in_place_with_mic(&mut buf, None);
        }
        assert!(rms_norm(&buf) < 0.005);
    }

    #[test]
    fn inactive_sidetone_and_duck_is_bit_transparent_at_full_scale() {
        let mut proc = SidetoneAndDuckProcessor::new(SAMPLE_RATE);
        let original = vec![i16::MAX, i16::MIN, 32_000, -32_000, 30_500, -30_500, 0, 1];
        let mut buf = original.clone();
        proc.process_i16_in_place_with_mic(&mut buf, None);
        assert_eq!(buf, original);
    }
}
