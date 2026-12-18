//! Pure-Rust low-latency (`< 0.5 ms`) 10-band RBJ Parametric EQ cascade and smooth soft-knee
//! Late-Night dynamic range compressor operating in-place on `48 kHz` stereo `i16` PCM frames.
//!
//! Zero heap allocations per frame on the real-time audio thread; configuration updates from
//! the daemon/UI use a lock-free atomic generation counter so the audio thread performs only
//! a single `Acquire` atomic load in steady state.

use std::f32::consts::PI;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub use airbridge_protocol::eq::{EqBand, EqConfig, EqPreset, EQ_BAND_COUNT};

use crate::ring::{f32_to_i16, CHANNELS, SAMPLE_RATE};

/// Lock-free-readable EQ control handle shared between daemon/UI and [`ParametricEq`].
#[derive(Debug, Clone)]
pub struct EqControl {
    generation: Arc<AtomicU64>,
    config: Arc<Mutex<EqConfig>>,
}

impl Default for EqControl {
    fn default() -> Self {
        Self::new(EqConfig::default())
    }
}

impl EqControl {
    pub fn new(initial: EqConfig) -> Self {
        Self {
            generation: Arc::new(AtomicU64::new(1)),
            config: Arc::new(Mutex::new(sanitize_config(initial))),
        }
    }

    /// Replaces the active EQ configuration and bumps the generation counter.
    pub fn set_config(&self, config: EqConfig) {
        if let Ok(mut guard) = self.config.lock() {
            *guard = sanitize_config(config);
            drop(guard);
            self.generation.fetch_add(1, Ordering::Release);
        }
    }

    /// Switches immediately to a built-in [`EqPreset`] (enabling EQ unless `Flat` without compressor).
    pub fn set_preset(&self, preset: EqPreset) {
        if let Ok(mut guard) = self.config.lock() {
            guard.apply_preset(preset);
            drop(guard);
            self.generation.fetch_add(1, Ordering::Release);
        }
    }

    /// Updates a single band (`0..10`) and marks preset as `Custom`.
    pub fn set_band(&self, index: usize, band: EqBand) -> bool {
        if index >= EQ_BAND_COUNT {
            return false;
        }
        if let Ok(mut guard) = self.config.lock() {
            guard.bands[index] = band.clamped();
            guard.preset = EqPreset::Custom;
            guard.enabled = true;
            drop(guard);
            self.generation.fetch_add(1, Ordering::Release);
            true
        } else {
            false
        }
    }

    /// Enables or disables the Late-Night soft-knee compressor independently.
    pub fn set_late_night_compressor(&self, enabled: bool) {
        if let Ok(mut guard) = self.config.lock() {
            guard.late_night_compressor = enabled;
            if enabled {
                guard.enabled = true;
            }
            drop(guard);
            self.generation.fetch_add(1, Ordering::Release);
        }
    }

    pub fn set_enabled(&self, enabled: bool) {
        if let Ok(mut guard) = self.config.lock() {
            guard.enabled = enabled;
            drop(guard);
            self.generation.fetch_add(1, Ordering::Release);
        }
    }

    pub fn config(&self) -> EqConfig {
        self.config.lock().map(|g| *g).unwrap_or_default()
    }

    fn try_config(&self) -> Option<EqConfig> {
        self.config.try_lock().ok().map(|g| *g)
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
}

fn sanitize_config(mut cfg: EqConfig) -> EqConfig {
    for band in &mut cfg.bands {
        *band = band.clamped();
    }
    cfg
}

/// Normalized RBJ biquad filter coefficients (`a0 = 1.0`).
#[derive(Debug, Clone, Copy)]
struct BiquadCoeffs {
    b0: f32,
    b1: f32,
    b2: f32,
    a1: f32,
    a2: f32,
    active: bool,
}

impl Default for BiquadCoeffs {
    fn default() -> Self {
        Self::bypass()
    }
}

impl BiquadCoeffs {
    const fn bypass() -> Self {
        Self {
            b0: 1.0,
            b1: 0.0,
            b2: 0.0,
            a1: 0.0,
            a2: 0.0,
            active: false,
        }
    }

    /// Computes RBJ Audio EQ Cookbook coefficients for peaking, low-shelf (band 0), or high-shelf (band 9).
    fn from_band(band: EqBand, band_index: usize, sample_rate: f32) -> Self {
        let b = band.clamped();
        if b.gain_db.abs() < 0.01 {
            return Self::bypass();
        }
        let sr = sample_rate.max(8_000.0);
        let freq = b.freq_hz.clamp(20.0, sr * 0.46);
        let q = b.q.clamp(0.25, 12.0);
        let a = 10.0f32.powf(b.gain_db / 40.0);
        let w0 = 2.0 * PI * freq / sr;
        let cos_w0 = w0.cos();
        let sin_w0 = w0.sin();

        let (b0, b1, b2, a0, a1, a2) = if band_index == 0 {
            // RBJ Low Shelf for sub-bass band 0 (31 Hz).
            let alpha = sin_w0 * 0.5 * ((a + 1.0 / a) * (1.0 / 0.707 - 1.0) + 2.0).max(0.0).sqrt();
            let two_sqrt_a_alpha = 2.0 * a.sqrt() * alpha;
            (
                a * ((a + 1.0) - (a - 1.0) * cos_w0 + two_sqrt_a_alpha),
                2.0 * a * ((a - 1.0) - (a + 1.0) * cos_w0),
                a * ((a + 1.0) - (a - 1.0) * cos_w0 - two_sqrt_a_alpha),
                (a + 1.0) + (a - 1.0) * cos_w0 + two_sqrt_a_alpha,
                -2.0 * ((a - 1.0) + (a + 1.0) * cos_w0),
                (a + 1.0) + (a - 1.0) * cos_w0 - two_sqrt_a_alpha,
            )
        } else if band_index + 1 == EQ_BAND_COUNT {
            // RBJ High Shelf for air band 9 (16 kHz).
            let alpha = sin_w0 * 0.5 * ((a + 1.0 / a) * (1.0 / 0.707 - 1.0) + 2.0).max(0.0).sqrt();
            let two_sqrt_a_alpha = 2.0 * a.sqrt() * alpha;
            (
                a * ((a + 1.0) + (a - 1.0) * cos_w0 + two_sqrt_a_alpha),
                -2.0 * a * ((a - 1.0) + (a + 1.0) * cos_w0),
                a * ((a + 1.0) + (a - 1.0) * cos_w0 - two_sqrt_a_alpha),
                (a + 1.0) - (a - 1.0) * cos_w0 + two_sqrt_a_alpha,
                2.0 * ((a - 1.0) - (a + 1.0) * cos_w0),
                (a + 1.0) - (a - 1.0) * cos_w0 - two_sqrt_a_alpha,
            )
        } else {
            // RBJ Peaking EQ for bands 1..=8.
            let alpha = sin_w0 / (2.0 * q);
            (
                1.0 + alpha * a,
                -2.0 * cos_w0,
                1.0 - alpha * a,
                1.0 + alpha / a,
                -2.0 * cos_w0,
                1.0 - alpha / a,
            )
        };

        let inv_a0 = 1.0 / a0.max(1e-12);
        Self {
            b0: b0 * inv_a0,
            b1: b1 * inv_a0,
            b2: b2 * inv_a0,
            a1: a1 * inv_a0,
            a2: a2 * inv_a0,
            active: true,
        }
    }
}

/// Transposed Direct Form II biquad state for one channel.
#[derive(Debug, Clone, Copy, Default)]
struct BiquadState {
    z1: f32,
    z2: f32,
}

impl BiquadState {
    #[inline]
    fn process(&mut self, x: f32, c: &BiquadCoeffs) -> f32 {
        let y = c.b0 * x + self.z1;
        self.z1 = c.b1 * x - c.a1 * y + self.z2;
        self.z2 = c.b2 * x - c.a2 * y;
        y
    }
}

/// Smooth soft-knee Late-Night dynamic range compressor keeping quiet details audible while
/// taming sudden loud peaks at low listening volume.
#[derive(Debug, Clone)]
pub struct LateNightCompressor {
    sample_rate: f32,
    threshold_db: f32,
    ratio: f32,
    knee_db: f32,
    makeup_gain: f32,
    env: f32,
}

impl LateNightCompressor {
    pub fn new(sample_rate: u32) -> Self {
        Self {
            sample_rate: sample_rate.max(8_000) as f32,
            threshold_db: -18.0,
            ratio: 3.0,
            knee_db: 6.0,
            makeup_gain: 10.0f32.powf(3.0 / 20.0), // +3 dB gentle makeup for low-volume listening
            env: 0.0,
        }
    }

    pub fn reset(&mut self) {
        self.env = 0.0;
    }

    /// Applies stereo-linked soft-knee compression to one stereo sample pair `(l, r)`.
    #[inline]
    pub fn process_stereo_sample(&mut self, l: f32, r: f32) -> (f32, f32) {
        let peak = l.abs().max(r.abs());
        let attack = 1.0 - (-1.0 / (0.008 * self.sample_rate)).exp();
        let release = 1.0 - (-1.0 / (0.120 * self.sample_rate)).exp();
        let coeff = if peak > self.env { attack } else { release };
        self.env += (peak - self.env) * coeff;

        let level_db = if self.env > 1e-6 {
            20.0 * self.env.log10()
        } else {
            -120.0
        };

        let half_knee = 0.5 * self.knee_db;
        let overshoot = level_db - self.threshold_db;
        let reduction_db = if overshoot <= -half_knee {
            0.0
        } else if overshoot >= half_knee {
            overshoot * (1.0 - 1.0 / self.ratio)
        } else {
            // Smooth quadratic soft-knee transition.
            let x = overshoot + half_knee;
            (1.0 - 1.0 / self.ratio) * (x * x) / (2.0 * self.knee_db)
        };

        let gain = 10.0f32.powf(-reduction_db / 20.0) * self.makeup_gain;
        (l * gain, r * gain)
    }
}

/// Real-time 10-band RBJ Parametric EQ + optional [`LateNightCompressor`].
#[derive(Debug)]
pub struct ParametricEq {
    sample_rate: f32,
    control: EqControl,
    seen_generation: u64,
    active_config: EqConfig,
    coeffs: [BiquadCoeffs; EQ_BAND_COUNT],
    states: [[BiquadState; EQ_BAND_COUNT]; CHANNELS],
    has_active_band: bool,
    compressor: LateNightCompressor,
}

impl Default for ParametricEq {
    fn default() -> Self {
        Self::new(SAMPLE_RATE)
    }
}

impl ParametricEq {
    pub fn new(sample_rate: u32) -> Self {
        Self::with_control(sample_rate, EqControl::default())
    }

    pub fn with_control(sample_rate: u32, control: EqControl) -> Self {
        let mut eq = Self {
            sample_rate: sample_rate.max(8_000) as f32,
            control,
            seen_generation: 0,
            active_config: EqConfig::default(),
            coeffs: [BiquadCoeffs::bypass(); EQ_BAND_COUNT],
            states: [[BiquadState::default(); EQ_BAND_COUNT]; CHANNELS],
            has_active_band: false,
            compressor: LateNightCompressor::new(sample_rate),
        };
        eq.sync_from_control();
        eq
    }

    pub fn control(&self) -> EqControl {
        self.control.clone()
    }

    /// Resets biquad delay registers and compressor envelope (call on `AVDTP SUSPEND` flush).
    pub fn reset(&mut self) {
        self.states = [[BiquadState::default(); EQ_BAND_COUNT]; CHANNELS];
        self.compressor.reset();
    }

    /// Returns `true` when EQ & compressor are completely bypassed (bit-transparent fast path).
    pub fn is_bypassed(&mut self) -> bool {
        self.sync_from_control();
        !self.active_config.enabled
            || (!self.has_active_band && !self.active_config.late_night_compressor)
    }

    /// Processes an interleaved stereo `i16` PCM buffer in-place with zero heap allocations.
    pub fn process_i16_in_place(&mut self, pcm: &mut [i16]) {
        self.sync_from_control();
        if !self.active_config.enabled
            || (!self.has_active_band && !self.active_config.late_night_compressor)
        {
            return;
        }

        let frames = pcm.len() / CHANNELS;
        let run_bands = self.has_active_band;
        let run_comp = self.active_config.late_night_compressor;

        for f in 0..frames {
            let mut l = pcm[f * CHANNELS] as f32 / 32768.0;
            let mut r = pcm[f * CHANNELS + 1] as f32 / 32768.0;

            if run_bands {
                for b in 0..EQ_BAND_COUNT {
                    let c = &self.coeffs[b];
                    if c.active {
                        l = self.states[0][b].process(l, c);
                        r = self.states[1][b].process(r, c);
                    }
                }
            }

            if run_comp {
                (l, r) = self.compressor.process_stereo_sample(l, r);
            }

            pcm[f * CHANNELS] = f32_to_i16(soft_limit(l));
            pcm[f * CHANNELS + 1] = f32_to_i16(soft_limit(r));
        }
    }

    #[inline]
    fn sync_from_control(&mut self) {
        let gen = self.control.generation();
        if gen == self.seen_generation {
            return;
        }
        let Some(cfg) = self.control.try_config() else {
            return;
        };
        let mut any_active = false;
        for b in 0..EQ_BAND_COUNT {
            let c = BiquadCoeffs::from_band(cfg.bands[b], b, self.sample_rate);
            if c.active {
                any_active = true;
            }
            self.coeffs[b] = c;
        }
        self.active_config = cfg;
        self.has_active_band = any_active;
        self.seen_generation = gen;
    }
}

#[inline]
fn soft_limit(x: f32) -> f32 {
    if x.abs() <= 0.94 {
        x
    } else {
        x.signum() * (0.94 + 0.06 * ((x.abs() - 0.94) / 0.06).tanh())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ring::{FRAME_SAMPLES, FRAME_SAMPLES_PER_CHANNEL};

    fn sine_frame(freq_hz: f32, amp: f32, phase_start: usize) -> Vec<i16> {
        let mut out = vec![0i16; FRAME_SAMPLES];
        for i in 0..FRAME_SAMPLES_PER_CHANNEL {
            let t = (phase_start + i) as f32 / SAMPLE_RATE as f32;
            let s = f32_to_i16((2.0 * PI * freq_hz * t).sin() * amp);
            out[2 * i] = s;
            out[2 * i + 1] = s;
        }
        out
    }

    fn rms_db(pcm: &[i16]) -> f32 {
        let sum: f64 = pcm
            .iter()
            .map(|&s| {
                let v = s as f64 / 32768.0;
                v * v
            })
            .sum();
        let r = (sum / pcm.len().max(1) as f64).sqrt() as f32;
        20.0 * r.max(1e-6).log10()
    }

    fn measure_gain_db(eq: &mut ParametricEq, freq_hz: f32) -> f32 {
        eq.reset();
        let mut last_in = Vec::new();
        let mut last_out = Vec::new();
        for tick in 0..12 {
            let src = sine_frame(freq_hz, 0.25, tick * FRAME_SAMPLES_PER_CHANNEL);
            let mut dst = src.clone();
            eq.process_i16_in_place(&mut dst);
            last_in = src;
            last_out = dst;
        }
        rms_db(&last_out) - rms_db(&last_in)
    }

    #[test]
    fn flat_or_disabled_eq_is_bit_transparent() {
        let mut eq = ParametricEq::new(SAMPLE_RATE);
        assert!(eq.is_bypassed());
        let orig = sine_frame(1_000.0, 0.5, 0);
        let mut buf = orig.clone();
        eq.process_i16_in_place(&mut buf);
        assert_eq!(buf, orig);
    }

    #[test]
    fn fps_footsteps_boosts_4khz_and_trims_62hz() {
        let mut eq = ParametricEq::new(SAMPLE_RATE);
        eq.control().set_preset(EqPreset::FpsFootsteps);
        assert!(!eq.is_bypassed());

        let g_4k = measure_gain_db(&mut eq, 4_000.0);
        let g_62 = measure_gain_db(&mut eq, 62.0);
        assert!(
            g_4k > 3.5 && g_4k < 6.5,
            "expected FpsFootsteps 4 kHz boost (~+4.5 dB), got {g_4k:.2} dB"
        );
        assert!(
            g_62 < -1.0,
            "expected FpsFootsteps 62 Hz cut (~-2.0 dB), got {g_62:.2} dB"
        );
    }

    #[test]
    fn neutral_audiophile_and_genre_presets_shape_expected_bands() {
        let mut eq = ParametricEq::new(SAMPLE_RATE);

        eq.control().set_preset(EqPreset::Neutral);
        let n_125 = measure_gain_db(&mut eq, 125.0);
        let n_4k = measure_gain_db(&mut eq, 4_000.0);
        assert!(
            n_125 < -0.5,
            "expected Neutral 125 Hz trim, got {n_125:.2} dB"
        );
        assert!(n_4k > 0.5, "expected Neutral 4 kHz lift, got {n_4k:.2} dB");

        eq.control().set_preset(EqPreset::AudiophileReference);
        let a_2k = measure_gain_db(&mut eq, 2_000.0);
        let a_8k = measure_gain_db(&mut eq, 8_000.0);
        assert!(
            a_2k > 0.5,
            "expected AudiophileReference 2 kHz lift, got {a_2k:.2} dB"
        );
        assert!(
            a_8k > 0.5,
            "expected AudiophileReference 8 kHz lift, got {a_8k:.2} dB"
        );

        eq.control().set_preset(EqPreset::Rock);
        let r_62 = measure_gain_db(&mut eq, 62.0);
        let r_4k = measure_gain_db(&mut eq, 4_000.0);
        assert!(r_62 > 1.5, "expected Rock 62 Hz drive, got {r_62:.2} dB");
        assert!(r_4k > 1.5, "expected Rock 4 kHz bite, got {r_4k:.2} dB");
    }

    #[test]
    fn late_night_compressor_tames_loud_peaks_and_lifts_quiet_audio() {
        let mut eq = ParametricEq::new(SAMPLE_RATE);
        eq.control().set_preset(EqPreset::LateNight);

        // Quiet -32 dBFS signal receives gentle +3 dB lift without compression.
        let mut quiet_out = Vec::new();
        let mut quiet_in = Vec::new();
        for tick in 0..15 {
            quiet_in = sine_frame(1_000.0, 0.03, tick * FRAME_SAMPLES_PER_CHANNEL);
            quiet_out = quiet_in.clone();
            eq.process_i16_in_place(&mut quiet_out);
        }
        let quiet_delta = rms_db(&quiet_out) - rms_db(&quiet_in);

        // Loud -3 dBFS signal is compressed down significantly relative to quiet gain!
        eq.reset();
        let mut loud_out = Vec::new();
        let mut loud_in = Vec::new();
        for tick in 0..15 {
            loud_in = sine_frame(1_000.0, 0.75, tick * FRAME_SAMPLES_PER_CHANNEL);
            loud_out = loud_in.clone();
            eq.process_i16_in_place(&mut loud_out);
        }
        let loud_delta = rms_db(&loud_out) - rms_db(&loud_in);
        assert!(
            quiet_delta > loud_delta + 5.0,
            "expected LateNight compressor to narrow dynamic range: quiet={quiet_delta:.2} dB, loud={loud_delta:.2} dB"
        );
    }

    #[test]
    fn sync_from_control_retries_without_blocking_when_contended() {
        let mut eq = ParametricEq::new(SAMPLE_RATE);
        let ctrl = eq.control();
        let before_gen = eq.seen_generation;

        // Simulate a writer updating the config while the mutex is contended.
        let mut guard = ctrl.config.lock().unwrap();
        guard.preset = EqPreset::FpsFootsteps;
        guard.bands = EqPreset::FpsFootsteps.bands();
        guard.enabled = true;
        ctrl.generation.fetch_add(1, Ordering::Release);

        // Must not block (same thread holds mutex) and must retain previous seen_generation.
        let mut frame = sine_frame(4_000.0, 0.25, 0);
        eq.process_i16_in_place(&mut frame);
        assert_eq!(eq.seen_generation, before_gen);

        drop(guard);

        // Next audio frame picks up the pending update cleanly.
        eq.process_i16_in_place(&mut frame);
        assert_eq!(eq.seen_generation, before_gen + 1);
        assert!(!eq.is_bypassed());
    }

    #[test]
    fn set_preset_preserves_resolved_model_and_custom_bands() {
        use airbridge_protocol::eq::AcousticModelProfile;
        let ctrl = EqControl::default();
        let mut cfg = ctrl.config();
        cfg.resolved_model = AcousticModelProfile::AirPodsMax1;
        ctrl.set_config(cfg);

        ctrl.set_preset(EqPreset::FpsFootsteps);
        let snap = ctrl.config();
        assert_eq!(snap.resolved_model, AcousticModelProfile::AirPodsMax1);
        assert_eq!(
            snap.bands,
            EqPreset::FpsFootsteps.bands_for_model(AcousticModelProfile::AirPodsMax1)
        );

        let custom_gain = 4.5f32;
        assert!(ctrl.set_band(0, EqBand::new(31.0, custom_gain, 1.0)));
        ctrl.set_preset(EqPreset::Custom);
        assert!((ctrl.config().bands[0].gain_db - custom_gain).abs() < 0.01);
    }
}
