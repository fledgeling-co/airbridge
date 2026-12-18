//! Pure-Rust low-latency (`< 2 ms`) binaural spatializer and post-processing stage
//! operating on `48 kHz` stereo PCM (`480`-frame / `10 ms`) buffers before Bluetooth encoding.
//!
//! Acoustic model (100% clean-room):
//! - Virtual stereo monitor speakers at `±30°` azimuth (`Fixed`), dynamically counter-rotated
//!   by live lock-free head orientation (`HeadTracked`) so the soundstage stays anchored to
//!   the monitor.
//! - Woodworth-Schlosberg spherical-head Interaural Time Difference (ITD, `<= 0.66 ms` max lag)
//!   implemented with a fractional-delay ring buffer (`< 1 ms` latency).
//! - Brown-Duda first-order spherical-head shadowing filter (ILD) with smooth per-sample
//!   parameter slewing to prevent clicks or zipper noise during fast head turns.
//! - Subtle short early reflections (`1.1 ms` & `1.7 ms`, LP-damped) for natural out-of-head
//!   externalization while keeping total added latency strictly under `2 ms`.
//! - Always-available post-processing stage:
//!   - Single-Bud Automatic Mono Downmix (`mono_downmix`) with smooth crossfade
//!   - Click-free L/R Channel Balance (`-1.0..=1.0`)
//!   - Push-to-Transparency smooth gain ducking (`100%` <-> `15%` over `~20 ms`)
//!   - Double-spatialization bypass flag (`bypass_for_os_spatial`) when Windows Spatial Sound
//!     (Dolby Atmos / Windows Sonic / DTS:X) is active.

use std::f32::consts::PI;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::Arc;

pub use airbridge_protocol::motion::EulerAngles;
pub use airbridge_protocol::types::SpatialAudioMode as SpatialMode;

use crate::ring::{f32_to_i16, CHANNELS, SAMPLE_RATE};

/// Maximum algorithmic delay of the ITD + early-reflection network in milliseconds (`1.75 ms < 2 ms`).
pub const MAX_SPATIAL_LATENCY_MS: f32 = 1.75;

/// Target linear gain during Push-to-Transparency ducking (`15%`).
pub const PUSH_TO_TRANSPARENCY_DUCK_GAIN: f32 = 0.15;

/// Virtual loudspeaker half-angle in degrees (`±30°` stereo monitor stage).
const VIRTUAL_SPEAKER_AZIMUTH_DEG: f32 = 30.0;

/// Spherical head radius in meters (`8.75 cm`, classic Woodworth / Brown-Duda constant).
const HEAD_RADIUS_M: f32 = 0.0875;
/// Speed of sound in air at room temperature (m/s).
const SPEED_OF_SOUND_MPS: f32 = 343.0;

/// Delay buffer size (power of two >= 128 samples = `2.67 ms` @ 48 kHz).
const DELAY_BUF_LEN: usize = 128;
const DELAY_BUF_MASK: usize = DELAY_BUF_LEN - 1;

/// Early reflection tap offsets at 48 kHz (`~1.10 ms` and `~1.67 ms`, strictly `< 2 ms`).
const ER_TAP1_SAMPLES: usize = 53;
const ER_TAP2_SAMPLES: usize = 80;

const fn mode_to_u8(mode: SpatialMode) -> u8 {
    match mode {
        SpatialMode::Off => 0,
        SpatialMode::Fixed => 1,
        SpatialMode::HeadTracked => 2,
    }
}

const fn mode_from_u8(v: u8) -> SpatialMode {
    match v {
        1 => SpatialMode::Fixed,
        2 => SpatialMode::HeadTracked,
        _ => SpatialMode::Off,
    }
}

/// Type alias matching [`airbridge_protocol::motion::EulerAngles`].
pub type SpatialPose = EulerAngles;

/// Lock-free atomic control handle shared between the daemon/IMU thread and the audio thread.
#[derive(Debug, Clone)]
pub struct SpatialControl {
    mode: Arc<AtomicU8>,
    yaw_bits: Arc<AtomicU32>,
    pitch_bits: Arc<AtomicU32>,
    roll_bits: Arc<AtomicU32>,
    balance_bits: Arc<AtomicU32>,
    mono_downmix: Arc<AtomicBool>,
    ducking_active: Arc<AtomicBool>,
    bypass_for_os_spatial: Arc<AtomicBool>,
}

impl Default for SpatialControl {
    fn default() -> Self {
        Self::new()
    }
}

impl SpatialControl {
    /// Creates a new lock-free control handle initialized to `Off`, neutral pose, centered balance,
    /// stereo output, and no ducking.
    pub fn new() -> Self {
        Self {
            mode: Arc::new(AtomicU8::new(mode_to_u8(SpatialMode::Off))),
            yaw_bits: Arc::new(AtomicU32::new(0.0f32.to_bits())),
            pitch_bits: Arc::new(AtomicU32::new(0.0f32.to_bits())),
            roll_bits: Arc::new(AtomicU32::new(0.0f32.to_bits())),
            balance_bits: Arc::new(AtomicU32::new(0.0f32.to_bits())),
            mono_downmix: Arc::new(AtomicBool::new(false)),
            ducking_active: Arc::new(AtomicBool::new(false)),
            bypass_for_os_spatial: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn set_mode(&self, mode: SpatialMode) {
        self.mode.store(mode_to_u8(mode), Ordering::Release);
    }

    pub fn mode(&self) -> SpatialMode {
        mode_from_u8(self.mode.load(Ordering::Acquire))
    }

    /// Updates head orientation lock-free from the IMU / motion pipeline.
    pub fn set_pose(&self, pose: SpatialPose) {
        let yaw = wrap_angle_deg(pose.yaw_deg);
        let pitch = if pose.pitch_deg.is_finite() {
            pose.pitch_deg.clamp(-90.0, 90.0)
        } else {
            0.0
        };
        let roll = if pose.roll_deg.is_finite() {
            pose.roll_deg.clamp(-90.0, 90.0)
        } else {
            0.0
        };
        self.yaw_bits.store(yaw.to_bits(), Ordering::Relaxed);
        self.pitch_bits.store(pitch.to_bits(), Ordering::Relaxed);
        self.roll_bits.store(roll.to_bits(), Ordering::Relaxed);
    }

    pub fn pose(&self) -> SpatialPose {
        SpatialPose {
            yaw_deg: f32::from_bits(self.yaw_bits.load(Ordering::Relaxed)),
            pitch_deg: f32::from_bits(self.pitch_bits.load(Ordering::Relaxed)),
            roll_deg: f32::from_bits(self.roll_bits.load(Ordering::Relaxed)),
        }
    }

    /// Sets L/R channel balance in `-1.0..=1.0` (`-1.0` = hard Left, `0.0` = center, `+1.0` = hard Right).
    pub fn set_balance(&self, balance: f32) {
        let clamped = if balance.is_finite() {
            balance.clamp(-1.0, 1.0)
        } else {
            0.0
        };
        self.balance_bits
            .store(clamped.to_bits(), Ordering::Release);
    }

    pub fn balance(&self) -> f32 {
        f32::from_bits(self.balance_bits.load(Ordering::Acquire))
    }

    /// Enables or disables Single-Bud Automatic Mono Downmix.
    pub fn set_mono_downmix(&self, enabled: bool) {
        self.mono_downmix.store(enabled, Ordering::Release);
    }

    pub fn mono_downmix(&self) -> bool {
        self.mono_downmix.load(Ordering::Acquire)
    }

    /// Engages or releases Push-to-Transparency smooth gain ducking (`15%` gain when active).
    pub fn set_ducking_active(&self, active: bool) {
        self.ducking_active.store(active, Ordering::Release);
    }

    pub fn is_ducking_active(&self) -> bool {
        self.ducking_active.load(Ordering::Acquire)
    }

    /// When `true` (e.g. Windows Dolby Atmos / Windows Sonic / DTS:X is active), bypasses the
    /// built-in HRTF binaural stage to prevent double-spatialization while still preserving
    /// L/R balance, mono downmix, and Push-to-Transparency ducking.
    pub fn set_bypass_for_os_spatial(&self, bypass: bool) {
        self.bypass_for_os_spatial.store(bypass, Ordering::Release);
    }

    pub fn is_bypassed_for_os_spatial(&self) -> bool {
        self.bypass_for_os_spatial.load(Ordering::Acquire)
    }
}

/// First-order Brown-Duda spherical head-shadow filter (`H(s) = (alpha*s + w0)/(s + w0)`).
#[derive(Debug, Clone, Default)]
struct HeadShadowFilter {
    x_prev: f32,
    y_prev: f32,
}

impl HeadShadowFilter {
    fn reset(&mut self) {
        self.x_prev = 0.0;
        self.y_prev = 0.0;
    }

    #[inline]
    fn process(&mut self, x: f32, alpha: f32, sample_rate: f32) -> f32 {
        // Bilinear transform of H(s) = (alpha*s + w0)/(s + w0), w0 = 2*c/a (~7840 rad/s).
        let w0 = 2.0 * SPEED_OF_SOUND_MPS / HEAD_RADIUS_M;
        let k = 2.0 * sample_rate;
        let denom = k + w0;
        let b0 = (alpha * k + w0) / denom;
        let b1 = (w0 - alpha * k) / denom;
        let a1 = (w0 - k) / denom;

        let y = b0 * x + b1 * self.x_prev - a1 * self.y_prev;
        self.x_prev = x;
        self.y_prev = y;
        y
    }
}

/// Fractional-sample power-of-two delay line for zero-click sub-millisecond ITD.
#[derive(Debug, Clone)]
struct DelayLine {
    buf: [f32; DELAY_BUF_LEN],
    write_pos: usize,
}

impl Default for DelayLine {
    fn default() -> Self {
        Self {
            buf: [0.0; DELAY_BUF_LEN],
            write_pos: 0,
        }
    }
}

impl DelayLine {
    fn reset(&mut self) {
        self.buf.fill(0.0);
        self.write_pos = 0;
    }

    #[inline]
    fn push(&mut self, sample: f32) {
        self.buf[self.write_pos] = sample;
        self.write_pos = (self.write_pos + 1) & DELAY_BUF_MASK;
    }

    #[inline]
    fn read_fractional(&self, delay_samples: f32) -> f32 {
        let clamped = delay_samples.clamp(0.0, (DELAY_BUF_LEN - 2) as f32);
        let int_d = clamped.floor() as usize;
        let frac = clamped - int_d as f32;
        // Latest written sample is at `(write_pos - 1)`.
        let idx0 = self.write_pos.wrapping_sub(1 + int_d) & DELAY_BUF_MASK;
        let idx1 = self.write_pos.wrapping_sub(2 + int_d) & DELAY_BUF_MASK;
        let s0 = self.buf[idx0];
        let s1 = self.buf[idx1];
        s0 + (s1 - s0) * frac
    }

    #[inline]
    fn read_tap(&self, delay_samples: usize) -> f32 {
        let d = delay_samples.min(DELAY_BUF_LEN - 1);
        let idx = self.write_pos.wrapping_sub(1 + d) & DELAY_BUF_MASK;
        self.buf[idx]
    }
}

/// Real-time pure-Rust binaural spatializer + balance + mono-downmix + ducking processor.
#[derive(Debug)]
pub struct BinauralSpatializer {
    sample_rate: f32,
    control: SpatialControl,
    // Virtual-source delay lines (0 = virtual Left speaker, 1 = virtual Right speaker).
    src_delay: [DelayLine; 2],
    // Four source->ear head-shadow filters: [src][ear].
    shadow: [[HeadShadowFilter; 2]; 2],
    // Subtle one-pole low-pass states for early reflections (L, R).
    er_lp: [f32; 2],
    // Smoothed states to eliminate zipper noise / clicks.
    smooth_yaw_deg: f32,
    smooth_pitch_deg: f32,
    smooth_roll_deg: f32,
    smooth_wet: f32,
    smooth_mono: f32,
    smooth_gain_l: f32,
    smooth_gain_r: f32,
    smooth_duck: f32,
}

impl Default for BinauralSpatializer {
    fn default() -> Self {
        Self::new(SAMPLE_RATE)
    }
}

impl BinauralSpatializer {
    /// Creates a new [`BinauralSpatializer`] configured for `sample_rate` (normally `48_000 Hz`).
    pub fn new(sample_rate: u32) -> Self {
        Self::with_control(sample_rate, SpatialControl::new())
    }

    /// Creates a new [`BinauralSpatializer`] bound to an existing [`SpatialControl`] handle.
    pub fn with_control(sample_rate: u32, control: SpatialControl) -> Self {
        Self {
            sample_rate: (sample_rate.max(8_000)) as f32,
            control,
            src_delay: [DelayLine::default(), DelayLine::default()],
            shadow: [
                [HeadShadowFilter::default(), HeadShadowFilter::default()],
                [HeadShadowFilter::default(), HeadShadowFilter::default()],
            ],
            er_lp: [0.0; 2],
            smooth_yaw_deg: 0.0,
            smooth_pitch_deg: 0.0,
            smooth_roll_deg: 0.0,
            smooth_wet: 0.0,
            smooth_mono: 0.0,
            smooth_gain_l: 1.0,
            smooth_gain_r: 1.0,
            smooth_duck: 1.0,
        }
    }

    /// Returns a cloneable lock-free [`SpatialControl`] handle.
    pub fn control(&self) -> SpatialControl {
        self.control.clone()
    }

    /// Returns the effective mode after applying the OS spatial double-spatialization guard.
    pub fn effective_mode(&self) -> SpatialMode {
        if self.control.is_bypassed_for_os_spatial() {
            SpatialMode::Off
        } else {
            self.control.mode()
        }
    }

    /// Returns the current smoothed ducking gain (`0.15..=1.0`).
    pub const fn current_duck_gain(&self) -> f32 {
        self.smooth_duck
    }

    /// Resets delay lines, filter states, and slewers (call on `AVDTP SUSPEND` flush).
    pub fn reset(&mut self) {
        for d in &mut self.src_delay {
            d.reset();
        }
        for pair in &mut self.shadow {
            for f in pair {
                f.reset();
            }
        }
        self.er_lp = [0.0; 2];
    }

    /// Processes an interleaved stereo `i16` PCM buffer in-place (typically `960` samples = `10 ms`).
    pub fn process_i16_in_place(&mut self, pcm: &mut [i16]) {
        let frames = pcm.len() / CHANNELS;
        if frames == 0 {
            return;
        }

        let eff_mode = self.effective_mode();
        let target_pose = match eff_mode {
            SpatialMode::HeadTracked => self.control.pose(),
            SpatialMode::Fixed | SpatialMode::Off => SpatialPose::default(),
        };
        let target_wet = if eff_mode == SpatialMode::Off {
            0.0
        } else {
            1.0
        };
        let target_mono = if self.control.mono_downmix() {
            1.0
        } else {
            0.0
        };
        let balance = self.control.balance();
        let (target_gain_l, target_gain_r) = balance_gains(balance);
        let target_duck = if self.control.is_ducking_active() {
            PUSH_TO_TRANSPARENCY_DUCK_GAIN
        } else {
            1.0
        };

        // Bit-transparent fast path when spatialization, mono downmix, balance, and ducking are
        // all inactive and settled within epsilon (avoids soft_limit distortion on full-scale PCM).
        if target_wet == 0.0
            && target_mono == 0.0
            && (target_gain_l - 1.0).abs() <= 1e-4
            && (target_gain_r - 1.0).abs() <= 1e-4
            && (target_duck - 1.0).abs() <= 1e-4
            && self.smooth_wet <= 1e-4
            && self.smooth_mono <= 1e-4
            && (self.smooth_gain_l - 1.0).abs() <= 1e-4
            && (self.smooth_gain_r - 1.0).abs() <= 1e-4
            && (self.smooth_duck - 1.0).abs() <= 1e-4
        {
            self.smooth_wet = 0.0;
            self.smooth_mono = 0.0;
            self.smooth_gain_l = 1.0;
            self.smooth_gain_r = 1.0;
            self.smooth_duck = 1.0;
            for f in 0..frames {
                let dry_l = pcm[f * CHANNELS] as f32 / 32768.0;
                let dry_r = pcm[f * CHANNELS + 1] as f32 / 32768.0;
                self.src_delay[0].push(dry_l);
                self.src_delay[1].push(dry_r);
            }
            return;
        }

        // Per-sample smoothing coefficients:
        // - ~6 ms time constant for pose, balance, wet, mono crossfade
        // - ~20 ms ramp (~1500 Hz / 48k -> tau ~6 ms, settles to <1% in ~20 ms) for ducking
        let slew_fast = 1.0 - (-1.0 / (0.005 * self.sample_rate)).exp();
        let slew_duck = 1.0 - (-1.0 / (0.0065 * self.sample_rate)).exp();
        let er_lp_coeff = 0.25f32; // Gentle damping of early reflections (~2 kHz roll-off).

        for f in 0..frames {
            let dry_l = pcm[f * CHANNELS] as f32 / 32768.0;
            let dry_r = pcm[f * CHANNELS + 1] as f32 / 32768.0;

            self.smooth_yaw_deg +=
                shortest_angle_delta_deg(self.smooth_yaw_deg, target_pose.yaw_deg) * slew_fast;
            self.smooth_pitch_deg += (target_pose.pitch_deg - self.smooth_pitch_deg) * slew_fast;
            self.smooth_roll_deg += (target_pose.roll_deg - self.smooth_roll_deg) * slew_fast;
            self.smooth_wet += (target_wet - self.smooth_wet) * slew_fast;
            self.smooth_mono += (target_mono - self.smooth_mono) * slew_fast;
            self.smooth_gain_l += (target_gain_l - self.smooth_gain_l) * slew_fast;
            self.smooth_gain_r += (target_gain_r - self.smooth_gain_r) * slew_fast;
            self.smooth_duck += (target_duck - self.smooth_duck) * slew_duck;

            // Push dry inputs into delay lines continuously so enabling/disabling spatial is glitch-free.
            self.src_delay[0].push(dry_l);
            self.src_delay[1].push(dry_r);

            let (mut out_l, mut out_r) = if self.smooth_wet > 1e-4 {
                // Relative azimuth of virtual L (-30°) and R (+30°) monitor speakers.
                let az_l_deg = wrap_angle_deg(-VIRTUAL_SPEAKER_AZIMUTH_DEG - self.smooth_yaw_deg);
                let az_r_deg = wrap_angle_deg(VIRTUAL_SPEAKER_AZIMUTH_DEG - self.smooth_yaw_deg);

                // Pitch gently modulates brightness/presence (pinna cue, ±12%).
                let pitch_trim = 1.0 + (self.smooth_pitch_deg / 90.0) * 0.12;
                // Subtle roll ear-tilt balance trim (±8%).
                let roll_trim = (self.smooth_roll_deg / 90.0) * 0.08;

                let (l_from_vl, r_from_vl) =
                    self.render_virtual_source(0, az_l_deg, pitch_trim, roll_trim);
                let (l_from_vr, r_from_vr) =
                    self.render_virtual_source(1, az_r_deg, pitch_trim, roll_trim);

                // Subtle LP-damped early reflections (< 1.7 ms) for natural out-of-head space.
                let er_l_raw = 0.12 * self.src_delay[1].read_tap(ER_TAP1_SAMPLES)
                    + 0.08 * self.src_delay[0].read_tap(ER_TAP2_SAMPLES);
                let er_r_raw = 0.12 * self.src_delay[0].read_tap(ER_TAP1_SAMPLES)
                    + 0.08 * self.src_delay[1].read_tap(ER_TAP2_SAMPLES);
                self.er_lp[0] += er_lp_coeff * (er_l_raw - self.er_lp[0]);
                self.er_lp[1] += er_lp_coeff * (er_r_raw - self.er_lp[1]);

                // Energy-preserving normalization across direct + cross-feed paths.
                let wet_l = (l_from_vl + l_from_vr) * 0.78 + self.er_lp[0] * 0.45;
                let wet_r = (r_from_vl + r_from_vr) * 0.78 + self.er_lp[1] * 0.45;

                let w = self.smooth_wet;
                (dry_l * (1.0 - w) + wet_l * w, dry_r * (1.0 - w) + wet_r * w)
            } else {
                (dry_l, dry_r)
            };

            // Single-Bud Automatic Mono Downmix (smooth crossfade).
            if self.smooth_mono > 1e-4 {
                let mono = 0.5 * (out_l + out_r);
                let m = self.smooth_mono;
                out_l = out_l * (1.0 - m) + mono * m;
                out_r = out_r * (1.0 - m) + mono * m;
            }

            // L/R balance + Push-to-Transparency smooth ducking gain.
            out_l *= self.smooth_gain_l * self.smooth_duck;
            out_r *= self.smooth_gain_r * self.smooth_duck;

            pcm[f * CHANNELS] = f32_to_i16(soft_limit(out_l));
            pcm[f * CHANNELS + 1] = f32_to_i16(soft_limit(out_r));
        }
    }

    #[inline]
    fn render_virtual_source(
        &mut self,
        src_idx: usize,
        azimuth_deg: f32,
        pitch_trim: f32,
        roll_trim: f32,
    ) -> (f32, f32) {
        let theta = azimuth_deg.to_radians();
        // Woodworth-Schlosberg ITD (positive = source is to the right -> left ear delayed).
        let itd_sec = woodworth_itd_seconds(theta);
        let itd_samples = itd_sec * self.sample_rate;
        let (delay_l, delay_r) = if itd_samples >= 0.0 {
            (itd_samples, 0.0)
        } else {
            (0.0, -itd_samples)
        };

        let sample_l = self.src_delay[src_idx].read_fractional(delay_l);
        let sample_r = self.src_delay[src_idx].read_fractional(delay_r);

        // Angle relative to each ear axis (-90° = left ear, +90° = right ear).
        // `cos(theta - ear_angle)` is +1.0 directly facing the ear and -1.0 directly opposite.
        let cos_left = (theta + PI * 0.5).cos();
        let cos_right = (theta - PI * 0.5).cos();

        // Brown-Duda spherical head-shadow parameter alpha in `[0.12, 1.88]`.
        let alpha_min = 0.14f32;
        let alpha_l = (1.0 + 0.5 * alpha_min) + (1.0 - 0.5 * alpha_min) * cos_left;
        let alpha_r = (1.0 + 0.5 * alpha_min) + (1.0 - 0.5 * alpha_min) * cos_right;

        // Broadband ILD attenuation (stronger on shadowed contralateral ear, mild rear darkening).
        let front_back = 0.90 + 0.10 * theta.cos();
        let ild_l = (0.64 + 0.36 * cos_left) * front_back * pitch_trim * (1.0 - roll_trim);
        let ild_r = (0.64 + 0.36 * cos_right) * front_back * pitch_trim * (1.0 + roll_trim);

        let filt_l = self.shadow[src_idx][0].process(sample_l, alpha_l, self.sample_rate) * ild_l;
        let filt_r = self.shadow[src_idx][1].process(sample_r, alpha_r, self.sample_rate) * ild_r;
        (filt_l, filt_r)
    }
}

/// Woodworth-Schlosberg spherical-head ITD formula in seconds (`-0.66 ms .. +0.66 ms`).
/// Positive azimuth (`theta > 0`) means the source is to the right of center, delaying the left ear.
#[inline]
pub fn woodworth_itd_seconds(theta_rad: f32) -> f32 {
    let sign = if theta_rad >= 0.0 { 1.0 } else { -1.0 };
    let abs_t = theta_rad.abs().min(PI);
    // Fold rear hemisphere symmetrically around ±pi/2.
    let phi = if abs_t <= PI * 0.5 { abs_t } else { PI - abs_t };
    sign * (HEAD_RADIUS_M / SPEED_OF_SOUND_MPS) * (phi + phi.sin())
}

#[inline]
fn balance_gains(balance: f32) -> (f32, f32) {
    let b = balance.clamp(-1.0, 1.0);
    if b < 0.0 {
        (1.0, 1.0 + b)
    } else {
        (1.0 - b, 1.0)
    }
}

#[inline]
fn wrap_angle_deg(deg: f32) -> f32 {
    if !deg.is_finite() {
        return 0.0;
    }
    (deg + 180.0).rem_euclid(360.0) - 180.0
}

#[inline]
fn shortest_angle_delta_deg(from: f32, to: f32) -> f32 {
    wrap_angle_deg(to - from)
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
    use super::*;
    use crate::ring::{FRAME_SAMPLES, FRAME_SAMPLES_PER_CHANNEL};

    fn stereo_sine(amp_l: f32, amp_r: f32, freq_hz: f32, frames: usize) -> Vec<i16> {
        let mut out = vec![0i16; frames * CHANNELS];
        for i in 0..frames {
            let s = (2.0 * PI * freq_hz * i as f32 / SAMPLE_RATE as f32).sin();
            out[2 * i] = f32_to_i16(s * amp_l);
            out[2 * i + 1] = f32_to_i16(s * amp_r);
        }
        out
    }

    fn channel_rms(pcm: &[i16], ch: usize) -> f32 {
        let frames = pcm.len() / CHANNELS;
        let sum: f64 = (0..frames)
            .map(|f| {
                let v = pcm[f * CHANNELS + ch] as f64 / 32768.0;
                v * v
            })
            .sum();
        (sum / frames.max(1) as f64).sqrt() as f32
    }

    #[test]
    fn off_mode_is_bit_transparent_at_neutral_settings() {
        let mut sp = BinauralSpatializer::new(SAMPLE_RATE);
        let mut original = stereo_sine(0.5, 0.25, 1000.0, FRAME_SAMPLES_PER_CHANNEL);
        original[0] = i16::MAX;
        original[1] = i16::MIN;
        original[2] = 32_000;
        original[3] = -32_000;
        let mut buf = original.clone();
        sp.process_i16_in_place(&mut buf);
        assert_eq!(buf, original);
    }

    #[test]
    fn head_tracked_yaw_rotates_monitor_soundstage_toward_opposite_ear() {
        let mut sp = BinauralSpatializer::new(SAMPLE_RATE);
        let ctrl = sp.control();
        ctrl.set_mode(SpatialMode::HeadTracked);
        // User turns head +60° to the RIGHT -> virtual monitor stays in front (now 60° to the user's LEFT!).
        ctrl.set_pose(SpatialPose {
            yaw_deg: 60.0,
            pitch_deg: 0.0,
            roll_deg: 0.0,
        });

        let mut buf = vec![0i16; FRAME_SAMPLES];
        // Settle slewers over 5 ticks (50 ms) with centered stereo 2.5 kHz signal.
        for _ in 0..5 {
            buf = stereo_sine(0.45, 0.45, 2500.0, FRAME_SAMPLES_PER_CHANNEL);
            sp.process_i16_in_place(&mut buf);
        }
        let rms_l = channel_rms(&buf, 0);
        let rms_r = channel_rms(&buf, 1);
        assert!(
            rms_l > rms_r * 1.35,
            "turning head right must shift front monitor energy into left ear: L={rms_l:.4}, R={rms_r:.4}"
        );
    }

    #[test]
    fn mono_downmix_merges_single_channel_to_both_ears() {
        let mut sp = BinauralSpatializer::new(SAMPLE_RATE);
        sp.control().set_mono_downmix(true);

        let mut buf = vec![0i16; FRAME_SAMPLES];
        for _ in 0..5 {
            // Audio present ONLY on Left channel.
            buf = stereo_sine(0.6, 0.0, 1000.0, FRAME_SAMPLES_PER_CHANNEL);
            sp.process_i16_in_place(&mut buf);
        }
        let rms_l = channel_rms(&buf, 0);
        let rms_r = channel_rms(&buf, 1);
        assert!((rms_l - rms_r).abs() < 0.005);
        assert!(rms_r > 0.15);
    }

    #[test]
    fn lr_balance_attenuates_opposite_channel() {
        let mut sp = BinauralSpatializer::new(SAMPLE_RATE);
        sp.control().set_balance(-1.0); // Hard left

        let mut buf = vec![0i16; FRAME_SAMPLES];
        for _ in 0..6 {
            buf = stereo_sine(0.5, 0.5, 1000.0, FRAME_SAMPLES_PER_CHANNEL);
            sp.process_i16_in_place(&mut buf);
        }
        assert!(channel_rms(&buf, 0) > 0.30);
        assert!(channel_rms(&buf, 1) < 0.01);
    }

    #[test]
    fn push_to_transparency_ducks_smoothly_to_15_percent_and_restores() {
        let mut sp = BinauralSpatializer::new(SAMPLE_RATE);
        let ctrl = sp.control();

        let ref_buf = stereo_sine(0.6, 0.6, 1000.0, FRAME_SAMPLES_PER_CHANNEL);
        let ref_rms = channel_rms(&ref_buf, 0);

        ctrl.set_ducking_active(true);
        let mut ducked = vec![0i16; FRAME_SAMPLES];
        for _ in 0..8 {
            ducked = ref_buf.clone();
            sp.process_i16_in_place(&mut ducked);
        }
        let duck_ratio = channel_rms(&ducked, 0) / ref_rms;
        assert!(
            (duck_ratio - PUSH_TO_TRANSPARENCY_DUCK_GAIN).abs() < 0.02,
            "expected ~0.15 duck gain, got {duck_ratio:.4}"
        );

        // Release Push-to-Transparency -> restores cleanly to ~1.0.
        ctrl.set_ducking_active(false);
        let mut restored = vec![0i16; FRAME_SAMPLES];
        for _ in 0..8 {
            restored = ref_buf.clone();
            sp.process_i16_in_place(&mut restored);
        }
        let restore_ratio = channel_rms(&restored, 0) / ref_rms;
        assert!(
            (restore_ratio - 1.0).abs() < 0.02,
            "expected ~1.0 restored gain, got {restore_ratio:.4}"
        );
    }

    #[test]
    fn os_spatial_bypass_prevents_double_spatialization() {
        let mut sp = BinauralSpatializer::new(SAMPLE_RATE);
        let ctrl = sp.control();
        ctrl.set_mode(SpatialMode::Fixed);
        assert_eq!(sp.effective_mode(), SpatialMode::Fixed);

        ctrl.set_bypass_for_os_spatial(true);
        assert_eq!(sp.effective_mode(), SpatialMode::Off);

        // Output stays dry even though requested mode is Fixed.
        let orig = stereo_sine(0.5, 0.0, 1000.0, FRAME_SAMPLES_PER_CHANNEL);
        let mut out = orig.clone();
        sp.process_i16_in_place(&mut out);
        assert_eq!(out, orig);
    }

    #[test]
    fn woodworth_itd_is_sub_millisecond_and_antisymmetric() {
        const _: () = assert!(MAX_SPATIAL_LATENCY_MS < 2.0);
        let right_90 = woodworth_itd_seconds(PI * 0.5) * 1000.0;
        let left_90 = woodworth_itd_seconds(-PI * 0.5) * 1000.0;
        assert!((right_90 + left_90).abs() < 1e-6);
        assert!(right_90 > 0.5 && right_90 < 0.75);
    }

    #[test]
    fn wrap_angle_deg_handles_edges_non_finite_and_extreme_values() {
        assert_eq!(wrap_angle_deg(0.0), 0.0);
        assert_eq!(wrap_angle_deg(90.0), 90.0);
        assert_eq!(wrap_angle_deg(-90.0), -90.0);
        assert_eq!(wrap_angle_deg(-180.0), -180.0);
        assert_eq!(wrap_angle_deg(180.0), -180.0);
        assert_eq!(wrap_angle_deg(360.0), 0.0);
        assert_eq!(wrap_angle_deg(-360.0), 0.0);
        assert_eq!(wrap_angle_deg(270.0), -90.0);
        assert_eq!(wrap_angle_deg(-270.0), 90.0);
        assert_eq!(wrap_angle_deg(540.0), -180.0);
        assert_eq!(wrap_angle_deg(f32::NAN), 0.0);
        assert_eq!(wrap_angle_deg(f32::INFINITY), 0.0);
        assert_eq!(wrap_angle_deg(f32::NEG_INFINITY), 0.0);

        for extreme in [1.0e12_f32, -1.0e12_f32, f32::MAX, f32::MIN] {
            let wrapped = wrap_angle_deg(extreme);
            assert!(
                wrapped.is_finite() && (-180.0..=180.0).contains(&wrapped),
                "expected finite angle in [-180, 180] for {extreme}, got {wrapped}"
            );
        }

        let ctrl = SpatialControl::new();
        ctrl.set_pose(SpatialPose {
            yaw_deg: f32::MAX,
            pitch_deg: f32::NAN,
            roll_deg: f32::INFINITY,
        });
        let pose = ctrl.pose();
        assert!(pose.yaw_deg.is_finite() && (-180.0..=180.0).contains(&pose.yaw_deg));
        assert_eq!(pose.pitch_deg, 0.0);
        assert_eq!(pose.roll_deg, 0.0);
    }
}
