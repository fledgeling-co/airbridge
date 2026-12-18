//! Clean-room `48 kHz` stereo PCM chime & tactile ear-cue synthesizer.
//!
//! Generates:
//! 1. **"Ping My Bud" escalating locate chime** targeted exclusively to `Left`, `Right`, or `Both`
//!    channels (strict zero on the untargeted ear for single-bud location!).
//! 2. **Subtle directional `15 ms` stereo ear-cue ticks** for Head-Tilt Lean engage (`Left`/`Right`),
//!    release, and `Nod`/`Shake` gesture confirmation.
//! 3. [`ChimeMixer`] for seamlessly overlaying active chimes/cues onto `10 ms` (`480`-frame)
//!    paced PCM frames before Bluetooth encoding.

use std::collections::VecDeque;
use std::f64::consts::PI;

use airbridge_protocol::motion::EulerAngles;
pub use airbridge_protocol::types::PingBudTarget;

use crate::ring::{f32_to_i16, CHANNELS, FRAME_SAMPLES, FRAME_SAMPLES_PER_CHANNEL, SAMPLE_RATE};
use crate::spatial::{BinauralSpatializer, SpatialControl, SpatialMode};

/// Exact frame count per channel for a `15 ms` ear-cue tick at `48 kHz` (`720` stereo frames).
pub const EAR_CUE_FRAMES_PER_CH: usize = 720;
/// Interleaved `i16` sample count for a `15 ms` ear-cue tick (`1440` samples).
pub const EAR_CUE_SAMPLES: usize = EAR_CUE_FRAMES_PER_CH * CHANNELS;

/// Maximum escalation step for "Ping My Bud" (starts gentle at `0`, reaches full locate volume at `4`).
pub const MAX_PING_ESCALATION_STEP: u8 = 4;

/// Type alias matching [`airbridge_protocol::types::PingBudTarget`].
pub type PingTarget = PingBudTarget;

/// Tactile `15 ms` stereo ear-cue variants for Head-Tilt Lean & Head Gesture feedback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EarCueKind {
    /// Directional left-panned crisp tick for Head-Tilt Lean Left engage.
    LeanLeftEngage,
    /// Directional right-panned crisp tick for Head-Tilt Lean Right engage.
    LeanRightEngage,
    /// Soft subtle centered tick for Head-Tilt Lean return to center.
    LeanRelease,
    /// Crisp ascending confirmation cue for Head Nod gesture.
    GestureNodConfirm,
    /// Crisp descending confirmation cue for Head Shake gesture.
    GestureShakeConfirm,
}

/// Generates a single escalating "Ping My Bud" locate cycle (`600 ms` @ `48 kHz` stereo `i16`).
///
/// - `target == PingTarget::Left`: EVERY right-channel sample is strictly `0`.
/// - `target == PingTarget::Right`: EVERY left-channel sample is strictly `0`.
/// - `escalation_step` (`0..=4`) smoothly ramps peak amplitude from `0.24` (ear-safe initial
///   beep) up to `0.88` (high-audibility room locate chime across `2.6 / 3.9 / 5.2 kHz` harmonics).
const PING_CYCLE_FRAMES: usize = (0.60 * SAMPLE_RATE as f64) as usize;
const PING_PULSE_LEN: usize = (0.070 * SAMPLE_RATE as f64) as usize;
const PING_PULSE_STARTS: [usize; 3] = [
    0usize,
    (0.115 * SAMPLE_RATE as f64) as usize,
    (0.230 * SAMPLE_RATE as f64) as usize,
];
const PING_PULSE_BASE_HZ: [f64; 3] = [2637.0_f64, 3136.0_f64, 3520.0_f64];

#[inline]
fn ping_chime_stereo_frame(
    frame_idx: usize,
    target: PingTarget,
    escalation_step: u8,
) -> (i16, i16) {
    for (&start, &f0) in PING_PULSE_STARTS.iter().zip(&PING_PULSE_BASE_HZ) {
        if frame_idx >= start && frame_idx < start + PING_PULSE_LEN {
            let step = escalation_step.min(MAX_PING_ESCALATION_STEP) as f64;
            let peak_amp = 0.24 + (0.88 - 0.24) * (step / MAX_PING_ESCALATION_STEP as f64);
            let sr = SAMPLE_RATE as f64;
            let i = frame_idx - start;
            let f1 = f0 * 1.12;
            let u = i as f64 / PING_PULSE_LEN as f64;
            let t = i as f64 / sr;
            let env = if u < 0.12 {
                0.5 * (1.0 - (PI * u / 0.12).cos())
            } else if u > 0.72 {
                0.5 * (1.0 - (PI * (1.0 - u) / 0.28).cos())
            } else {
                1.0
            };
            let inst_phase = 2.0 * PI * (f0 * t + 0.5 * (f1 - f0) * t * u);
            let sample = peak_amp
                * env
                * (0.68 * inst_phase.sin()
                    + 0.22 * (1.5 * inst_phase).sin()
                    + 0.10 * (2.0 * inst_phase).sin());
            let q = f32_to_i16(sample as f32);
            return match target {
                PingTarget::Left => (q, 0),
                PingTarget::Right => (0, q),
                PingTarget::Both => (q, q),
            };
        }
    }
    (0, 0)
}

pub fn generate_ping_chime(target: PingTarget, escalation_step: u8) -> Vec<i16> {
    let mut pcm = vec![0i16; PING_CYCLE_FRAMES * CHANNELS];
    for frame_idx in 0..PING_CYCLE_FRAMES {
        let (l, r) = ping_chime_stereo_frame(frame_idx, target, escalation_step);
        pcm[frame_idx * CHANNELS] = l;
        pcm[frame_idx * CHANNELS + 1] = r;
    }
    pcm
}

/// Generates a subtle directional `15 ms` (`720` stereo frames = `1440` `i16` samples) ear-cue tick.
pub fn generate_ear_cue(kind: EarCueKind) -> [i16; EAR_CUE_SAMPLES] {
    let sr = SAMPLE_RATE as f64;
    let n = EAR_CUE_FRAMES_PER_CH;
    let mut pcm = [0i16; EAR_CUE_SAMPLES];

    let (f_start, f_end, gain_l, gain_r, base_amp) = match kind {
        EarCueKind::LeanLeftEngage => (1100.0_f64, 1480.0_f64, 1.0_f64, 0.12_f64, 0.16_f64),
        EarCueKind::LeanRightEngage => (1100.0_f64, 1480.0_f64, 0.12_f64, 1.0_f64, 0.16_f64),
        EarCueKind::LeanRelease => (980.0_f64, 760.0_f64, 0.70_f64, 0.70_f64, 0.11_f64),
        EarCueKind::GestureNodConfirm => (1320.0_f64, 1760.0_f64, 0.85_f64, 0.85_f64, 0.15_f64),
        EarCueKind::GestureShakeConfirm => (1320.0_f64, 880.0_f64, 0.85_f64, 0.85_f64, 0.15_f64),
    };

    let dur = n as f64 / sr;
    let mut phase = 0.0_f64;

    for i in 0..n {
        let u = i as f64 / (n - 1) as f64;
        // Raised-cosine window for clean zero endpoints (no click/pop).
        let env = 0.5 * (1.0 - (2.0 * PI * u).cos());
        let freq = f_start + (f_end - f_start) * u;
        phase += 2.0 * PI * freq / sr;
        // Slight second harmonic softens sine purity into a tactile percussive tick.
        let tone = base_amp * env * (0.85 * phase.sin() + 0.15 * (2.0 * phase).sin());
        let _ = dur;

        pcm[i * CHANNELS] = f32_to_i16((tone * gain_l) as f32);
        pcm[i * CHANNELS + 1] = f32_to_i16((tone * gain_r) as f32);
    }

    pcm
}

/// Stateful streaming generator for an escalating "Ping My Bud" locate session.
///
/// Synthesizes frames incrementally with zero heap allocations so it is safe to call from
/// real-time audio callbacks.
#[derive(Debug, Clone)]
pub struct PingSession {
    target: PingTarget,
    escalation_step: u8,
    max_cycles: u8,
    cycles_emitted: u8,
    frame_in_cycle: usize,
    active: bool,
}

impl PingSession {
    /// Starts a new escalating ping session (default `5` cycles, ~`3.0 s` total).
    pub fn start(target: PingTarget, max_cycles: u8) -> Self {
        let max_c = max_cycles.max(1);
        Self {
            target,
            escalation_step: 0,
            max_cycles: max_c,
            cycles_emitted: 0,
            frame_in_cycle: 0,
            active: true,
        }
    }

    pub const fn is_active(&self) -> bool {
        self.active
    }

    pub const fn target(&self) -> PingTarget {
        self.target
    }

    pub const fn escalation_step(&self) -> u8 {
        self.escalation_step
    }

    pub fn stop(&mut self) {
        self.active = false;
    }

    /// Writes the next `10 ms` (`FRAME_SAMPLES`) ping slice into `out` without allocating.
    /// Returns `true` if audio was rendered, or `false` once the session finishes.
    pub fn next_frame(&mut self, out: &mut [i16; FRAME_SAMPLES]) -> bool {
        if !self.active {
            out.fill(0);
            return false;
        }

        let frames_per_chunk = FRAME_SAMPLES / CHANNELS;
        let mut rendered_any = false;
        for f in 0..frames_per_chunk {
            if self.frame_in_cycle >= PING_CYCLE_FRAMES {
                self.cycles_emitted += 1;
                if self.cycles_emitted >= self.max_cycles {
                    self.active = false;
                    out[f * CHANNELS..].fill(0);
                    return rendered_any;
                }
                self.escalation_step = (self.escalation_step + 1).min(MAX_PING_ESCALATION_STEP);
                self.frame_in_cycle = 0;
            }

            let (l, r) =
                ping_chime_stereo_frame(self.frame_in_cycle, self.target, self.escalation_step);
            out[f * CHANNELS] = l;
            out[f * CHANNELS + 1] = r;
            self.frame_in_cycle += 1;
            rendered_any = true;
        }

        if self.frame_in_cycle >= PING_CYCLE_FRAMES && self.cycles_emitted + 1 >= self.max_cycles {
            self.cycles_emitted += 1;
            self.active = false;
        }
        rendered_any
    }
}

/// Overlay mixer queueing `15 ms` ear cues and optional "Ping My Bud" sessions onto `10 ms` frames.
#[derive(Debug, Default)]
pub struct ChimeMixer {
    cue_queue: VecDeque<i16>,
    ping: Option<PingSession>,
}

impl ChimeMixer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueues a subtle `15 ms` directional ear-cue tick.
    pub fn enqueue_ear_cue(&mut self, kind: EarCueKind) {
        let cue = generate_ear_cue(kind);
        self.cue_queue.extend(cue);
    }

    /// Starts (or replaces) an escalating "Ping My Bud" locate session.
    pub fn start_ping(&mut self, target: PingTarget, max_cycles: u8) {
        self.ping = Some(PingSession::start(target, max_cycles));
    }

    /// Stops any active "Ping My Bud" session immediately.
    pub fn stop_ping(&mut self) {
        self.ping = None;
    }

    /// Returns `true` if a Ping My Bud session is currently active.
    pub fn is_ping_active(&self) -> bool {
        self.ping.as_ref().is_some_and(PingSession::is_active)
    }

    /// Returns `true` if any ear-cue samples or ping session are pending.
    pub fn has_pending_audio(&self) -> bool {
        !self.cue_queue.is_empty() || self.is_ping_active()
    }

    /// Mixes any active Ping My Bud (replacing or dominating frame audio so the untargeted ear
    /// remains silent when locating a single bud) and/or queued ear-cue ticks into `frame_pcm`.
    pub fn mix_into_frame(&mut self, frame_pcm: &mut [i16; FRAME_SAMPLES]) {
        if let Some(ping) = self.ping.as_mut() {
            let mut ping_frame = [0i16; FRAME_SAMPLES];
            if ping.next_frame(&mut ping_frame) {
                // During single-bud locate, replace frame PCM so ONLY the targeted bud rings.
                *frame_pcm = ping_frame;
            } else {
                self.ping = None;
            }
        }

        if !self.cue_queue.is_empty() {
            for sample in frame_pcm.iter_mut() {
                let Some(cue_s) = self.cue_queue.pop_front() else {
                    break;
                };
                *sample = sample.saturating_add(cue_s);
            }
        }
    }
}

/// Interactive looping spatial audio calibration generator sweeping a warm musical test chime
/// `0° -> 360°` azimuth through [`BinauralSpatializer`] so users immediately hear Fixed vs
/// Head-Tracked spatialization while calibrating head lean and orientation.
#[derive(Debug)]
pub struct OrbitingSpatialTestSession {
    orbit_period_secs: f32,
    sample_index: u64,
    mode: SpatialMode,
    head_pose: EulerAngles,
    spatial_ctrl: SpatialControl,
    spatializer: BinauralSpatializer,
}

impl Default for OrbitingSpatialTestSession {
    fn default() -> Self {
        Self::new()
    }
}

impl OrbitingSpatialTestSession {
    /// Creates an orbiting spatial test session completing one `360°` loop every `6.0` seconds.
    pub fn new() -> Self {
        Self::with_orbit_period(6.0)
    }

    /// Creates an orbiting spatial test session with an explicit full-circle period in seconds.
    pub fn with_orbit_period(orbit_period_secs: f32) -> Self {
        let ctrl = SpatialControl::new();
        ctrl.set_mode(SpatialMode::HeadTracked);
        let spatializer = BinauralSpatializer::with_control(SAMPLE_RATE, ctrl.clone());
        Self {
            orbit_period_secs: orbit_period_secs.clamp(1.0, 30.0),
            sample_index: 0,
            mode: SpatialMode::HeadTracked,
            head_pose: EulerAngles::default(),
            spatial_ctrl: ctrl,
            spatializer,
        }
    }

    /// Selects `Off`, `Fixed`, or `HeadTracked` mode for live A/B listening during calibration.
    pub fn set_mode(&mut self, mode: SpatialMode) {
        self.mode = mode;
    }

    /// Updates live head orientation (`EulerAngles`) so the orbiting chime counter-rotates
    /// naturally in `HeadTracked` mode.
    pub fn set_head_pose(&mut self, pose: EulerAngles) {
        self.head_pose = pose;
    }

    /// Returns the current world-space azimuth of the orbiting test sound (`0.0..360.0` deg).
    pub fn current_azimuth_deg(&self) -> f32 {
        let elapsed_s = self.sample_index as f32 / SAMPLE_RATE as f32;
        ((elapsed_s / self.orbit_period_secs) * 360.0) % 360.0
    }

    /// Resets orbit phase and filter state back to `0°` (directly in front).
    pub fn reset(&mut self) {
        self.sample_index = 0;
        self.spatializer.reset();
    }

    /// Renders the next `10 ms` (`480`-frame stereo) spatialized orbiting chime frame.
    pub fn next_frame(&mut self, out: &mut [i16; FRAME_SAMPLES]) {
        let sr = SAMPLE_RATE as f64;
        let orbit_az = self.current_azimuth_deg();

        // Effective azimuth relative to the listener's head:
        // - In HeadTracked mode, counter-rotate by live head yaw so the orbit stays world-anchored.
        // - In Fixed mode, orbit around the head ignoring yaw.
        // - In Off mode, emit neutral centered chime without binaural filtering.
        match self.mode {
            SpatialMode::Off => {
                self.spatial_ctrl.set_mode(SpatialMode::Off);
            }
            SpatialMode::Fixed => {
                self.spatial_ctrl.set_mode(SpatialMode::HeadTracked);
                // Virtual speakers are symmetric around 0°; setting yaw = -orbit_az shifts
                // centered mono input to azimuth `+orbit_az`!
                self.spatial_ctrl.set_pose(EulerAngles {
                    yaw_deg: -orbit_az,
                    pitch_deg: 0.0,
                    roll_deg: 0.0,
                });
            }
            SpatialMode::HeadTracked => {
                self.spatial_ctrl.set_mode(SpatialMode::HeadTracked);
                self.spatial_ctrl.set_pose(EulerAngles {
                    yaw_deg: self.head_pose.yaw_deg - orbit_az,
                    pitch_deg: self.head_pose.pitch_deg,
                    roll_deg: self.head_pose.roll_deg,
                });
            }
        }

        // Synthesize pleasant pulsed marimba-like harmonic chime (440 Hz + 880 Hz + 1320 Hz + 2200 Hz)
        // pulsing cleanly at 4 Hz so users hear crisp ITD transients as well as ILD head shadow!
        for i in 0..FRAME_SAMPLES_PER_CHANNEL {
            let n = self.sample_index + i as u64;
            let t = n as f64 / sr;
            let pulse_phase = (t * 4.0) % 1.0; // 250 ms pulse cycle
            let env = if pulse_phase < 0.02 {
                pulse_phase / 0.02
            } else {
                (-5.5 * (pulse_phase - 0.02)).exp()
            };
            let mono = 0.42
                * env
                * (0.50 * (2.0 * PI * 523.25 * t).sin()
                    + 0.28 * (2.0 * PI * 1046.5 * t).sin()
                    + 0.14 * (2.0 * PI * 1567.98 * t).sin()
                    + 0.08 * (2.0 * PI * 2637.02 * t).sin());
            let q = f32_to_i16(mono as f32);
            out[i * CHANNELS] = q;
            out[i * CHANNELS + 1] = q;
        }
        self.sample_index += FRAME_SAMPLES_PER_CHANNEL as u64;

        self.spatializer.process_i16_in_place(out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peak_abs(pcm: &[i16], ch: usize) -> i16 {
        pcm.as_chunks::<CHANNELS>()
            .0
            .iter()
            .map(|pair| pair[ch].saturating_abs())
            .max()
            .unwrap_or(0)
    }

    #[test]
    fn ping_chime_isolates_left_or_right_ear_and_escalates() {
        let left_low = generate_ping_chime(PingTarget::Left, 0);
        let left_high = generate_ping_chime(PingTarget::Left, 4);
        assert!(peak_abs(&left_low, 0) > 4_000);
        assert_eq!(
            peak_abs(&left_low, 1),
            0,
            "right channel must be strictly silent"
        );
        assert!(peak_abs(&left_high, 0) > peak_abs(&left_low, 0) * 2);
        assert_eq!(peak_abs(&left_high, 1), 0);

        let right = generate_ping_chime(PingTarget::Right, 2);
        assert_eq!(
            peak_abs(&right, 0),
            0,
            "left channel must be strictly silent"
        );
        assert!(peak_abs(&right, 1) > 10_000);

        let both = generate_ping_chime(PingTarget::Both, 2);
        assert_eq!(peak_abs(&both, 0), peak_abs(&both, 1));
        assert!(peak_abs(&both, 0) > 10_000);
    }

    #[test]
    fn ear_cues_are_exact_15ms_click_free_and_directional() {
        let left = generate_ear_cue(EarCueKind::LeanLeftEngage);
        assert_eq!(left.len(), EAR_CUE_SAMPLES);
        assert_eq!(left[0], 0);
        assert_eq!(left[1], 0);
        assert_eq!(left[EAR_CUE_SAMPLES - 2], 0);
        assert_eq!(left[EAR_CUE_SAMPLES - 1], 0);
        assert!(peak_abs(&left, 0) > peak_abs(&left, 1) * 5);

        let right = generate_ear_cue(EarCueKind::LeanRightEngage);
        assert!(peak_abs(&right, 1) > peak_abs(&right, 0) * 5);

        let nod = generate_ear_cue(EarCueKind::GestureNodConfirm);
        let shake = generate_ear_cue(EarCueKind::GestureShakeConfirm);
        assert!(peak_abs(&nod, 0) > 2_000);
        assert!(peak_abs(&shake, 0) > 2_000);
        assert_ne!(nod, shake);
    }

    #[test]
    fn chime_mixer_overlays_cues_and_runs_ping_session() {
        let mut mixer = ChimeMixer::new();
        mixer.enqueue_ear_cue(EarCueKind::LeanLeftEngage);
        assert!(mixer.has_pending_audio());

        let mut frame = [0i16; FRAME_SAMPLES];
        mixer.mix_into_frame(&mut frame);
        assert!(peak_abs(&frame, 0) > 2_000);
        // Second 10 ms tick drains the remaining 5 ms of the 15 ms cue.
        let mut frame2 = [0i16; FRAME_SAMPLES];
        mixer.mix_into_frame(&mut frame2);
        assert!(!mixer.has_pending_audio());

        // Single-bud ping isolates right ear even when background audio is present.
        mixer.start_ping(PingTarget::Right, 1);
        assert!(mixer.is_ping_active());
        let mut bg = [5_000i16; FRAME_SAMPLES];
        mixer.mix_into_frame(&mut bg);
        assert_eq!(peak_abs(&bg, 0), 0);
        assert!(peak_abs(&bg, 1) > 4_000);
        mixer.stop_ping();
        assert!(!mixer.is_ping_active());
    }

    #[test]
    fn orbiting_spatial_test_sweeps_360_degrees_with_directional_ear_shift() {
        let mut orbit = OrbitingSpatialTestSession::with_orbit_period(4.0);
        orbit.set_mode(SpatialMode::Fixed);

        // Advance ~1.0 s (100 ticks -> azimuth ~90° right of center) and measure L vs R energy.
        let mut frame = [0i16; FRAME_SAMPLES];
        let mut right_quarter_l = 0.0f64;
        let mut right_quarter_r = 0.0f64;
        for tick in 0..105 {
            orbit.next_frame(&mut frame);
            if tick >= 95 {
                for lr in frame.as_chunks::<CHANNELS>().0 {
                    right_quarter_l += (lr[0] as f64).powi(2);
                    right_quarter_r += (lr[1] as f64).powi(2);
                }
            }
        }
        assert!(
            right_quarter_r > right_quarter_l * 1.25,
            "at +90° azimuth right ear should dominate: L={right_quarter_l}, R={right_quarter_r}"
        );

        // Continue to ~3.0 s (azimuth ~270° = -90° left of center).
        let mut left_quarter_l = 0.0f64;
        let mut left_quarter_r = 0.0f64;
        for tick in 105..305 {
            orbit.next_frame(&mut frame);
            if tick >= 295 {
                for lr in frame.as_chunks::<CHANNELS>().0 {
                    left_quarter_l += (lr[0] as f64).powi(2);
                    left_quarter_r += (lr[1] as f64).powi(2);
                }
            }
        }
        assert!(
            left_quarter_l > left_quarter_r * 1.25,
            "at 270° azimuth left ear should dominate: L={left_quarter_l}, R={left_quarter_r}"
        );
    }
}
