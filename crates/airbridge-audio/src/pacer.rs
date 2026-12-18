//! Deterministic real-time `10 ms` (`480` stereo frames @ 48 kHz) audio frame pacer.
//!
//! Features:
//! - Smooth silence generation when idle with click-free fade-out/fade-in ramps and a
//!   `< 15 ms` jitter grace window preventing false gap-fill on normal OS capture jitter.
//! - Coordinated `1.1x` (`11 ms`) drain and `0.9x` (`9 ms`) refill driven by
//!   `airbridge_protocol::latency::BufferAdjuster`.
//! - Lock-free `paused` flag + `flush()` for unworn `AVDTP SUSPEND` standby & instant wake.
//! - Host encode/send stall detector (`last_stall_ms`, `last_stall_at`) triggering a watchdog
//!   event on stalls exceeding `40 ms`.
//! - Active playback detector (`is_audio_playing(within_s)`) driven by normalized RMS energy.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use airbridge_protocol::latency::{BufferAdjuster, BufferAdjustment, PaceAction};

use crate::ring::{
    compute_rms_i16, rms_to_dbfs, AudioConsumer, CHANNELS, FRAME_SAMPLES, FRAME_SAMPLES_PER_CHANNEL,
};

/// Default OS capture jitter tolerance before switching from live audio to idle silence (`15 ms`).
pub const DEFAULT_JITTER_GRACE_MS: f64 = 15.0;

/// Default host encode+send stall duration threshold triggering the watchdog (`40 ms`).
pub const DEFAULT_STALL_THRESHOLD_MS: f64 = 40.0;

/// Default normalized RMS energy threshold (`~ -66 dBFS`) separating active audio from silence.
pub const DEFAULT_ACTIVE_RMS_THRESHOLD: f32 = 0.0005;

/// Fade ramp length in stereo frames (`96` frames = `2 ms` @ 48 kHz) used on silence transitions.
const FADE_FRAMES: usize = 96;

/// Stereophonic PCM samples consumed per coordinated `1.1x` (`11 ms`) drain tick (`528 * 2`).
pub const DRAIN_INPUT_SAMPLES_PER_CH: usize = 528;
/// Stereophonic PCM samples consumed per coordinated `0.9x` (`9 ms`) refill tick (`432 * 2`).
pub const REFILL_INPUT_SAMPLES_PER_CH: usize = 432;

/// Configuration for [`FramePacer`].
#[derive(Debug, Clone)]
pub struct PacerConfig {
    /// Jitter grace period (ms) before a ring shortfall transitions into idle silence (default `15.0`).
    pub jitter_grace_ms: f64,
    /// Host encode/send stall duration (ms) above which the stall watchdog fires (default `40.0`).
    pub stall_threshold_ms: f64,
    /// Normalized RMS threshold (`0.0..=1.0`) for active playback detection (default `0.0005`).
    pub active_rms_threshold: f32,
    /// Maximum host ring depth (ms) kept when trimming runaway capture backlog (default `120.0`).
    pub max_ring_backlog_ms: f64,
}

impl Default for PacerConfig {
    fn default() -> Self {
        Self {
            jitter_grace_ms: DEFAULT_JITTER_GRACE_MS,
            stall_threshold_ms: DEFAULT_STALL_THRESHOLD_MS,
            active_rms_threshold: DEFAULT_ACTIVE_RMS_THRESHOLD,
            max_ring_backlog_ms: 120.0,
        }
    }
}

/// Lock-free control handle shared between the daemon orchestrator and [`FramePacer`].
#[derive(Debug, Clone)]
pub struct PacerControl {
    paused: Arc<AtomicBool>,
    flush_requested: Arc<AtomicBool>,
    target_ms: Arc<AtomicU32>,
}

impl Default for PacerControl {
    fn default() -> Self {
        Self::new()
    }
}

impl PacerControl {
    /// Creates an active (unpaused) control handle.
    pub fn new() -> Self {
        Self::with_target_ms(30.0)
    }

    /// Creates an active control handle initialized with an explicit target latency (ms).
    pub fn with_target_ms(target_ms: f32) -> Self {
        let clamped = if target_ms.is_finite() {
            target_ms.clamp(10.0, 500.0)
        } else {
            30.0
        };
        Self {
            paused: Arc::new(AtomicBool::new(false)),
            flush_requested: Arc::new(AtomicBool::new(false)),
            target_ms: Arc::new(AtomicU32::new(clamped.to_bits())),
        }
    }

    /// Updates the desired target buffer latency (ms) lock-free from the daemon orchestrator.
    pub fn set_target_ms(&self, target_ms: f32) {
        if target_ms.is_finite() {
            let clamped = target_ms.clamp(10.0, 500.0);
            self.target_ms.store(clamped.to_bits(), Ordering::Release);
        }
    }

    /// Returns the currently requested target buffer latency (ms).
    pub fn target_ms(&self) -> f32 {
        f32::from_bits(self.target_ms.load(Ordering::Acquire))
    }

    /// Sets or clears standby pause (e.g. `AVDTP SUSPEND` when AirPods are unworn).
    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Release);
    }

    /// Returns `true` when standby pause is engaged.
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    /// Requests an immediate lock-free ring flush on the next pacer step (e.g. instant in-ear wake).
    pub fn request_flush(&self) {
        self.flush_requested.store(true, Ordering::Release);
    }

    /// Atomically consumes any pending flush request.
    pub fn take_flush_request(&self) -> bool {
        self.flush_requested.swap(false, Ordering::AcqRel)
    }
}

/// Event emitted when a host encode/send call exceeds [`PacerConfig::stall_threshold_ms`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HostStallEvent {
    pub duration_ms: f64,
    pub at: Instant,
    pub total_stalls: u64,
}

/// Output frame produced by [`FramePacer::next_frame_at`].
#[derive(Debug, Clone)]
pub struct PacedFrame {
    /// Exact `10 ms` (`480` stereo frames = `960` interleaved `i16` samples) ready for SBC/AAC-ELD.
    pub pcm: [i16; FRAME_SAMPLES],
    /// Whether this frame is generated idle silence (`true`) or live captured audio (`false`).
    pub is_silence: bool,
    /// Normalized RMS energy (`0.0..=1.0`) of the output frame.
    pub rms: f32,
    /// Coordinated pacing action applied to this frame.
    pub pace_action: PaceAction,
    /// Wall-clock step interval associated with this frame (`10 ms`, `11 ms`, or `9 ms`).
    pub step_interval: Duration,
    /// Number of input stereo frames consumed from the capture ring (`480`, `528`, `432`, or `0`).
    pub consumed_frames_per_ch: usize,
    /// Monotonic frame sequence index.
    pub sequence: u64,
}

/// Outcome of a single deterministic pacer tick.
///
/// `Frame` carries [`PacedFrame`] by value rather than `Box` to keep the 10 ms audio
/// pacing loop completely free of per-frame heap allocations.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum PacerTick {
    /// Pacer is paused (`AVDTP SUSPEND` standby); caller should not encode or transmit.
    Paused,
    /// Ring buffer is transiently short within `< jitter_grace_ms` (`< 15 ms`); caller should
    /// wait briefly rather than injecting false zero-filled silence.
    WaitForJitter { shortfall_ms: f64 },
    /// A ready `10 ms` (`480`-frame stereo) PCM frame to encode and transmit.
    Frame(PacedFrame),
}

/// Real-time `10 ms` stereo frame pacer coordinating lock-free capture, buffer adjustment,
/// smooth idle silence, standby suspend/flush, active playback detection, and stall watchdogging.
pub struct FramePacer {
    consumer: AudioConsumer,
    config: PacerConfig,
    control: PacerControl,
    adjuster: BufferAdjuster,
    last_adjustment: Option<BufferAdjustment>,
    current_action: PaceAction,
    epoch: Instant,
    next_deadline: Instant,
    shortfall_since: Option<Instant>,
    in_idle_silence: bool,
    last_live_sample: [i16; CHANNELS],
    sequence: u64,
    last_rms: f32,
    last_active_audio_at: Option<Instant>,
    last_stall_ms: f64,
    last_stall_at: Option<Instant>,
    stall_count: u64,
    watchdog_triggered: bool,
    scratch: Vec<i16>,
}

impl FramePacer {
    /// Creates a new [`FramePacer`] initialized at `Instant::now()`.
    pub fn new(consumer: AudioConsumer, adjuster: BufferAdjuster, config: PacerConfig) -> Self {
        Self::new_at(consumer, adjuster, config, Instant::now())
    }

    /// Creates a new [`FramePacer`] anchored to an explicit monotonic instant (ideal for tests).
    pub fn new_at(
        consumer: AudioConsumer,
        adjuster: BufferAdjuster,
        config: PacerConfig,
        now: Instant,
    ) -> Self {
        let initial_target = adjuster.final_target_ms();
        Self {
            consumer,
            config,
            control: PacerControl::with_target_ms(initial_target),
            adjuster,
            last_adjustment: None,
            current_action: PaceAction::Normal,
            epoch: now,
            next_deadline: now,
            shortfall_since: None,
            in_idle_silence: true,
            last_live_sample: [0, 0],
            sequence: 0,
            last_rms: 0.0,
            last_active_audio_at: None,
            last_stall_ms: 0.0,
            last_stall_at: None,
            stall_count: 0,
            watchdog_triggered: false,
            scratch: vec![0i16; DRAIN_INPUT_SAMPLES_PER_CH * CHANNELS],
        }
    }

    /// Returns a cloneable lock-free [`PacerControl`] handle for external pause/flush commands.
    pub fn control(&self) -> PacerControl {
        self.control.clone()
    }

    /// Sets or clears the standby `paused` flag.
    pub fn set_paused(&mut self, paused: bool) {
        self.control.set_paused(paused);
    }

    /// Returns `true` when standby pause is active.
    pub fn is_paused(&self) -> bool {
        self.control.is_paused()
    }

    /// Flushes all buffered audio and resets pacing/fade state for instant resume on wake.
    pub fn flush(&mut self) -> usize {
        self.flush_at(Instant::now())
    }

    /// Deterministic variant of [`Self::flush`] anchored to `now`.
    pub fn flush_at(&mut self, now: Instant) -> usize {
        let dropped = self.consumer.clear();
        self.shortfall_since = None;
        self.in_idle_silence = true;
        self.last_live_sample = [0, 0];
        self.next_deadline = now;
        self.current_action = PaceAction::Normal;
        self.adjuster.reset();
        dropped
    }

    /// Updates the coordinated [`BufferAdjuster`] using the latest observed delay/buffer depth
    /// (in milliseconds) at `now`. Returns the resulting [`BufferAdjustment`].
    ///
    /// If `observed_ms` triggers the adjuster's `500 ms` sanity cap (`recommend_flush`), the
    /// capture ring is immediately flushed to prevent runaway audio lag.
    pub fn update_buffer_adjuster(&mut self, observed_ms: f32, now: Instant) -> BufferAdjustment {
        let control_target = self.control.target_ms();
        if control_target.is_finite()
            && (control_target - self.adjuster.final_target_ms()).abs() > 0.01
        {
            self.adjuster.set_target_ms(control_target, observed_ms);
        }
        let now_ms = now.saturating_duration_since(self.epoch).as_millis() as u64;
        let adj = self.adjuster.update(observed_ms, now_ms);
        self.current_action = adj.action;
        self.last_adjustment = Some(adj);
        if adj.recommend_flush {
            self.flush_at(now);
        }
        adj
    }

    /// Re-targets the underlying [`BufferAdjuster`] (e.g. switching Gaming 30 ms <-> Eco 150 ms).
    pub fn set_target_latency_ms(&mut self, target_ms: f32, current_ms: f32) {
        self.adjuster.set_target_ms(target_ms, current_ms);
        self.control.set_target_ms(self.adjuster.final_target_ms());
    }

    /// Overrides the active [`PaceAction`] directly (useful in tests or external controllers).
    pub fn set_pace_action(&mut self, action: PaceAction) {
        self.current_action = action;
    }

    /// Returns the currently active [`PaceAction`].
    pub const fn pace_action(&self) -> PaceAction {
        self.current_action
    }

    /// Returns the last [`BufferAdjustment`] produced by [`Self::update_buffer_adjuster`].
    pub const fn last_adjustment(&self) -> Option<BufferAdjustment> {
        self.last_adjustment
    }

    /// Returns the coordinated step interval for a [`PaceAction`]:
    /// - `Normal`: `10.0 ms`
    /// - `DrainFast` (`1.1x`): `11.0 ms` (drains AirPods jitter buffer by 1 ms/frame)
    /// - `RefillSlow` (`0.9x`): `9.0 ms` (refills AirPods jitter buffer by 1 ms/frame)
    pub fn step_interval_for(action: PaceAction) -> Duration {
        let us = (action.consume_ms() as f64 * 1000.0).round() as u64;
        Duration::from_micros(us)
    }

    /// Returns the number of stereo input frames to consume for a coordinated [`PaceAction`]:
    /// - `Normal`: `480` frames (`10 ms`)
    /// - `DrainFast`: `528` frames (`11 ms`)
    /// - `RefillSlow`: `432` frames (`9 ms`)
    pub const fn input_frames_for(action: PaceAction) -> usize {
        match action {
            PaceAction::Normal => FRAME_SAMPLES_PER_CHANNEL,
            PaceAction::DrainFast => DRAIN_INPUT_SAMPLES_PER_CH,
            PaceAction::RefillSlow => REFILL_INPUT_SAMPLES_PER_CH,
        }
    }

    /// Returns the next deterministic pacing deadline.
    pub const fn next_deadline(&self) -> Instant {
        self.next_deadline
    }

    /// Produces the next frame using `Instant::now()`.
    pub fn next_frame(&mut self) -> PacerTick {
        self.next_frame_at(Instant::now())
    }

    /// Deterministic frame pacing step at monotonic instant `now`.
    pub fn next_frame_at(&mut self, now: Instant) -> PacerTick {
        if self.control.take_flush_request() {
            self.flush_at(now);
        }

        if self.control.is_paused() {
            self.next_deadline = now;
            return PacerTick::Paused;
        }

        // Guard against unbounded host capture ring backlog while streaming (zero-allocation O(1) trim).
        let backlog_ms = self.consumer.buffered_ms();
        if backlog_ms > self.config.max_ring_backlog_ms {
            let target_samples = (FRAME_SAMPLES * 3).min(self.consumer.available_samples());
            let excess = self
                .consumer
                .available_samples()
                .saturating_sub(target_samples);
            let aligned_excess = excess - (excess % CHANNELS);
            if aligned_excess > 0 {
                let _ = self.consumer.discard(aligned_excess);
            }
        }

        let action = self.current_action;
        let step_interval = Self::step_interval_for(action);
        let needed_frames = Self::input_frames_for(action);
        let needed_samples = needed_frames * CHANNELS;

        if self.consumer.available_samples() >= needed_samples {
            self.shortfall_since = None;
            if self.scratch.len() < needed_samples {
                self.scratch.resize(needed_samples, 0);
            }
            let popped = self.consumer.pop_exact(&mut self.scratch[..needed_samples]);
            debug_assert!(popped);

            let mut pcm = [0i16; FRAME_SAMPLES];
            if needed_frames == FRAME_SAMPLES_PER_CHANNEL {
                pcm.copy_from_slice(&self.scratch[..FRAME_SAMPLES]);
            } else {
                resample_stereo_block(
                    &self.scratch[..needed_samples],
                    needed_frames,
                    &mut pcm,
                    FRAME_SAMPLES_PER_CHANNEL,
                );
            }

            // Smooth fade-in on return from idle silence to eliminate clicks/pops.
            if self.in_idle_silence {
                apply_fade_in(&mut pcm, FADE_FRAMES);
                self.in_idle_silence = false;
            }

            self.last_live_sample = [pcm[FRAME_SAMPLES - 2], pcm[FRAME_SAMPLES - 1]];
            let rms = compute_rms_i16(&pcm);
            self.update_activity(rms, now);
            self.advance_deadline(now, step_interval);
            self.sequence += 1;

            return PacerTick::Frame(PacedFrame {
                pcm,
                is_silence: false,
                rms,
                pace_action: action,
                step_interval,
                consumed_frames_per_ch: needed_frames,
                sequence: self.sequence,
            });
        }

        // Not enough samples in the capture ring: distinguish `< 15 ms` OS capture jitter
        // from a genuine idle silence gap.
        if !self.in_idle_silence {
            let start = *self.shortfall_since.get_or_insert(now);
            let shortfall_ms = now.saturating_duration_since(start).as_secs_f64() * 1000.0;
            if shortfall_ms < self.config.jitter_grace_ms {
                return PacerTick::WaitForJitter { shortfall_ms };
            }
        }

        // Transition cleanly into idle silence (or continue emitting smooth silence).
        let mut pcm = [0i16; FRAME_SAMPLES];
        if !self.in_idle_silence {
            // Drain any tiny residual partial samples and apply a smooth fade-out tail.
            let avail = self.consumer.available_samples();
            if avail > 0 {
                let n = self.consumer.pop_up_to(&mut pcm);
                let fade_frames = (n / CHANNELS).min(FADE_FRAMES);
                if fade_frames > 0 {
                    apply_fade_out_from_slice(&mut pcm[..n], fade_frames);
                } else {
                    render_tail_fade_out(&mut pcm, self.last_live_sample, FADE_FRAMES);
                }
            } else {
                render_tail_fade_out(&mut pcm, self.last_live_sample, FADE_FRAMES);
            }
            self.in_idle_silence = true;
            self.last_live_sample = [0, 0];
            self.consumer.metrics().inc_underrun();
        }

        self.shortfall_since = None;
        let rms = compute_rms_i16(&pcm);
        self.update_activity(rms, now);
        self.advance_deadline(now, step_interval);
        self.sequence += 1;

        PacerTick::Frame(PacedFrame {
            pcm,
            is_silence: true,
            rms,
            pace_action: action,
            step_interval,
            consumed_frames_per_ch: 0,
            sequence: self.sequence,
        })
    }

    /// Records the measured duration of an encode+send cycle and triggers the host stall
    /// watchdog if `duration > stall_threshold_ms` (default `40 ms`).
    pub fn record_encode_send_duration(
        &mut self,
        duration: Duration,
        now: Instant,
    ) -> Option<HostStallEvent> {
        let ms = duration.as_secs_f64() * 1000.0;
        if ms > self.config.stall_threshold_ms {
            self.last_stall_ms = ms;
            self.last_stall_at = Some(now);
            self.stall_count += 1;
            self.watchdog_triggered = true;
            Some(HostStallEvent {
                duration_ms: ms,
                at: now,
                total_stalls: self.stall_count,
            })
        } else {
            None
        }
    }

    /// Duration in milliseconds of the most recent host stall (`> 40 ms`), or `0.0` if none.
    pub const fn last_stall_ms(&self) -> f64 {
        self.last_stall_ms
    }

    /// Monotonic timestamp of the most recent host stall (`> 40 ms`), if any.
    pub const fn last_stall_at(&self) -> Option<Instant> {
        self.last_stall_at
    }

    /// Total count of host stalls exceeding `stall_threshold_ms`.
    pub const fn stall_count(&self) -> u64 {
        self.stall_count
    }

    /// Returns `true` once after a host stall fires, clearing the latched trigger flag.
    pub fn take_watchdog_trigger(&mut self) -> bool {
        std::mem::replace(&mut self.watchdog_triggered, false)
    }

    /// Returns `true` if audio above the RMS energy threshold was observed within `within_s` seconds.
    pub fn is_audio_playing(&self, within_s: f64) -> bool {
        self.is_audio_playing_at(within_s, Instant::now())
    }

    /// Deterministic variant of [`Self::is_audio_playing`] evaluated at monotonic instant `now`.
    pub fn is_audio_playing_at(&self, within_s: f64, now: Instant) -> bool {
        if within_s < 0.0 || !within_s.is_finite() {
            return false;
        }
        match self.last_active_audio_at {
            Some(ts) => now.saturating_duration_since(ts).as_secs_f64() <= within_s,
            None => false,
        }
    }

    /// Most recent frame's normalized RMS energy (`0.0..=1.0`).
    pub const fn last_rms(&self) -> f32 {
        self.last_rms
    }

    /// Most recent frame's RMS level in dBFS (`-120.0..=0.0`).
    pub fn last_rms_dbfs(&self) -> f32 {
        rms_to_dbfs(self.last_rms)
    }

    /// Current buffered capture depth in milliseconds.
    pub fn buffered_ms(&self) -> f64 {
        self.consumer.buffered_ms()
    }

    /// Returns `true` when currently emitting idle silence.
    pub const fn is_idle_silence(&self) -> bool {
        self.in_idle_silence
    }

    /// Total frames emitted so far.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    fn update_activity(&mut self, rms: f32, now: Instant) {
        self.last_rms = rms;
        self.consumer.metrics().set_last_rms(rms);
        if rms >= self.config.active_rms_threshold {
            self.last_active_audio_at = Some(now);
        }
    }

    fn advance_deadline(&mut self, now: Instant, step: Duration) {
        let candidate = self.next_deadline + step;
        // Re-anchor if we fell more than 50 ms behind wall clock (e.g. after sleep/suspend).
        if now.saturating_duration_since(candidate) > Duration::from_millis(50) {
            self.next_deadline = now + step;
        } else {
            self.next_deadline = candidate;
        }
    }
}

/// Linearly resamples `in_frames` stereo frames into `out_frames` stereo frames (`480`).
fn resample_stereo_block(input: &[i16], in_frames: usize, output: &mut [i16], out_frames: usize) {
    debug_assert_eq!(input.len(), in_frames * CHANNELS);
    debug_assert_eq!(output.len(), out_frames * CHANNELS);

    let max_idx = (in_frames - 1) as f64;
    let ratio = if out_frames > 1 {
        max_idx / (out_frames - 1) as f64
    } else {
        0.0
    };

    for i in 0..out_frames {
        let pos = i as f64 * ratio;
        let idx0 = (pos.floor() as usize).min(in_frames - 1);
        let idx1 = (idx0 + 1).min(in_frames - 1);
        let frac = pos - idx0 as f64;

        for ch in 0..CHANNELS {
            let a = input[idx0 * CHANNELS + ch] as f64;
            let b = input[idx1 * CHANNELS + ch] as f64;
            let v = a + (b - a) * frac;
            output[i * CHANNELS + ch] = v.round().clamp(i16::MIN as f64, i16::MAX as f64) as i16;
        }
    }
}

fn apply_fade_in(pcm: &mut [i16], fade_frames: usize) {
    let total = (pcm.len() / CHANNELS).min(fade_frames);
    if total == 0 {
        return;
    }
    for f in 0..total {
        let gain = (f + 1) as f64 / total as f64;
        for ch in 0..CHANNELS {
            let idx = f * CHANNELS + ch;
            pcm[idx] = (pcm[idx] as f64 * gain).round() as i16;
        }
    }
}

fn apply_fade_out_from_slice(pcm: &mut [i16], fade_frames: usize) {
    let total_frames = pcm.len() / CHANNELS;
    let ramp = total_frames.min(fade_frames);
    if ramp == 0 {
        return;
    }
    let start = total_frames - ramp;
    for i in 0..ramp {
        let gain = 1.0 - ((i + 1) as f64 / ramp as f64);
        let f = start + i;
        for ch in 0..CHANNELS {
            let idx = f * CHANNELS + ch;
            pcm[idx] = (pcm[idx] as f64 * gain).round() as i16;
        }
    }
}

fn render_tail_fade_out(pcm: &mut [i16], start_sample: [i16; CHANNELS], fade_frames: usize) {
    if start_sample == [0, 0] {
        return;
    }
    let ramp = (pcm.len() / CHANNELS).min(fade_frames);
    for f in 0..ramp {
        let gain = 1.0 - ((f + 1) as f64 / ramp as f64);
        for (ch, &s) in start_sample.iter().enumerate() {
            pcm[f * CHANNELS + ch] = (s as f64 * gain).round() as i16;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ring::AudioRingBuffer;
    use airbridge_protocol::latency::BufferAdjusterConfig;

    fn sine_frame(amplitude: i16) -> Vec<i16> {
        let mut out = vec![0i16; FRAME_SAMPLES];
        for i in 0..FRAME_SAMPLES_PER_CHANNEL {
            let v = ((2.0 * std::f64::consts::PI * 1000.0 * i as f64 / 48_000.0).sin()
                * amplitude as f64)
                .round() as i16;
            out[2 * i] = v;
            out[2 * i + 1] = v;
        }
        out
    }

    #[test]
    fn pacer_avoids_false_gap_fill_under_15ms_jitter_then_fades_smoothly() {
        let (mut tx, rx) = AudioRingBuffer::with_duration_ms(100);
        let t0 = Instant::now();
        let mut pacer =
            FramePacer::new_at(rx, BufferAdjuster::default(), PacerConfig::default(), t0);

        // Push one live frame -> emits live audio.
        tx.push_i16(&sine_frame(12_000));
        match pacer.next_frame_at(t0) {
            PacerTick::Frame(f) => {
                assert!(!f.is_silence);
                assert_eq!(f.consumed_frames_per_ch, 480);
            }
            other => panic!("expected live frame, got {other:?}"),
        }

        // Ring is now empty; at +10 ms (< 15 ms jitter grace), pacer MUST wait without gap-fill!
        let t1 = t0 + Duration::from_millis(10);
        assert!(matches!(
            pacer.next_frame_at(t1),
            PacerTick::WaitForJitter { .. }
        ));

        // Still within 15 ms grace (+14 ms) -> still waiting.
        let t2 = t0 + Duration::from_millis(24);
        assert!(matches!(
            pacer.next_frame_at(t2),
            PacerTick::WaitForJitter { .. }
        ));

        // Once shortfall reaches >= 15 ms (+16 ms from first shortfall at t1), smoothly transitions to silence.
        let t3 = t1 + Duration::from_millis(16);
        match pacer.next_frame_at(t3) {
            PacerTick::Frame(f) => {
                assert!(f.is_silence);
                // Tail end of fade-out frame must be pure zero silence.
                assert_eq!(f.pcm[FRAME_SAMPLES - 1], 0);
            }
            other => panic!("expected idle silence frame, got {other:?}"),
        }

        // Subsequent idle frame is clean zero silence.
        match pacer.next_frame_at(t3 + Duration::from_millis(10)) {
            PacerTick::Frame(f) => {
                assert!(f.is_silence);
                assert!(f.pcm.iter().all(|&s| s == 0));
            }
            other => panic!("expected clean silence, got {other:?}"),
        }
    }

    #[test]
    fn pacer_coordinated_1_1x_drain_and_0_9x_refill_via_buffer_adjuster() {
        let (mut tx, rx) = AudioRingBuffer::with_duration_ms(200);
        let t0 = Instant::now();
        let mut adj = BufferAdjuster::new(BufferAdjusterConfig::default());
        adj.set_target_ms(30.0, 200.0);
        let mut pacer = FramePacer::new_at(rx, adj, PacerConfig::default(), t0);

        // Push 40 ms of audio (4 * 960 samples).
        for _ in 0..4 {
            tx.push_i16(&sine_frame(10_000));
        }

        // Observed 180 ms -> BufferAdjuster commands DrainFast (1.1x / 11 ms).
        let d = pacer.update_buffer_adjuster(180.0, t0 + Duration::from_millis(10));
        assert_eq!(d.action, PaceAction::DrainFast);
        match pacer.next_frame_at(t0 + Duration::from_millis(10)) {
            PacerTick::Frame(f) => {
                assert_eq!(f.pace_action, PaceAction::DrainFast);
                assert_eq!(f.step_interval, Duration::from_millis(11));
                assert_eq!(f.consumed_frames_per_ch, 528);
            }
            other => panic!("expected DrainFast frame, got {other:?}"),
        }

        // Observed 15 ms (below 30 - 5 deadband) -> BufferAdjuster fast-forwards and commands RefillSlow (0.9x / 9 ms).
        let r = pacer.update_buffer_adjuster(15.0, t0 + Duration::from_millis(21));
        assert_eq!(r.action, PaceAction::RefillSlow);
        match pacer.next_frame_at(t0 + Duration::from_millis(21)) {
            PacerTick::Frame(f) => {
                assert_eq!(f.pace_action, PaceAction::RefillSlow);
                assert_eq!(f.step_interval, Duration::from_millis(9));
                assert_eq!(f.consumed_frames_per_ch, 432);
            }
            other => panic!("expected RefillSlow frame, got {other:?}"),
        }
    }

    #[test]
    fn pacer_pause_and_flush_for_avdtp_suspend_wake() {
        let (mut tx, rx) = AudioRingBuffer::with_duration_ms(100);
        let t0 = Instant::now();
        let mut pacer =
            FramePacer::new_at(rx, BufferAdjuster::default(), PacerConfig::default(), t0);
        let ctrl = pacer.control();

        tx.push_i16(&sine_frame(8_000));
        tx.push_i16(&sine_frame(8_000));
        assert!(pacer.buffered_ms() >= 19.9);

        ctrl.set_paused(true);
        assert!(matches!(pacer.next_frame_at(t0), PacerTick::Paused));

        // Flush on standby wake clears stale audio immediately.
        let flushed = pacer.flush_at(t0 + Duration::from_secs(2));
        assert_eq!(flushed, FRAME_SAMPLES * 2);
        assert_eq!(pacer.buffered_ms(), 0.0);

        ctrl.set_paused(false);
        tx.push_i16(&sine_frame(9_000));
        match pacer.next_frame_at(t0 + Duration::from_secs(2)) {
            PacerTick::Frame(f) => assert!(!f.is_silence),
            other => panic!("expected instant live frame after wake, got {other:?}"),
        }
    }

    #[test]
    fn pacer_host_stall_detector_triggers_above_40ms() {
        let (_tx, rx) = AudioRingBuffer::with_duration_ms(50);
        let t0 = Instant::now();
        let mut pacer =
            FramePacer::new_at(rx, BufferAdjuster::default(), PacerConfig::default(), t0);

        // Normal 12 ms encode+send does not trigger stall watchdog.
        assert!(pacer
            .record_encode_send_duration(Duration::from_millis(12), t0)
            .is_none());
        assert_eq!(pacer.stall_count(), 0);
        assert!(!pacer.take_watchdog_trigger());

        // 55 ms encode+send triggers watchdog and records last_stall_ms/last_stall_at.
        let t1 = t0 + Duration::from_millis(60);
        let ev = pacer
            .record_encode_send_duration(Duration::from_millis(55), t1)
            .expect("expected stall event");
        assert!((ev.duration_ms - 55.0).abs() < 0.01);
        assert_eq!(ev.at, t1);
        assert_eq!(pacer.last_stall_at(), Some(t1));
        assert!((pacer.last_stall_ms() - 55.0).abs() < 0.01);
        assert!(pacer.take_watchdog_trigger());
        assert!(!pacer.take_watchdog_trigger());
    }

    #[test]
    fn pacer_active_playback_detection_via_rms() {
        let (mut tx, rx) = AudioRingBuffer::with_duration_ms(100);
        let t0 = Instant::now();
        let mut pacer =
            FramePacer::new_at(rx, BufferAdjuster::default(), PacerConfig::default(), t0);

        assert!(!pacer.is_audio_playing_at(5.0, t0));

        // Silent frame does not mark active playback.
        tx.push_i16(&vec![0i16; FRAME_SAMPLES]);
        let _ = pacer.next_frame_at(t0);
        assert!(!pacer.is_audio_playing_at(5.0, t0));

        // Audible sine wave marks active playback.
        tx.push_i16(&sine_frame(6_000));
        let t1 = t0 + Duration::from_millis(10);
        let _ = pacer.next_frame_at(t1);
        assert!(pacer.is_audio_playing_at(2.0, t1 + Duration::from_secs(1)));
        assert!(!pacer.is_audio_playing_at(2.0, t1 + Duration::from_secs(3)));
    }

    #[test]
    fn frame_pacer_control_initializes_to_final_target_ms_not_stage_zero() {
        let (_tx, rx) = AudioRingBuffer::with_duration_ms(100);
        let t0 = Instant::now();
        let adjuster = BufferAdjuster::new(airbridge_protocol::latency::BufferAdjusterConfig {
            target_ms: 30.0,
            ..Default::default()
        });
        // Stage 0 of the drain plan is 150 ms, but PacerControl must expose the final target (30 ms)
        // so connect-time buffer alignment does not refill Gaming Mode back up to 150 ms.
        assert_eq!(adjuster.active_target_ms(), 150.0);
        let pacer = FramePacer::new_at(rx, adjuster, PacerConfig::default(), t0);
        assert!((pacer.control().target_ms() - 30.0).abs() < 0.01);
    }

    #[test]
    fn idle_silence_respects_drain_and_refill_step_interval() {
        let (_tx, rx) = AudioRingBuffer::with_duration_ms(100);
        let t0 = Instant::now();
        let mut pacer =
            FramePacer::new_at(rx, BufferAdjuster::default(), PacerConfig::default(), t0);

        pacer.set_pace_action(PaceAction::DrainFast);
        match pacer.next_frame_at(t0) {
            PacerTick::Frame(f) => {
                assert!(f.is_silence);
                assert_eq!(f.pace_action, PaceAction::DrainFast);
                assert_eq!(f.step_interval, Duration::from_millis(11));
            }
            other => panic!("expected silence frame, got {other:?}"),
        }
        assert_eq!(pacer.next_deadline(), t0 + Duration::from_millis(11));

        pacer.set_pace_action(PaceAction::RefillSlow);
        match pacer.next_frame_at(t0 + Duration::from_millis(11)) {
            PacerTick::Frame(f) => {
                assert!(f.is_silence);
                assert_eq!(f.pace_action, PaceAction::RefillSlow);
                assert_eq!(f.step_interval, Duration::from_millis(9));
            }
            other => panic!("expected silence frame, got {other:?}"),
        }
        assert_eq!(pacer.next_deadline(), t0 + Duration::from_millis(20));
    }

    #[test]
    fn pacer_control_and_frame_pacer_target_ms_stay_in_sync() {
        let (_tx, rx) = AudioRingBuffer::with_duration_ms(100);
        let t0 = Instant::now();
        let mut pacer =
            FramePacer::new_at(rx, BufferAdjuster::default(), PacerConfig::default(), t0);

        pacer.set_target_latency_ms(120.0, 120.0);
        assert!((pacer.control().target_ms() - 120.0).abs() < 0.01);

        pacer.control().set_target_ms(60.0);
        let adj = pacer.update_buffer_adjuster(60.0, t0 + Duration::from_millis(50));
        assert!((adj.active_target_ms - 60.0).abs() < 0.01);
    }
}
