//! End-to-end audio latency range estimator and coordinated `1.1x`/`0.9x`
//! buffer-adjustment state machine for real-time AirPods streaming.

use serde::{Deserialize, Serialize};

/// Active Bluetooth audio codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioCodec {
    /// Apple vendor low-latency AAC-ELD (`48 kHz`, `10 ms` / `480`-sample frames).
    AacEld,
    /// Standard A2DP AAC-LC (`44.1/48 kHz`, `1024`-sample frames).
    Aac,
    /// Mandatory A2DP Subband Codec (`48 kHz` Joint Stereo).
    #[default]
    Sbc,
}

impl AudioCodec {
    /// Wire identifier used by the Pico 2 W HID protocol.
    #[must_use]
    pub const fn to_pico_wire(self) -> u8 {
        match self {
            Self::Sbc => 0x01,
            Self::Aac => 0x02,
            Self::AacEld => 0x03,
        }
    }

    /// Decodes a Pico 2 W codec wire byte.
    #[must_use]
    pub const fn from_pico_wire(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::Sbc),
            0x02 => Some(Self::Aac),
            0x03 => Some(Self::AacEld),
            _ => None,
        }
    }
}

/// Underlying Bluetooth transport path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    /// Direct user-space USB Bluetooth HCI (`nusb` + `airbridge-bt`).
    #[default]
    UsbHci,
    /// Dedicated Raspberry Pi Pico 2 W USB audio/HID bridge (`CAFE:4015`/`CAFE:4005`).
    Pico2W,
    /// Native OS Bluetooth stack fallback.
    SystemBt,
}

/// User-facing latency vs stability profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatencyMode {
    Gaming,
    #[default]
    Balanced,
    Eco,
}

impl LatencyMode {
    /// Default target playback buffer (ms) for each profile.
    #[must_use]
    pub const fn default_target_ms(self) -> f32 {
        match self {
            Self::Gaming => 30.0,
            Self::Balanced => 60.0,
            Self::Eco => 120.0,
        }
    }

    #[must_use]
    pub const fn to_pico_wire(self) -> u8 {
        match self {
            Self::Gaming => 0x01,
            Self::Balanced => 0x02,
            Self::Eco => 0x03,
        }
    }

    #[must_use]
    pub const fn from_pico_wire(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::Gaming),
            0x02 => Some(Self::Balanced),
            0x03 => Some(Self::Eco),
            _ => None,
        }
    }
}

/// Self-calibrated microphone-to-speaker latency measurement with wired baseline subtracted.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct MicCalibration {
    /// Raw round-trip delay measured through the AirPods (ms).
    pub measured_airpods_ms: f32,
    /// Raw round-trip delay measured over a wired speaker/loopback baseline (ms).
    pub wired_baseline_ms: f32,
    /// Confidence weight (`0.0..=1.0`) derived from cross-correlation SNR / repeat consistency.
    pub confidence: f32,
    /// Host buffer level (ms) present during calibration so live buffer deltas stay accurate.
    #[serde(default)]
    pub reference_host_buffer_ms: f32,
}

impl MicCalibration {
    /// Net wireless acoustic latency after subtracting the wired mic/OS baseline.
    #[must_use]
    pub fn net_wireless_ms(&self) -> f32 {
        if !self.measured_airpods_ms.is_finite() || !self.wired_baseline_ms.is_finite() {
            return 0.0;
        }
        (self.measured_airpods_ms - self.wired_baseline_ms).max(0.0)
    }
}

/// Inputs to [`LatencyEstimator::estimate`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LatencyEstimateInput {
    pub codec: AudioCodec,
    pub transport: TransportKind,
    /// AirPods AVDTP Delay Report value in milliseconds (`None` if unreported).
    pub bud_ms: Option<f32>,
    /// Median ACL send-to-completed round-trip latency (ms).
    pub acl_p50_ms: Option<f32>,
    /// 95th-percentile ACL send-to-completed latency (ms).
    pub acl_p95_ms: Option<f32>,
    /// Current host audio ring/pacer buffer depth (ms).
    pub host_buffer_ms: f32,
    /// Optional wired-baseline microphone calibration result.
    pub calibration: Option<MicCalibration>,
}

/// Estimated end-to-end mouth-to-ear latency range.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LatencyRange {
    pub low_ms: f32,
    pub high_ms: f32,
    pub typical_ms: f32,
    /// Display label such as `"40–52 ms"`.
    pub label: String,
    /// `true` if a wired-baseline microphone calibration blended into this estimate.
    pub calibrated: bool,
    /// `true` if live AVDTP `bud_ms` delay reporting was used.
    pub bud_reported: bool,
}

/// Stateless analytical + mic-calibrated end-to-end latency range estimator.
pub struct LatencyEstimator;

impl LatencyEstimator {
    /// Computes an end-to-end latency range from live transport, codec, bud delay,
    /// ACL link telemetry, and optional wired microphone calibration.
    #[must_use]
    pub fn estimate(input: &LatencyEstimateInput) -> LatencyRange {
        let host_buf = if input.host_buffer_ms.is_finite() {
            input.host_buffer_ms.clamp(0.0, 500.0)
        } else {
            0.0
        };

        let (fixed_pipeline_ms, default_bud_ms) = match (input.transport, input.codec) {
            // Calibrated against wired headphones on Windows 11 with an Antlion USB mic
            // (matches airpod-windows/latency_estimate.py):
            //   WinUSB AAC-ELD Gaming (30 ms bud, ~5.8 ms ACL p50): +44.2 ms -> 8.5 ms fixed
            //   WinUSB AAC-ELD Balanced (60 ms bud, ~5.8 ms ACL p50): +75.7 ms -> 8.5 ms fixed
            //   WinUSB AAC-ELD Eco (150 ms bud, ~5.8 ms ACL p50): +161.4 ms -> 8.5 ms fixed
            (TransportKind::UsbHci, AudioCodec::AacEld) => (8.5_f32, 30.0_f32),
            (TransportKind::Pico2W, AudioCodec::AacEld) => (4.5_f32, 30.0_f32),
            (TransportKind::SystemBt, AudioCodec::AacEld) => (24.5_f32, 30.0_f32),
            (TransportKind::UsbHci, AudioCodec::Sbc) => (20.0_f32, 55.0_f32),
            (TransportKind::Pico2W, AudioCodec::Sbc) => (16.0_f32, 55.0_f32),
            (TransportKind::SystemBt, AudioCodec::Sbc) => (36.0_f32, 55.0_f32),
            (TransportKind::UsbHci, AudioCodec::Aac) => (24.0_f32, 95.0_f32),
            (TransportKind::Pico2W, AudioCodec::Aac) => (20.0_f32, 95.0_f32),
            (TransportKind::SystemBt, AudioCodec::Aac) => (40.0_f32, 95.0_f32),
        };

        let (bud_delay_ms, bud_reported) = match input.bud_ms {
            Some(ms) if ms.is_finite() && ms > 0.5 => (ms.clamp(5.0, 500.0), true),
            _ => (default_bud_ms, false),
        };

        let acl_p50 = input
            .acl_p50_ms
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(5.8)
            .clamp(0.5, 250.0);
        let acl_p95 = input
            .acl_p95_ms
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or((acl_p50 + 4.5).max(10.5))
            .max(acl_p50 + 3.0)
            .clamp(acl_p50, 350.0);

        // Match airpod-windows/latency_estimate.py uncertainty span (+/-2 ms, minimum 8 ms span).
        let analytical_low =
            (host_buf + fixed_pipeline_ms + acl_p50 + bud_delay_ms - 2.0).max(15.0);
        let analytical_high =
            (host_buf + fixed_pipeline_ms + acl_p95 + bud_delay_ms + 2.0).max(analytical_low + 8.0);
        let analytical_mid = 0.5 * (analytical_low + analytical_high);
        let half_spread = (0.5 * (analytical_high - analytical_low)).max(4.0);

        let (low_ms, high_ms, typical_ms, calibrated) = match input.calibration {
            Some(cal)
                if cal.measured_airpods_ms.is_finite()
                    && cal.wired_baseline_ms.is_finite()
                    && cal.confidence.is_finite()
                    && cal.confidence > 0.0 =>
            {
                let weight = cal.confidence.clamp(0.0, 0.85);
                let ref_host_buf = if cal.reference_host_buffer_ms.is_finite() {
                    cal.reference_host_buffer_ms.clamp(0.0, 500.0)
                } else {
                    host_buf
                };
                let live_buffer_delta = host_buf - ref_host_buf;
                let calibrated_mid = (cal.net_wireless_ms() + live_buffer_delta).max(10.0);
                let blended_mid = (1.0 - weight) * analytical_mid + weight * calibrated_mid;
                let low = (blended_mid - half_spread).max(5.0);
                let high = (blended_mid + half_spread).max(low + 2.0);
                (low, high, blended_mid, true)
            }
            _ => (analytical_low, analytical_high, analytical_mid, false),
        };

        let label = format!("{}–{} ms", low_ms.round() as u32, high_ms.round() as u32);

        LatencyRange {
            low_ms,
            high_ms,
            typical_ms,
            label,
            calibrated,
            bud_reported,
        }
    }
}

/// Default buffer deadband half-width (ms) around the active stage target.
pub const DEFAULT_DEADBAND_MS: f32 = 5.0;

/// Default sanity cap (ms) rejecting runaway buffer/delay readings.
pub const DEFAULT_SANITY_CAP_MS: f32 = 500.0;

/// Default staged drain targets (ms): `150 -> 60 -> 30 ms`.
pub const DEFAULT_DRAIN_STAGES_MS: [f32; 3] = [150.0, 60.0, 30.0];

/// Default dwell duration (ms) within deadband before stepping down to the next drain stage.
pub const DEFAULT_STAGE_SETTLE_MS: u64 = 1_500;

/// Coordinated frame-pacing action emitted by [`BufferAdjuster`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaceAction {
    /// Nominal `1.0x` pacing (`10 ms` input per `10 ms` frame).
    #[default]
    Normal,
    /// Coordinated `1.1x` drain (`11 ms` input consumed per `10 ms` frame).
    DrainFast,
    /// Coordinated `0.9x` refill (`9 ms` input consumed per `10 ms` frame).
    RefillSlow,
}

impl PaceAction {
    /// Effective consumption rate multiplier (`1.0`, `1.1`, or `0.9`).
    #[must_use]
    pub const fn rate_multiplier(self) -> f32 {
        match self {
            Self::Normal => 1.0,
            Self::DrainFast => 1.1,
            Self::RefillSlow => 0.9,
        }
    }

    /// Milliseconds of source audio consumed per nominal `10 ms` output frame (`10`, `11`, or `9`).
    #[must_use]
    pub const fn consume_ms(self) -> f32 {
        match self {
            Self::Normal => 10.0,
            Self::DrainFast => 11.0,
            Self::RefillSlow => 9.0,
        }
    }

    /// Equivalent send interval (ms) when pacing fixed `480`-sample frames by timer cadence.
    #[must_use]
    pub fn pace_interval_ms(self) -> f32 {
        10.0 / self.rate_multiplier()
    }
}

/// Configuration for [`BufferAdjuster`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BufferAdjusterConfig {
    /// Final desired buffer level in milliseconds (e.g., `30.0` for Gaming).
    pub target_ms: f32,
    /// Half-width deadband (ms) inside which pacing remains `Normal` (`1.0x`).
    pub deadband_ms: f32,
    /// Upper sanity cap (ms); readings above this are clamped/rejected and request a flush.
    pub sanity_cap_ms: f32,
    /// Ordered descending intermediate drain waypoints (default `[150.0, 60.0, 30.0]`).
    pub drain_stages_ms: Vec<f32>,
    /// Time (ms) the observed buffer must stay inside deadband before advancing stages.
    pub stage_settle_ms: u64,
}

impl Default for BufferAdjusterConfig {
    fn default() -> Self {
        Self {
            target_ms: LatencyMode::Gaming.default_target_ms(),
            deadband_ms: DEFAULT_DEADBAND_MS,
            sanity_cap_ms: DEFAULT_SANITY_CAP_MS,
            drain_stages_ms: DEFAULT_DRAIN_STAGES_MS.to_vec(),
            stage_settle_ms: DEFAULT_STAGE_SETTLE_MS,
        }
    }
}

/// Output decision of [`BufferAdjuster::update`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BufferAdjustment {
    pub action: PaceAction,
    pub active_target_ms: f32,
    pub final_target_ms: f32,
    pub stage_index: usize,
    pub total_stages: usize,
    pub error_ms: f32,
    /// `true` if `observed_ms` exceeded `sanity_cap_ms` (`500 ms`).
    pub sanity_capped: bool,
    /// `true` when the pacer should flush/reset the ring rather than trying to drain linearly.
    pub recommend_flush: bool,
}

/// Coordinated `1.1x`/`0.9x` buffer-control state machine with deadband,
/// `500 ms` sanity cap, and staged `150 -> 60 -> 30 ms` drain plan.
#[derive(Debug, Clone)]
pub struct BufferAdjuster {
    config: BufferAdjusterConfig,
    stages: Vec<f32>,
    stage_index: usize,
    settled_since_ms: Option<u64>,
    last_action: PaceAction,
}

impl Default for BufferAdjuster {
    fn default() -> Self {
        Self::new(BufferAdjusterConfig::default())
    }
}

impl BufferAdjuster {
    /// Creates a new adjuster using `config`.
    #[must_use]
    pub fn new(config: BufferAdjusterConfig) -> Self {
        let sanity_cap_ms = if config.sanity_cap_ms.is_finite() {
            config.sanity_cap_ms.max(10.0)
        } else {
            DEFAULT_SANITY_CAP_MS
        };
        let deadband_ms = if config.deadband_ms.is_finite() {
            config.deadband_ms.clamp(0.0, sanity_cap_ms)
        } else {
            DEFAULT_DEADBAND_MS.min(sanity_cap_ms)
        };
        let final_target = if config.target_ms.is_finite() {
            config.target_ms.clamp(10.0, sanity_cap_ms)
        } else {
            LatencyMode::Gaming
                .default_target_ms()
                .clamp(10.0, sanity_cap_ms)
        };
        let stages = build_drain_plan(None, final_target, &config.drain_stages_ms, sanity_cap_ms);
        Self {
            config: BufferAdjusterConfig {
                target_ms: final_target,
                deadband_ms,
                sanity_cap_ms,
                ..config
            },
            stages,
            stage_index: 0,
            settled_since_ms: None,
            last_action: PaceAction::Normal,
        }
    }

    /// Plans a staged drain starting from `current_ms` down toward `target_ms`.
    pub fn set_target_ms(&mut self, target_ms: f32, current_ms: f32) {
        let sanity_cap = if self.config.sanity_cap_ms.is_finite() {
            self.config.sanity_cap_ms.max(10.0)
        } else {
            DEFAULT_SANITY_CAP_MS
        };
        self.config.sanity_cap_ms = sanity_cap;
        let clamped_target = if target_ms.is_finite() {
            target_ms.clamp(10.0, sanity_cap)
        } else {
            self.config.target_ms.clamp(10.0, sanity_cap)
        };
        self.config.target_ms = clamped_target;
        self.stages = build_drain_plan(
            Some(current_ms),
            clamped_target,
            &self.config.drain_stages_ms,
            sanity_cap,
        );
        self.stage_index = 0;
        self.settled_since_ms = None;
        self.last_action = PaceAction::Normal;
    }

    /// Returns the planned target sequence (e.g., `[150.0, 60.0, 30.0]`).
    #[must_use]
    pub fn stages(&self) -> &[f32] {
        &self.stages
    }

    /// Returns the currently active stage target in milliseconds.
    #[must_use]
    pub fn active_target_ms(&self) -> f32 {
        self.stages
            .get(self.stage_index)
            .copied()
            .unwrap_or(self.config.target_ms)
    }

    /// Returns the final requested target latency in milliseconds (not an intermediate drain stage).
    #[must_use]
    pub const fn final_target_ms(&self) -> f32 {
        self.config.target_ms
    }

    /// Evaluates the next pacing action given the current observed buffer/delay (`observed_ms`)
    /// at monotonic timestamp `now_ms`.
    pub fn update(&mut self, observed_ms: f32, now_ms: u64) -> BufferAdjustment {
        let active_target = self.active_target_ms();
        let final_target = self.config.target_ms;

        if !observed_ms.is_finite() || observed_ms < 0.0 || observed_ms > self.config.sanity_cap_ms
        {
            self.settled_since_ms = None;
            self.last_action = PaceAction::Normal;
            let error_ms = if observed_ms.is_finite() {
                observed_ms - active_target
            } else {
                0.0
            };
            return BufferAdjustment {
                action: PaceAction::Normal,
                active_target_ms: active_target,
                final_target_ms: final_target,
                stage_index: self.stage_index,
                total_stages: self.stages.len(),
                error_ms,
                sanity_capped: true,
                recommend_flush: true,
            };
        }

        // If observed buffer already dropped below a later stage waypoint, fast-forward cleanly.
        while self.stage_index + 1 < self.stages.len()
            && observed_ms <= self.stages[self.stage_index + 1] + self.config.deadband_ms
        {
            self.stage_index += 1;
            self.settled_since_ms = None;
        }

        let mut active_target = self.active_target_ms();
        let error_ms = observed_ms - active_target;

        let action = if error_ms > self.config.deadband_ms {
            self.settled_since_ms = None;
            PaceAction::DrainFast
        } else if error_ms < -self.config.deadband_ms {
            self.settled_since_ms = None;
            PaceAction::RefillSlow
        } else {
            // Within deadband: track settle time and advance to next tighter stage once settled.
            let start = *self.settled_since_ms.get_or_insert(now_ms);
            if self.stage_index + 1 < self.stages.len()
                && now_ms.saturating_sub(start) >= self.config.stage_settle_ms
            {
                self.stage_index += 1;
                self.settled_since_ms = None;
                active_target = self.active_target_ms();
                if observed_ms - active_target > self.config.deadband_ms {
                    PaceAction::DrainFast
                } else {
                    PaceAction::Normal
                }
            } else {
                PaceAction::Normal
            }
        };

        self.last_action = action;
        BufferAdjustment {
            action,
            active_target_ms: active_target,
            final_target_ms: final_target,
            stage_index: self.stage_index,
            total_stages: self.stages.len(),
            error_ms: observed_ms - active_target,
            sanity_capped: false,
            recommend_flush: false,
        }
    }

    /// Resets settle state back to the beginning of the current plan.
    pub fn reset(&mut self) {
        self.stage_index = 0;
        self.settled_since_ms = None;
        self.last_action = PaceAction::Normal;
    }
}

fn build_drain_plan(
    current_ms: Option<f32>,
    final_target: f32,
    configured: &[f32],
    sanity_cap_ms: f32,
) -> Vec<f32> {
    let mut plan: Vec<f32> = configured
        .iter()
        .copied()
        .filter(|&stage| stage.is_finite() && stage > final_target && stage <= sanity_cap_ms)
        .filter(|&stage| match current_ms {
            Some(cur) if cur.is_finite() => stage < cur,
            _ => true,
        })
        .collect();
    // Sort descending: e.g. 150.0 -> 60.0 -> 30.0.
    plan.sort_by(|a, b| b.total_cmp(a));
    plan.dedup_by(|a, b| (*a - *b).abs() < 0.5);
    plan.push(final_target);
    plan
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_estimator_analytical_and_mic_calibration_blend() {
        let base_input = LatencyEstimateInput {
            codec: AudioCodec::AacEld,
            transport: TransportKind::UsbHci,
            bud_ms: Some(28.0),
            acl_p50_ms: Some(5.8),
            acl_p95_ms: Some(10.3),
            host_buffer_ms: 0.0,
            calibration: None,
        };
        let analytical = LatencyEstimator::estimate(&base_input);
        assert!(analytical.bud_reported);
        assert!(!analytical.calibrated);
        // Calibrated vs wired (airpod-windows/latency_estimate.py):
        //   low  = 28.0 (bud) + 8.5 (WinUSB ELD fixed) + 5.8 (p50) - 2.0 = 40.3 ms
        //   high = 28.0 (bud) + 8.5 (WinUSB ELD fixed) + 10.3 (p95) + 2.0 = 48.8 ms
        //   mid  = 44.55 ms (matches ~44.2 ms Antlion USB mic wired-baseline measurement)
        assert!((analytical.low_ms - 40.3).abs() < 0.1);
        assert!((analytical.high_ms - 48.8).abs() < 0.1);
        assert!((analytical.typical_ms - 44.55).abs() < 0.1);
        assert_eq!(analytical.label, "40–49 ms");

        // Now add wired-baseline mic calibration measuring net 38 ms with 0.8 confidence.
        let mut cal_input = base_input;
        cal_input.calibration = Some(MicCalibration {
            measured_airpods_ms: 63.0,
            wired_baseline_ms: 25.0,
            confidence: 0.8,
            reference_host_buffer_ms: 0.0,
        });
        let calibrated = LatencyEstimator::estimate(&cal_input);
        assert!(calibrated.calibrated);
        assert!(calibrated.typical_ms < analytical.typical_ms);
        assert!((calibrated.typical_ms - 39.31).abs() < 0.2);
    }

    #[test]
    fn buffer_adjuster_staged_drain_150_60_30_deadband_and_sanity_cap() {
        let mut adj = BufferAdjuster::new(BufferAdjusterConfig::default());
        adj.set_target_ms(30.0, 200.0);
        assert_eq!(adj.stages(), &[150.0, 60.0, 30.0]);

        // Above 500 ms sanity cap -> rejected with recommend_flush.
        let capped = adj.update(550.0, 100);
        assert!(capped.sanity_capped);
        assert!(capped.recommend_flush);
        assert_eq!(capped.action, PaceAction::Normal);

        // At 190 ms -> DrainFast (1.1x / 11 ms) targeting 150 ms stage first.
        let step1 = adj.update(190.0, 200);
        assert_eq!(step1.active_target_ms, 150.0);
        assert_eq!(step1.action, PaceAction::DrainFast);
        assert!((step1.action.rate_multiplier() - 1.1).abs() < 1e-6);
        assert!((step1.action.consume_ms() - 11.0).abs() < 1e-6);

        // Enter deadband around 150 ms (152 ms) -> Normal.
        let settled0 = adj.update(152.0, 1_000);
        assert_eq!(settled0.action, PaceAction::Normal);
        assert_eq!(settled0.active_target_ms, 150.0);

        // After 1500 ms settle dwell -> advances automatically to 60 ms stage and starts DrainFast!
        let step2 = adj.update(150.0, 2_500);
        assert_eq!(step2.active_target_ms, 60.0);
        assert_eq!(step2.action, PaceAction::DrainFast);

        // Settle at 60 ms for 1500 ms -> advances to final 30 ms stage!
        assert_eq!(adj.update(61.0, 3_000).action, PaceAction::Normal);
        let step3 = adj.update(60.0, 4_500);
        assert_eq!(step3.active_target_ms, 30.0);
        assert_eq!(step3.action, PaceAction::DrainFast);

        // Undershoot below 30 - 5 = 25 ms -> RefillSlow (0.9x / 9 ms).
        let low = adj.update(20.0, 5_000);
        assert_eq!(low.action, PaceAction::RefillSlow);
        assert!((low.action.rate_multiplier() - 0.9).abs() < 1e-6);
        assert!((low.action.consume_ms() - 9.0).abs() < 1e-6);

        // Back inside deadband (28 ms) -> Normal.
        let stable = adj.update(28.0, 5_500);
        assert_eq!(stable.action, PaceAction::Normal);
    }

    #[test]
    fn non_finite_inputs_and_low_sanity_cap_do_not_panic_or_emit_nan() {
        let mut low_cap = BufferAdjuster::new(BufferAdjusterConfig {
            target_ms: f32::NAN,
            deadband_ms: f32::NAN,
            sanity_cap_ms: 4.0,
            ..BufferAdjusterConfig::default()
        });
        assert_eq!(low_cap.active_target_ms(), 10.0);
        low_cap.set_target_ms(f32::NAN, f32::INFINITY);
        assert_eq!(low_cap.active_target_ms(), 10.0);

        let mut nan_cap = BufferAdjuster::new(BufferAdjusterConfig {
            target_ms: f32::INFINITY,
            deadband_ms: f32::NEG_INFINITY,
            sanity_cap_ms: f32::NAN,
            ..BufferAdjusterConfig::default()
        });
        assert!(nan_cap.active_target_ms().is_finite());

        let nan_obs = nan_cap.update(f32::NAN, 100);
        assert!(nan_obs.sanity_capped);
        assert!(nan_obs.recommend_flush);
        assert_eq!(nan_obs.error_ms, 0.0);

        let est = LatencyEstimator::estimate(&LatencyEstimateInput {
            codec: AudioCodec::AacEld,
            transport: TransportKind::UsbHci,
            bud_ms: Some(16.0),
            acl_p50_ms: Some(4.0),
            acl_p95_ms: Some(10.0),
            host_buffer_ms: f32::NAN,
            calibration: Some(MicCalibration {
                measured_airpods_ms: 63.0,
                wired_baseline_ms: 25.0,
                confidence: 0.8,
                reference_host_buffer_ms: f32::NAN,
            }),
        });
        assert!(est.calibrated);
        assert!(est.low_ms.is_finite());
        assert!(est.high_ms.is_finite());
        assert!(est.typical_ms.is_finite());
        assert!(est.typical_ms > 20.0);
    }
}
