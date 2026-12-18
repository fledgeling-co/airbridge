//! Self-calibrating microphone-to-speaker latency benchmark core.
//!
//! Generates Hann-tapered logarithmic chirp or band-limited impulse probes, detects exact
//! acoustic round-trip delay via normalized matched-filter cross-correlation with parabolic
//! sub-sample peak interpolation, subtracts a wired audio baseline, and persists calibrated
//! profiles atomically as JSON.

use std::collections::BTreeMap;
use std::f64::consts::PI;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static SAVE_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

use airbridge_protocol::latency::MicCalibration;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ring::SAMPLE_RATE;

/// Errors returned by latency benchmark and calibration cache operations.
#[derive(Debug, Error)]
pub enum BenchmarkError {
    #[error("invalid benchmark parameters: {0}")]
    InvalidParams(String),

    #[error("recording too short to contain probe and search window")]
    RecordingTooShort,

    #[error("probe signal not confidently detected (snr_ratio={snr_ratio:.2}, min={min_snr:.2})")]
    LowConfidence { snr_ratio: f64, min_snr: f64 },

    #[error("no valid trials survived outlier filtering")]
    NoValidTrials,

    #[error("I/O error accessing calibration cache: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error in calibration cache: {0}")]
    Json(#[from] serde_json::Error),
}

/// Type of acoustic probe waveform emitted during benchmarking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    /// Logarithmic swept-sine chirp (high noise immunity via matched-filter compression).
    LogChirp,
    /// Band-limited sinc impulse burst (compact time support).
    Impulse,
}

/// Configuration for generating and correlating acoustic latency probes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkConfig {
    pub sample_rate: u32,
    pub probe_kind: ProbeKind,
    /// Probe duration in milliseconds (default `40.0 ms`).
    pub probe_duration_ms: f64,
    /// Start frequency (Hz) for chirp probes (default `500 Hz`).
    pub chirp_start_hz: f64,
    /// End frequency (Hz) for chirp probes (default `4000 Hz`).
    pub chirp_end_hz: f64,
    /// Minimum lag to search (ms, default `0.0 ms`).
    pub min_lag_ms: f64,
    /// Maximum lag to search (ms, default `450.0 ms`).
    pub max_lag_ms: f64,
    /// Minimum peak-to-noise-floor ratio required to accept a trial (default `4.5`).
    pub min_snr_ratio: f64,
    /// Peak linear amplitude (`0.0..=1.0`, default `0.7`).
    pub amplitude: f32,
}

impl Default for BenchmarkConfig {
    fn default() -> Self {
        Self {
            sample_rate: SAMPLE_RATE,
            probe_kind: ProbeKind::LogChirp,
            probe_duration_ms: 40.0,
            chirp_start_hz: 500.0,
            chirp_end_hz: 4_000.0,
            min_lag_ms: 0.0,
            max_lag_ms: 450.0,
            min_snr_ratio: 4.5,
            amplitude: 0.7,
        }
    }
}

/// Single acoustic round-trip correlation measurement.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TrialMeasurement {
    /// Measured acoustic round-trip latency in milliseconds (sub-sample interpolated).
    pub delay_ms: f64,
    /// Lag in fractional samples.
    pub lag_samples: f64,
    /// Normalized correlation peak value (`0.0..=1.0`).
    pub peak_correlation: f64,
    /// Ratio of correlation peak to RMS noise floor outside the peak region.
    pub snr_ratio: f64,
    /// Confidence score (`0.0..=1.0`) derived from correlation magnitude and SNR.
    pub confidence: f64,
}

/// Aggregated statistics across multiple benchmark probe trials.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AggregatedMeasurement {
    pub median_ms: f64,
    pub min_ms: f64,
    pub max_ms: f64,
    pub p95_ms: f64,
    pub std_dev_ms: f64,
    pub mean_confidence: f64,
    pub valid_trials: usize,
    pub total_trials: usize,
}

/// Cached wired-speaker/headphone acoustic + OS audio-stack baseline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WiredBaseline {
    pub measured_ms: f64,
    pub std_dev_ms: f64,
    pub confidence: f64,
    pub sample_rate: u32,
    pub device_label: String,
    pub recorded_at_unix: u64,
}

/// Calibrated wireless AirPods latency entry persisted in [`CalibrationCache`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CalibratedProfile {
    pub profile_key: String,
    pub codec: String,
    pub device_name: String,
    pub raw_airpods_ms: f64,
    pub wired_baseline_ms: f64,
    pub net_wireless_ms: f64,
    pub std_dev_ms: f64,
    pub confidence: f64,
    pub reference_host_buffer_ms: f32,
    pub recorded_at_unix: u64,
}

impl CalibratedProfile {
    /// Converts this calibrated benchmark result into `airbridge-protocol`'s [`MicCalibration`]
    /// so [`airbridge_protocol::latency::LatencyEstimator`] can blend it into live estimates.
    pub fn to_mic_calibration(&self) -> MicCalibration {
        MicCalibration {
            measured_airpods_ms: self.raw_airpods_ms as f32,
            wired_baseline_ms: self.wired_baseline_ms as f32,
            confidence: self.confidence.clamp(0.0, 1.0) as f32,
            reference_host_buffer_ms: self.reference_host_buffer_ms,
        }
    }
}

/// Generates a normalized probe waveform (`f32` mono) according to `config`.
pub fn generate_probe(config: &BenchmarkConfig) -> Result<Vec<f32>, BenchmarkError> {
    if config.sample_rate < 8_000 {
        return Err(BenchmarkError::InvalidParams(
            "sample_rate must be >= 8000 Hz".into(),
        ));
    }
    if !config.probe_duration_ms.is_finite()
        || config.probe_duration_ms <= 0.0
        || config.probe_duration_ms > 10_000.0
    {
        return Err(BenchmarkError::InvalidParams(
            "probe_duration_ms must be finite and within (0, 10000] ms".into(),
        ));
    }
    if !config.amplitude.is_finite()
        || !config.chirp_start_hz.is_finite()
        || !config.chirp_end_hz.is_finite()
    {
        return Err(BenchmarkError::InvalidParams(
            "amplitude and chirp frequencies must be finite".into(),
        ));
    }
    let n = ((config.probe_duration_ms * config.sample_rate as f64) / 1000.0).round() as usize;
    if n < 32 {
        return Err(BenchmarkError::InvalidParams(
            "probe_duration_ms produces fewer than 32 samples".into(),
        ));
    }
    let amp = config.amplitude.clamp(0.05, 1.0) as f64;
    let sr = config.sample_rate as f64;

    let mut out = vec![0.0f32; n];
    match config.probe_kind {
        ProbeKind::LogChirp => {
            let f0 = config.chirp_start_hz.max(50.0);
            let max_f = sr * 0.45;
            if f0 >= max_f {
                return Err(BenchmarkError::InvalidParams(
                    "chirp_start_hz must be below 0.45 * sample_rate".into(),
                ));
            }
            let f1 = config.chirp_end_hz.max(f0 + 100.0).min(max_f);
            if f1 <= f0 {
                return Err(BenchmarkError::InvalidParams(
                    "chirp_end_hz must exceed chirp_start_hz".into(),
                ));
            }
            let dur = n as f64 / sr;
            let k = (f1 / f0).ln() / dur;
            let taper = (n / 10).max(8);

            for (i, sample) in out.iter_mut().enumerate() {
                let t = i as f64 / sr;
                let phase = 2.0 * PI * f0 * ((k * t).exp() - 1.0) / k;
                let env = if i < taper {
                    0.5 * (1.0 - (PI * i as f64 / taper as f64).cos())
                } else if i >= n - taper {
                    0.5 * (1.0 - (PI * (n - 1 - i) as f64 / taper as f64).cos())
                } else {
                    1.0
                };
                *sample = (amp * env * phase.sin()) as f32;
            }
        }
        ProbeKind::Impulse => {
            // Band-limited Hann-windowed sinc pulse centered at `n / 2`.
            let center = (n as f64 - 1.0) * 0.5;
            let cutoff = (config.chirp_end_hz / sr).clamp(0.02, 0.42);
            let mut max_abs = 0.0f64;
            let mut tmp = vec![0.0f64; n];
            for (i, slot) in tmp.iter_mut().enumerate() {
                let t = i as f64 - center;
                let sinc = if t.abs() < 1e-12 {
                    2.0 * cutoff
                } else {
                    (2.0 * PI * cutoff * t).sin() / (PI * t)
                };
                let hann = 0.5 * (1.0 - (2.0 * PI * i as f64 / (n - 1) as f64).cos());
                let v = sinc * hann;
                max_abs = max_abs.max(v.abs());
                *slot = v;
            }
            let scale = if max_abs > 1e-12 { amp / max_abs } else { 0.0 };
            for (dst, src) in out.iter_mut().zip(tmp) {
                *dst = (src * scale) as f32;
            }
        }
    }
    Ok(out)
}

/// Measures acoustic round-trip delay by matched-filter cross-correlation of `probe` against
/// `recorded` microphone PCM, with parabolic sub-sample peak refinement.
pub fn measure_roundtrip_ms(
    probe: &[f32],
    recorded: &[f32],
    config: &BenchmarkConfig,
) -> Result<TrialMeasurement, BenchmarkError> {
    if config.sample_rate < 8_000 {
        return Err(BenchmarkError::InvalidParams(
            "sample_rate must be >= 8000 Hz".into(),
        ));
    }
    if !config.min_lag_ms.is_finite()
        || !config.max_lag_ms.is_finite()
        || !config.min_snr_ratio.is_finite()
    {
        return Err(BenchmarkError::InvalidParams(
            "lag bounds and min_snr_ratio must be finite".into(),
        ));
    }
    if probe.len() < 16 {
        return Err(BenchmarkError::InvalidParams(
            "probe must have at least 16 samples".into(),
        ));
    }
    if probe.iter().any(|s| !s.is_finite()) || recorded.iter().any(|s| !s.is_finite()) {
        return Err(BenchmarkError::InvalidParams(
            "probe and recorded audio must contain only finite samples".into(),
        ));
    }
    let sr = config.sample_rate as f64;
    let min_lag = ((config.min_lag_ms.max(0.0) * sr) / 1000.0).floor() as usize;
    let max_lag = ((config.max_lag_ms.max(config.min_lag_ms) * sr) / 1000.0).ceil() as usize;
    if recorded.len() < probe.len() + min_lag {
        return Err(BenchmarkError::RecordingTooShort);
    }
    let max_valid_lag = max_lag.min(recorded.len() - probe.len());
    if max_valid_lag <= min_lag {
        return Err(BenchmarkError::RecordingTooShort);
    }

    let probe_energy: f64 = probe.iter().map(|&x| (x as f64) * (x as f64)).sum();
    if probe_energy <= 1e-12 {
        return Err(BenchmarkError::InvalidParams("probe energy is zero".into()));
    }
    let probe_norm = probe_energy.sqrt();

    // Prefix sum of squared recorded samples for O(1) window energy normalization per lag.
    let mut prefix_sq = Vec::with_capacity(recorded.len() + 1);
    prefix_sq.push(0.0f64);
    let mut acc = 0.0f64;
    for &s in recorded {
        acc += (s as f64) * (s as f64);
        prefix_sq.push(acc);
    }

    let span = max_valid_lag - min_lag + 1;
    let mut corr = vec![0.0f64; span];
    let mut best_idx = 0usize;
    let mut best_abs = -1.0f64;

    for (offset, lag) in (min_lag..=max_valid_lag).enumerate() {
        let mut dot = 0.0f64;
        for (i, &p) in probe.iter().enumerate() {
            dot += (p as f64) * (recorded[lag + i] as f64);
        }
        let win_energy = (prefix_sq[lag + probe.len()] - prefix_sq[lag]).max(1e-12);
        let norm_corr = dot / (probe_norm * win_energy.sqrt());
        corr[offset] = norm_corr;
        let mag = norm_corr.abs();
        if mag > best_abs {
            best_abs = mag;
            best_idx = offset;
        }
    }

    // Compute noise floor RMS excluding a +/- probe_len/4 neighborhood around the peak.
    let guard = (probe.len() / 4).max(16);
    let mut floor_sq = 0.0f64;
    let mut floor_cnt = 0usize;
    for (i, &c) in corr.iter().enumerate() {
        if i.abs_diff(best_idx) > guard {
            floor_sq += c * c;
            floor_cnt += 1;
        }
    }
    if floor_cnt == 0 {
        return Err(BenchmarkError::RecordingTooShort);
    }
    let noise_rms = (floor_sq / floor_cnt as f64).sqrt().max(1e-6);
    let snr_ratio = best_abs / noise_rms;
    if !snr_ratio.is_finite() || snr_ratio < config.min_snr_ratio {
        return Err(BenchmarkError::LowConfidence {
            snr_ratio,
            min_snr: config.min_snr_ratio,
        });
    }

    // Parabolic sub-sample peak interpolation on |corr|.
    let frac = if best_idx > 0 && best_idx + 1 < corr.len() {
        let y0 = corr[best_idx - 1].abs();
        let y1 = corr[best_idx].abs();
        let y2 = corr[best_idx + 1].abs();
        let denom = y0 - 2.0 * y1 + y2;
        if denom.abs() > 1e-12 {
            (0.5 * (y0 - y2) / denom).clamp(-0.5, 0.5)
        } else {
            0.0
        }
    } else {
        0.0
    };

    let lag_samples = (min_lag + best_idx) as f64 + frac;
    let delay_ms = (lag_samples * 1000.0) / sr;
    let confidence =
        ((snr_ratio / 15.0).min(1.0) * 0.65 + best_abs.min(1.0) * 0.35).clamp(0.0, 1.0);

    Ok(TrialMeasurement {
        delay_ms,
        lag_samples,
        peak_correlation: best_abs.min(1.0),
        snr_ratio,
        confidence,
    })
}

/// Aggregates multiple [`TrialMeasurement`]s with MAD outlier rejection.
pub fn aggregate_trials(
    trials: &[TrialMeasurement],
) -> Result<AggregatedMeasurement, BenchmarkError> {
    if trials.is_empty() {
        return Err(BenchmarkError::NoValidTrials);
    }

    let mut delays: Vec<f64> = trials.iter().map(|t| t.delay_ms).collect();
    delays.sort_by(|a, b| a.total_cmp(b));
    let raw_median = median_sorted(&delays);

    // Reject gross outliers (> max(15 ms, 3 * MAD) away from raw median).
    let mut abs_devs: Vec<f64> = delays.iter().map(|d| (d - raw_median).abs()).collect();
    abs_devs.sort_by(|a, b| a.total_cmp(b));
    let mad = median_sorted(&abs_devs);
    let max_dev = (3.5 * mad).max(15.0);

    let filtered: Vec<&TrialMeasurement> = trials
        .iter()
        .filter(|t| (t.delay_ms - raw_median).abs() <= max_dev)
        .collect();
    if filtered.is_empty() {
        return Err(BenchmarkError::NoValidTrials);
    }

    let mut clean_delays: Vec<f64> = filtered.iter().map(|t| t.delay_ms).collect();
    clean_delays.sort_by(|a, b| a.total_cmp(b));
    let median_ms = median_sorted(&clean_delays);
    let min_ms = clean_delays[0];
    let max_ms = *clean_delays.last().unwrap_or(&median_ms);
    let p95_idx = (((clean_delays.len() as f64) * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(clean_delays.len() - 1);
    let p95_ms = clean_delays[p95_idx];

    let mean = clean_delays.iter().sum::<f64>() / clean_delays.len() as f64;
    let variance = clean_delays
        .iter()
        .map(|d| (d - mean) * (d - mean))
        .sum::<f64>()
        / clean_delays.len() as f64;
    let std_dev_ms = variance.sqrt();
    let mean_confidence =
        filtered.iter().map(|t| t.confidence).sum::<f64>() / filtered.len() as f64;

    Ok(AggregatedMeasurement {
        median_ms,
        min_ms,
        max_ms,
        p95_ms,
        std_dev_ms,
        mean_confidence,
        valid_trials: filtered.len(),
        total_trials: trials.len(),
    })
}

/// Subtracts the wired audio baseline from an AirPods benchmark measurement to produce
/// a [`CalibratedProfile`].
pub fn calibrate_wireless(
    profile_key: impl Into<String>,
    codec: impl Into<String>,
    device_name: impl Into<String>,
    wireless: &AggregatedMeasurement,
    baseline: &WiredBaseline,
    reference_host_buffer_ms: f32,
) -> CalibratedProfile {
    let net_wireless_ms = (wireless.median_ms - baseline.measured_ms).max(0.0);
    // Combine repeatability consistency and correlation confidence.
    let jitter_penalty = (1.0 - (wireless.std_dev_ms / 40.0)).clamp(0.4, 1.0);
    let confidence =
        (wireless.mean_confidence * baseline.confidence.sqrt() * jitter_penalty).clamp(0.0, 1.0);

    CalibratedProfile {
        profile_key: profile_key.into(),
        codec: codec.into(),
        device_name: device_name.into(),
        raw_airpods_ms: wireless.median_ms,
        wired_baseline_ms: baseline.measured_ms,
        net_wireless_ms,
        std_dev_ms: wireless.std_dev_ms,
        confidence,
        reference_host_buffer_ms,
        recorded_at_unix: now_unix_secs(),
    }
}

/// Persistent JSON calibration cache storing wired baseline + per-profile wireless measurements.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CalibrationCache {
    pub schema_version: u32,
    pub wired_baseline: Option<WiredBaseline>,
    pub profiles: BTreeMap<String, CalibratedProfile>,
}

impl CalibrationCache {
    /// Current JSON cache schema version.
    pub const SCHEMA_VERSION: u32 = 1;

    /// Creates an empty calibration cache.
    pub fn new() -> Self {
        Self {
            schema_version: Self::SCHEMA_VERSION,
            wired_baseline: None,
            profiles: BTreeMap::new(),
        }
    }

    /// Returns the canonical per-OS default cache file path.
    pub fn default_path() -> PathBuf {
        #[cfg(target_os = "windows")]
        {
            if let Ok(local) = std::env::var("LOCALAPPDATA") {
                return PathBuf::from(local)
                    .join("gamepods")
                    .join("calibration.json");
            }
        }
        #[cfg(target_os = "macos")]
        {
            if let Ok(home) = std::env::var("HOME") {
                return PathBuf::from(home)
                    .join("Library")
                    .join("Application Support")
                    .join("gamepods")
                    .join("calibration.json");
            }
        }
        #[cfg(target_os = "linux")]
        {
            if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
                if !xdg.trim().is_empty() {
                    return PathBuf::from(xdg).join("gamepods").join("calibration.json");
                }
            }
            if let Ok(home) = std::env::var("HOME") {
                return PathBuf::from(home)
                    .join(".config")
                    .join("gamepods")
                    .join("calibration.json");
            }
        }
        PathBuf::from("gamepods-calibration.json")
    }

    /// Loads the cache from `path`, returning an empty cache if the file does not exist yet.
    pub fn load_from_path(path: &Path) -> Result<Self, BenchmarkError> {
        if !path.exists() {
            return Ok(Self::new());
        }
        let raw = std::fs::read_to_string(path)?;
        let mut cache: Self = serde_json::from_str(&raw)?;
        if cache.schema_version == 0 {
            cache.schema_version = Self::SCHEMA_VERSION;
        }
        Ok(cache)
    }

    /// Persists the cache atomically (`write temp + sync_all + rename`) so crashes and
    /// concurrent writers never corrupt JSON or leak orphaned temp files.
    pub fn save_atomic(&self, path: &Path) -> Result<(), BenchmarkError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let seq = SAVE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            ".{}.tmp.{}.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("calibration.json"),
            std::process::id(),
            seq
        );
        let tmp_path = path.with_file_name(tmp_name);
        let json = serde_json::to_string_pretty(self)?;
        let write_result = (|| -> std::io::Result<()> {
            let mut file = std::fs::File::create(&tmp_path)?;
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp_path, path)?;
            Ok(())
        })();
        if let Err(err) = write_result {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        Ok(())
    }

    /// Records or updates the wired acoustic baseline.
    pub fn set_wired_baseline(&mut self, baseline: WiredBaseline) {
        self.wired_baseline = Some(baseline);
    }

    /// Inserts or replaces a calibrated wireless profile entry.
    pub fn upsert_profile(&mut self, profile: CalibratedProfile) {
        self.profiles.insert(profile.profile_key.clone(), profile);
    }

    /// Looks up a calibrated wireless profile by key.
    pub fn get_profile(&self, key: &str) -> Option<&CalibratedProfile> {
        self.profiles.get(key)
    }
}

fn median_sorted(sorted: &[f64]) -> f64 {
    let n = sorted.len();
    if n == 0 {
        0.0
    } else if n % 2 == 1 {
        sorted[n / 2]
    } else {
        0.5 * (sorted[n / 2 - 1] + sorted[n / 2])
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthesize_recording(probe: &[f32], delay_ms: f64, sr: u32, noise_amp: f32) -> Vec<f32> {
        let total = sr as usize; // 1 second
        let mut rec = vec![0.0f32; total];
        let delay_samples = (delay_ms * sr as f64) / 1000.0;
        let int_delay = delay_samples.floor() as usize;
        let frac = (delay_samples - int_delay as f64) as f32;

        // Inject attenuated & fractionally delayed probe.
        for i in 0..probe.len() {
            let s0 = probe[i] * 0.45;
            if int_delay + i < total {
                rec[int_delay + i] += s0 * (1.0 - frac);
            }
            if int_delay + i + 1 < total {
                rec[int_delay + i + 1] += s0 * frac;
            }
        }

        // Deterministic low-level pseudo-random background noise.
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        for s in &mut rec {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let n = (((state >> 33) as f32) / (u32::MAX as f32 / 2.0)) - 1.0;
            *s += n * noise_amp;
        }
        rec
    }

    #[test]
    fn chirp_cross_correlation_recovers_exact_delay_with_noise() {
        let cfg = BenchmarkConfig::default();
        let probe = generate_probe(&cfg).unwrap();
        let recorded = synthesize_recording(&probe, 67.35, cfg.sample_rate, 0.03);
        let m = measure_roundtrip_ms(&probe, &recorded, &cfg).unwrap();
        assert!(
            (m.delay_ms - 67.35).abs() < 0.1,
            "expected ~67.35 ms, got {:.3} ms",
            m.delay_ms
        );
        assert!(m.confidence > 0.7);
    }

    #[test]
    fn impulse_probe_recovers_exact_delay() {
        let cfg = BenchmarkConfig {
            probe_kind: ProbeKind::Impulse,
            probe_duration_ms: 20.0,
            ..Default::default()
        };
        let probe = generate_probe(&cfg).unwrap();
        let recorded = synthesize_recording(&probe, 42.5, cfg.sample_rate, 0.005);
        let m = measure_roundtrip_ms(&probe, &recorded, &cfg).unwrap();
        assert!(
            (m.delay_ms - 42.5).abs() < 0.15,
            "expected ~42.5 ms, got {:.3} ms",
            m.delay_ms
        );
    }

    #[test]
    fn pure_noise_is_rejected_with_low_confidence() {
        let cfg = BenchmarkConfig::default();
        let probe = generate_probe(&cfg).unwrap();
        let noise_only = vec![0.001f32; cfg.sample_rate as usize];
        let err = measure_roundtrip_ms(&probe, &noise_only, &cfg).unwrap_err();
        assert!(matches!(err, BenchmarkError::LowConfidence { .. }));
    }

    #[test]
    fn baseline_subtraction_outlier_rejection_and_json_persistence() {
        let trials = vec![
            TrialMeasurement {
                delay_ms: 72.1,
                lag_samples: 0.0,
                peak_correlation: 0.9,
                snr_ratio: 14.0,
                confidence: 0.92,
            },
            TrialMeasurement {
                delay_ms: 72.4,
                lag_samples: 0.0,
                peak_correlation: 0.88,
                snr_ratio: 13.5,
                confidence: 0.90,
            },
            TrialMeasurement {
                delay_ms: 71.9,
                lag_samples: 0.0,
                peak_correlation: 0.91,
                snr_ratio: 14.5,
                confidence: 0.93,
            },
            TrialMeasurement {
                delay_ms: 260.0,
                lag_samples: 0.0,
                peak_correlation: 0.5,
                snr_ratio: 5.0,
                confidence: 0.50,
            }, // outlier
            TrialMeasurement {
                delay_ms: 72.2,
                lag_samples: 0.0,
                peak_correlation: 0.89,
                snr_ratio: 14.0,
                confidence: 0.91,
            },
        ];
        let agg = aggregate_trials(&trials).unwrap();
        assert_eq!(agg.valid_trials, 4);
        assert!((agg.median_ms - 72.15).abs() < 0.1);

        let baseline = WiredBaseline {
            measured_ms: 26.0,
            std_dev_ms: 0.4,
            confidence: 0.95,
            sample_rate: SAMPLE_RATE,
            device_label: "Wired Desk Speakers".into(),
            recorded_at_unix: 1_700_000_000,
        };
        let profile = calibrate_wireless(
            "airpods_pro_3:aac_eld",
            "aac_eld",
            "AirPods Pro 3",
            &agg,
            &baseline,
            10.0,
        );
        assert!((profile.net_wireless_ms - 46.15).abs() < 0.1);
        let mic_cal = profile.to_mic_calibration();
        assert!((mic_cal.net_wireless_ms() - 46.15).abs() < 0.2);

        let tmp =
            std::env::temp_dir().join(format!("gamepods_cal_test_{}.json", std::process::id()));
        let mut cache = CalibrationCache::new();
        cache.set_wired_baseline(baseline);
        cache.upsert_profile(profile.clone());
        cache.save_atomic(&tmp).unwrap();

        let reloaded = CalibrationCache::load_from_path(&tmp).unwrap();
        assert_eq!(reloaded, cache);
        assert_eq!(
            reloaded.get_profile("airpods_pro_3:aac_eld"),
            Some(&profile)
        );
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn calibration_cache_concurrent_save_atomic_never_collides() {
        let dir =
            std::env::temp_dir().join(format!("gamepods_cal_concurrent_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("calibration.json");
        let handles: Vec<_> = (0..8)
            .map(|idx| {
                let p = path.clone();
                std::thread::spawn(move || {
                    let mut cache = CalibrationCache::new();
                    cache.set_wired_baseline(WiredBaseline {
                        measured_ms: 20.0 + idx as f64,
                        std_dev_ms: 0.3,
                        confidence: 0.9,
                        sample_rate: SAMPLE_RATE,
                        device_label: format!("Speaker {idx}"),
                        recorded_at_unix: 1_700_000_000 + idx as u64,
                    });
                    cache.save_atomic(&p).unwrap();
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let reloaded = CalibrationCache::load_from_path(&path).unwrap();
        assert!(reloaded.wired_baseline.is_some());
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(
            leftovers.is_empty(),
            "orphaned tmp files left behind: {leftovers:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn benchmark_rejects_nan_invalid_chirp_and_empty_noise_floor() {
        let mut bad_chirp = BenchmarkConfig {
            sample_rate: 8_000,
            chirp_start_hz: 3_600.0,
            ..BenchmarkConfig::default()
        };
        assert!(matches!(
            generate_probe(&bad_chirp),
            Err(BenchmarkError::InvalidParams(_))
        ));
        bad_chirp.probe_duration_ms = f64::INFINITY;
        assert!(matches!(
            generate_probe(&bad_chirp),
            Err(BenchmarkError::InvalidParams(_))
        ));

        let cfg = BenchmarkConfig::default();
        let probe = generate_probe(&cfg).unwrap();
        let mut recorded = vec![0.0f32; probe.len() + 24_000];
        recorded[500] = f32::NAN;
        assert!(matches!(
            measure_roundtrip_ms(&probe, &recorded, &cfg),
            Err(BenchmarkError::InvalidParams(_))
        ));

        // Narrow search span with zero samples outside the peak guard must fail RecordingTooShort.
        let narrow_cfg = BenchmarkConfig {
            min_lag_ms: 0.0,
            max_lag_ms: 5.0,
            ..BenchmarkConfig::default()
        };
        let short_rec = vec![0.01f32; probe.len() + 250];
        assert!(matches!(
            measure_roundtrip_ms(&probe, &short_rec, &narrow_cfg),
            Err(BenchmarkError::RecordingTooShort)
        ));
    }
}
