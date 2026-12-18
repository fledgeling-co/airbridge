//! AirPods Pro 3 optical PPG `RtBuddy` frame codec and rolling heart-rate tracker.
//!
//! Decodes optical photoplethysmography (PPG) telemetry frames into BPM,
//! confidence, skin-contact state, and inter-beat intervals, and maintains
//! rolling min/avg/max statistics, sparkline history, and a 10-second expiry.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use crate::error::ProtocolError;

/// Two-byte magic prefix for framed `RtBuddy` PPG telemetry payloads (`"RT"`).
pub const RTBUDDY_MAGIC: [u8; 2] = [0x52, 0x54];

/// Supported `RtBuddy` binary frame version.
pub const RTBUDDY_VERSION: u8 = 0x01;

/// Fixed byte length of a standard `RtBuddy` PPG telemetry frame.
pub const RTBUDDY_FRAME_LEN: usize = 16;

/// Default staleness expiry window (10 seconds) for live heart-rate readings.
pub const DEFAULT_HR_EXPIRY_MS: u64 = 10_000;

/// Default maximum number of BPM points retained for UI sparklines.
pub const DEFAULT_HR_SPARKLINE_CAP: usize = 60;

/// Default minimum confidence (`0..=100`) required to accept a reading.
pub const DEFAULT_HR_MIN_CONFIDENCE: u8 = 20;

/// Minimum physiological heart rate accepted (BPM).
pub const DEFAULT_MIN_VALID_BPM: f32 = 30.0;

/// Maximum physiological heart rate accepted (BPM).
pub const DEFAULT_MAX_VALID_BPM: f32 = 220.0;

const FLAG_SKIN_CONTACT: u8 = 0x01;
const FLAG_BPM_VALID: u8 = 0x02;
const FLAG_IBI_VALID: u8 = 0x04;

/// Single decoded optical PPG telemetry sample from an `RtBuddy` frame.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RtBuddySample {
    /// Instantaneous heart rate in beats per minute, or `None` while acquiring / no contact.
    pub bpm: Option<f32>,
    /// Signal quality / algorithmic confidence percentage (`0..=100`).
    pub confidence: u8,
    /// `true` when optical proximity confirms ear skin contact.
    pub skin_contact: bool,
    /// Optional inter-beat interval (RR / IBI) in milliseconds.
    pub ibi_ms: Option<u16>,
    /// Monotonic sensor packet sequence counter.
    pub sequence: u16,
    /// Device-local millisecond timestamp.
    pub device_timestamp_ms: u32,
}

/// Encodes an [`RtBuddySample`] into a 16-byte `RtBuddy` binary frame.
#[must_use]
pub fn encode_rtbuddy_frame(sample: &RtBuddySample) -> [u8; RTBUDDY_FRAME_LEN] {
    let mut out = [0u8; RTBUDDY_FRAME_LEN];
    out[0..2].copy_from_slice(&RTBUDDY_MAGIC);
    out[2] = RTBUDDY_VERSION;

    let mut flags = 0u8;
    if sample.skin_contact {
        flags |= FLAG_SKIN_CONTACT;
    }
    let bpm_q8: u16 = match sample.bpm {
        Some(bpm) if bpm.is_finite() && bpm >= 0.0 => {
            flags |= FLAG_BPM_VALID;
            (bpm.clamp(0.0, 255.996) * 256.0).round() as u16
        }
        _ => 0,
    };
    let ibi = match sample.ibi_ms {
        Some(ms) if ms > 0 => {
            flags |= FLAG_IBI_VALID;
            ms
        }
        _ => 0,
    };

    out[3] = flags;
    out[4] = sample.confidence.min(100);
    out[5] = 0;
    out[6..8].copy_from_slice(&bpm_q8.to_le_bytes());
    out[8..10].copy_from_slice(&ibi.to_le_bytes());
    out[10..12].copy_from_slice(&sample.sequence.to_le_bytes());
    out[12..16].copy_from_slice(&sample.device_timestamp_ms.to_le_bytes());
    out
}

/// Decodes a 16-byte `RtBuddy` optical PPG telemetry frame.
pub fn decode_rtbuddy_frame(bytes: &[u8]) -> Result<RtBuddySample, ProtocolError> {
    if bytes.len() < RTBUDDY_FRAME_LEN {
        return Err(ProtocolError::FrameTooShort {
            expected: RTBUDDY_FRAME_LEN,
            actual: bytes.len(),
        });
    }
    if bytes[0..2] != RTBUDDY_MAGIC {
        return Err(ProtocolError::InvalidHeader {
            expected: "RtBuddy magic 'RT' [0x52, 0x54]",
        });
    }
    if bytes[2] != RTBUDDY_VERSION {
        return Err(ProtocolError::UnknownValue {
            field: "rtbuddy_version",
            value: u16::from(bytes[2]),
        });
    }

    let flags = bytes[3];
    let confidence = bytes[4];
    if confidence > 100 {
        return Err(ProtocolError::InvalidPayload(
            "RtBuddy confidence exceeds 100",
        ));
    }

    let skin_contact = (flags & FLAG_SKIN_CONTACT) != 0;
    let bpm_valid = (flags & FLAG_BPM_VALID) != 0;
    let ibi_valid = (flags & FLAG_IBI_VALID) != 0;

    let bpm_q8 = u16::from_le_bytes([bytes[6], bytes[7]]);
    let bpm = if bpm_valid && bpm_q8 > 0 {
        Some(f32::from(bpm_q8) / 256.0)
    } else {
        None
    };

    let ibi_raw = u16::from_le_bytes([bytes[8], bytes[9]]);
    let ibi_ms = if ibi_valid && ibi_raw > 0 {
        Some(ibi_raw)
    } else {
        None
    };

    let sequence = u16::from_le_bytes([bytes[10], bytes[11]]);
    let device_timestamp_ms = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);

    Ok(RtBuddySample {
        bpm,
        confidence,
        skin_contact,
        ibi_ms,
        sequence,
        device_timestamp_ms,
    })
}

/// Configuration for [`HeartRateTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct HeartRateConfig {
    /// Duration (ms) after which live BPM expires if no valid reading arrives (default `10_000`).
    pub expiry_ms: u64,
    /// Maximum number of samples retained in the rolling sparkline history (default `60`).
    pub max_history: usize,
    /// Minimum confidence (`0..=100`) to accept a sample (default `20`).
    pub min_confidence: u8,
    /// Minimum physiological BPM accepted (default `30.0`).
    pub min_valid_bpm: f32,
    /// Maximum physiological BPM accepted (default `220.0`).
    pub max_valid_bpm: f32,
}

impl Default for HeartRateConfig {
    fn default() -> Self {
        Self {
            expiry_ms: DEFAULT_HR_EXPIRY_MS,
            max_history: DEFAULT_HR_SPARKLINE_CAP,
            min_confidence: DEFAULT_HR_MIN_CONFIDENCE,
            min_valid_bpm: DEFAULT_MIN_VALID_BPM,
            max_valid_bpm: DEFAULT_MAX_VALID_BPM,
        }
    }
}

/// Timestamped BPM point stored inside [`HeartRateTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct HeartRatePoint {
    pub timestamp_ms: u64,
    pub bpm: f32,
    pub confidence: u8,
}

/// Summarized heart-rate telemetry snapshot suitable for UI, CLI, and iOS Live Activities.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeartRateSnapshot {
    /// `true` when a valid, unexpired reading exists within `expiry_ms`.
    pub active: bool,
    /// Current rounded BPM when active.
    pub bpm: Option<u16>,
    /// Current unrounded BPM when active.
    pub bpm_exact: Option<f32>,
    /// Minimum BPM across the rolling history window.
    pub min_bpm: Option<u16>,
    /// Mean BPM across the rolling history window.
    pub avg_bpm: Option<u16>,
    /// Maximum BPM across the rolling history window.
    pub max_bpm: Option<u16>,
    /// Confidence of the latest reading (`0` when expired).
    pub confidence: u8,
    /// Latest reported skin-contact status (`false` when expired).
    pub skin_contact: bool,
    /// Rolling rounded BPM values ordered oldest-to-newest for sparkline rendering.
    pub history: Vec<u16>,
    /// Monotonic timestamp (ms) of the last accepted reading.
    pub last_updated_ms: Option<u64>,
    /// Number of valid samples stored in the rolling history window.
    pub sample_count: usize,
}

/// Rolling heart-rate tracker with min/avg/max statistics, sparkline buffer, and 10 s expiry.
#[derive(Debug, Clone)]
pub struct HeartRateTracker {
    config: HeartRateConfig,
    history: VecDeque<HeartRatePoint>,
    last_skin_contact: bool,
    last_contact_ms: Option<u64>,
}

impl Default for HeartRateTracker {
    fn default() -> Self {
        Self::new(HeartRateConfig::default())
    }
}

impl HeartRateTracker {
    /// Creates a new tracker with the supplied configuration.
    #[must_use]
    pub fn new(config: HeartRateConfig) -> Self {
        let cap = config.max_history.max(1);
        Self {
            config: HeartRateConfig {
                max_history: cap,
                ..config
            },
            history: VecDeque::with_capacity(cap),
            last_skin_contact: false,
            last_contact_ms: None,
        }
    }

    /// Decodes a raw `RtBuddy` frame and ingests it at `now_ms`.
    pub fn ingest_frame(&mut self, bytes: &[u8], now_ms: u64) -> Result<bool, ProtocolError> {
        let sample = decode_rtbuddy_frame(bytes)?;
        Ok(self.ingest_sample(&sample, now_ms))
    }

    /// Ingests a decoded [`RtBuddySample`]. Returns `true` if accepted into rolling history.
    pub fn ingest_sample(&mut self, sample: &RtBuddySample, now_ms: u64) -> bool {
        self.last_skin_contact = sample.skin_contact;
        self.last_contact_ms = Some(now_ms);

        if !sample.skin_contact || sample.confidence < self.config.min_confidence {
            return false;
        }
        let Some(bpm) = sample.bpm else {
            return false;
        };
        if !bpm.is_finite() || bpm < self.config.min_valid_bpm || bpm > self.config.max_valid_bpm {
            return false;
        }

        if self.history.len() == self.config.max_history {
            self.history.pop_front();
        }
        self.history.push_back(HeartRatePoint {
            timestamp_ms: now_ms,
            bpm,
            confidence: sample.confidence,
        });
        true
    }

    /// Returns `true` when there is no valid reading within `expiry_ms` (default 10 s).
    #[must_use]
    pub fn is_expired(&self, now_ms: u64) -> bool {
        match self.history.back() {
            Some(latest) => now_ms.saturating_sub(latest.timestamp_ms) > self.config.expiry_ms,
            None => true,
        }
    }

    /// Computes a [`HeartRateSnapshot`] evaluated at `now_ms`.
    #[must_use]
    pub fn snapshot(&self, now_ms: u64) -> HeartRateSnapshot {
        let expired = self.is_expired(now_ms);
        let contact_fresh = self
            .last_contact_ms
            .is_some_and(|ts| now_ms.saturating_sub(ts) <= self.config.expiry_ms);

        if self.history.is_empty() {
            return HeartRateSnapshot {
                active: false,
                bpm: None,
                bpm_exact: None,
                min_bpm: None,
                avg_bpm: None,
                max_bpm: None,
                confidence: 0,
                skin_contact: contact_fresh && self.last_skin_contact,
                history: Vec::new(),
                last_updated_ms: None,
                sample_count: 0,
            };
        }

        let mut min_v = f32::INFINITY;
        let mut max_v = f32::NEG_INFINITY;
        let mut sum = 0.0_f64;
        let mut sparkline = Vec::with_capacity(self.history.len());
        for pt in &self.history {
            min_v = min_v.min(pt.bpm);
            max_v = max_v.max(pt.bpm);
            sum += f64::from(pt.bpm);
            sparkline.push(pt.bpm.round() as u16);
        }
        let avg_v = (sum / (self.history.len() as f64)).round() as u16;
        let latest = self.history.back().expect("non-empty history");

        HeartRateSnapshot {
            active: !expired,
            bpm: (!expired).then_some(latest.bpm.round() as u16),
            bpm_exact: (!expired).then_some(latest.bpm),
            min_bpm: Some(min_v.round() as u16),
            avg_bpm: Some(avg_v),
            max_bpm: Some(max_v.round() as u16),
            confidence: if expired { 0 } else { latest.confidence },
            skin_contact: contact_fresh && self.last_skin_contact,
            history: sparkline,
            last_updated_ms: Some(latest.timestamp_ms),
            sample_count: self.history.len(),
        }
    }

    /// Clears all accumulated heart-rate history and contact state.
    pub fn reset(&mut self) {
        self.history.clear();
        self.last_skin_contact = false;
        self.last_contact_ms = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtbuddy_frame_round_trip_and_validation() {
        let sample = RtBuddySample {
            bpm: Some(72.5),
            confidence: 94,
            skin_contact: true,
            ibi_ms: Some(828),
            sequence: 42,
            device_timestamp_ms: 123_456,
        };
        let encoded = encode_rtbuddy_frame(&sample);
        let decoded = decode_rtbuddy_frame(&encoded).unwrap();
        assert_eq!(decoded.confidence, 94);
        assert!(decoded.skin_contact);
        assert_eq!(decoded.ibi_ms, Some(828));
        assert_eq!(decoded.sequence, 42);
        assert_eq!(decoded.device_timestamp_ms, 123_456);
        assert!((decoded.bpm.unwrap() - 72.5).abs() < 0.01);

        let mut bad_magic = encoded;
        bad_magic[0] = 0x00;
        assert!(matches!(
            decode_rtbuddy_frame(&bad_magic),
            Err(ProtocolError::InvalidHeader { .. })
        ));

        let mut bad_conf = encoded;
        bad_conf[4] = 150;
        assert!(matches!(
            decode_rtbuddy_frame(&bad_conf),
            Err(ProtocolError::InvalidPayload(_))
        ));
    }

    #[test]
    fn tracker_computes_stats_sparkline_and_expires_after_10s() {
        let mut tracker = HeartRateTracker::new(HeartRateConfig {
            max_history: 4,
            ..HeartRateConfig::default()
        });

        let readings = [
            (60.0_f32, 80, 1_000_u64),
            (70.0, 90, 2_000),
            (80.0, 95, 3_000),
        ];
        for (bpm, conf, ts) in readings {
            let accepted = tracker.ingest_sample(
                &RtBuddySample {
                    bpm: Some(bpm),
                    confidence: conf,
                    skin_contact: true,
                    ibi_ms: None,
                    sequence: 1,
                    device_timestamp_ms: ts as u32,
                },
                ts,
            );
            assert!(accepted);
        }

        // Low-confidence and out-of-bounds readings are rejected.
        assert!(!tracker.ingest_sample(
            &RtBuddySample {
                bpm: Some(75.0),
                confidence: 10,
                skin_contact: true,
                ibi_ms: None,
                sequence: 2,
                device_timestamp_ms: 3_500,
            },
            3_500,
        ));
        assert!(!tracker.ingest_sample(
            &RtBuddySample {
                bpm: Some(260.0),
                confidence: 99,
                skin_contact: true,
                ibi_ms: None,
                sequence: 3,
                device_timestamp_ms: 3_600,
            },
            3_600,
        ));

        let snap = tracker.snapshot(5_000);
        assert!(snap.active);
        assert_eq!(snap.bpm, Some(80));
        assert_eq!(snap.min_bpm, Some(60));
        assert_eq!(snap.avg_bpm, Some(70));
        assert_eq!(snap.max_bpm, Some(80));
        assert_eq!(snap.confidence, 95);
        assert_eq!(snap.history, vec![60, 70, 80]);

        // At 13_000 ms (exactly 10_000 ms since last valid BPM at ts=3_000), still active.
        assert!(tracker.snapshot(13_000).active);
        // At 13_001 ms (> 10 s since last valid BPM), live BPM expires!
        let expired = tracker.snapshot(13_001);
        assert!(!expired.active);
        assert_eq!(expired.bpm, None);
        assert_eq!(expired.confidence, 0);
        // Contact telemetry from ts=3_600 expires at 13_601 ms.
        assert!(!tracker.snapshot(13_601).skin_contact);
    }

    #[test]
    fn rolling_history_respects_capacity() {
        let mut tracker = HeartRateTracker::new(HeartRateConfig {
            max_history: 3,
            ..HeartRateConfig::default()
        });
        for (i, bpm) in [60.0, 65.0, 70.0, 75.0].into_iter().enumerate() {
            let ts = (i as u64 + 1) * 1_000;
            let frame = encode_rtbuddy_frame(&RtBuddySample {
                bpm: Some(bpm),
                confidence: 90,
                skin_contact: true,
                ibi_ms: None,
                sequence: i as u16,
                device_timestamp_ms: ts as u32,
            });
            assert!(tracker.ingest_frame(&frame, ts).unwrap());
        }
        let snap = tracker.snapshot(4_500);
        assert_eq!(snap.history, vec![65, 70, 75]);
        assert_eq!(snap.min_bpm, Some(65));
        assert_eq!(snap.avg_bpm, Some(70));
        assert_eq!(snap.max_bpm, Some(75));
    }
}
