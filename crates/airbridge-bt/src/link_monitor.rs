//! Rolling 250-packet ACL send-to-completed latency tracker and RSSI/AFH/Link Quality reader.

use crate::error::BtResult;
use crate::hci::HciHost;
use airbridge_protocol::controllers::{RfCoachAssessment, RfHealthInput, RfSignalCoach};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Maximum age of an unacknowledged in-flight ACL timestamp before it is treated as stale/flushed.
const STALE_INFLIGHT_TIMEOUT: Duration = Duration::from_secs(5);

/// Total BR/EDR Adaptive Frequency Hopping RF channels (`0..=78`).
pub const AFH_TOTAL_CHANNELS: u8 = 79;

/// Rolling sample window size for ACL completion latency measurements.
pub const ACL_LATENCY_WINDOW_SIZE: usize = 250;

/// Percentile summary of recent ACL packet completion latencies.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct AclLatencyStats {
    /// Number of samples currently in the rolling window (0..=250).
    pub sample_count: usize,
    /// Median (50th percentile) ACL host-send -> controller-completed latency in ms.
    pub p50_ms: f64,
    /// 95th percentile ACL completion latency in ms.
    pub p95_ms: f64,
    /// Maximum ACL completion latency in the current window in ms.
    pub max_ms: f64,
    /// Minimum ACL completion latency in the current window in ms.
    pub min_ms: f64,
    /// Mean ACL completion latency in the current window in ms.
    pub avg_ms: f64,
    /// Number of ACL packets currently in flight awaiting `NumberOfCompletedPackets`.
    pub inflight_packets: usize,
    /// Total ACL packets completed since reset.
    pub total_completed: u64,
}

/// Combined ACL latency + RF link health telemetry snapshot for an active ACL handle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkHealthSnapshot {
    /// ACL connection handle queried.
    pub handle: u16,
    /// Received Signal Strength Indicator in dBm (`HCI_Read_RSSI`), if supported.
    pub rssi_dbm: Option<i8>,
    /// Controller-specific Link Quality (`0..=255`, higher is better), if supported.
    pub link_quality: Option<u8>,
    /// Whether Adaptive Frequency Hopping (AFH) is enabled on this connection.
    pub afh_enabled: bool,
    /// Raw 79-channel (10-byte) AFH channel map (`HCI_Read_AFH_Channel_Map`), if supported.
    pub afh_channel_map: Option<[u8; 10]>,
    /// Count of active RF channels (1 bits in the 79-bit AFH channel map).
    pub afh_active_channels: u8,
    /// Rolling 250-packet ACL latency statistics.
    pub acl_latency: AclLatencyStats,
}

/// Phase 2 RF link health snapshot directly compatible with [`RfSignalCoach`].
///
/// Bundles ACL p50/p95 ms, RSSI, Link Quality, active AFH channels out of `79`,
/// congestion flag, and the evaluated [`RfCoachAssessment`] for desktop & iOS diagnostics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RfHealthSnapshot {
    /// ACL connection handle queried.
    pub handle: u16,
    /// Median ACL completion latency in ms (`None` if no packets completed yet).
    pub acl_p50_ms: Option<f32>,
    /// 95th-percentile ACL completion latency in ms (`None` if no packets completed yet).
    pub acl_p95_ms: Option<f32>,
    /// Maximum ACL completion latency in the current 250-packet window (ms).
    pub acl_max_ms: Option<f32>,
    /// Received Signal Strength Indicator in dBm (`HCI_Read_RSSI`).
    pub rssi_dbm: Option<i8>,
    /// Controller Link Quality (`0..=255`).
    pub link_quality: Option<u8>,
    /// Whether Adaptive Frequency Hopping is active.
    pub afh_enabled: bool,
    /// Number of active AFH RF channels out of `79` (`None` if unavailable).
    pub afh_active_channels: Option<u8>,
    /// Total Bluetooth Classic RF channels (`79`).
    pub afh_total_channels: u8,
    /// Whether USB 3.x 2.4 GHz RF interference risk was reported by USB topology inspection.
    pub usb3_rfi_risk: bool,
    /// `true` if [`RfSignalCoach`] flagged jitter, weak RSSI, AFH congestion, or USB 3.x RFI.
    pub congested: bool,
    /// Full structured assessment & tips from [`RfSignalCoach`].
    pub assessment: RfCoachAssessment,
}

impl RfHealthSnapshot {
    /// Build an [`RfHealthSnapshot`] from a [`LinkHealthSnapshot`] and USB 3.x RFI flag.
    #[must_use]
    pub fn from_link_health(health: &LinkHealthSnapshot, usb3_rfi_risk: bool) -> Self {
        let has_samples = health.acl_latency.sample_count > 0;
        let acl_p50_ms = has_samples.then_some(health.acl_latency.p50_ms as f32);
        let acl_p95_ms = has_samples.then_some(health.acl_latency.p95_ms as f32);
        let acl_max_ms = has_samples.then_some(health.acl_latency.max_ms as f32);
        let afh_active_channels = if health.afh_enabled && health.afh_channel_map.is_some() {
            Some(health.afh_active_channels)
        } else {
            None
        };

        let input = RfHealthInput {
            acl_p50_ms,
            acl_p95_ms,
            rssi_dbm: health.rssi_dbm,
            link_quality: health.link_quality,
            afh_active_channels,
            usb3_rfi_risk,
        };
        let assessment = RfSignalCoach::assess(&input);

        Self {
            handle: health.handle,
            acl_p50_ms,
            acl_p95_ms,
            acl_max_ms,
            rssi_dbm: health.rssi_dbm,
            link_quality: health.link_quality,
            afh_enabled: health.afh_enabled,
            afh_active_channels,
            afh_total_channels: AFH_TOTAL_CHANNELS,
            usb3_rfi_risk,
            congested: assessment.congested,
            assessment,
        }
    }

    /// Convert directly into [`RfHealthInput`] for `airbridge_protocol::controllers::RfSignalCoach`.
    #[must_use]
    pub const fn to_rf_health_input(&self) -> RfHealthInput {
        RfHealthInput {
            acl_p50_ms: self.acl_p50_ms,
            acl_p95_ms: self.acl_p95_ms,
            rssi_dbm: self.rssi_dbm,
            link_quality: self.link_quality,
            afh_active_channels: self.afh_active_channels,
            usb3_rfi_risk: self.usb3_rfi_risk,
        }
    }
}

#[derive(Debug)]
struct MonitorInner {
    window_size: usize,
    inflight: HashMap<u16, VecDeque<Instant>>,
    samples_ms: VecDeque<f64>,
    total_completed: u64,
}

/// Thread-safe rolling ACL send-to-completed latency tracker.
///
/// Record timestamps whenever an ACL packet is submitted (`record_acl_sent`),
/// and feed controller `NumberOfCompletedPackets` events (`record_acl_completed`)
/// to obtain rolling `p50` / `p95` / `max` latency statistics over the latest 250 packets.
#[derive(Debug)]
pub struct LinkMonitor {
    inner: Mutex<MonitorInner>,
}

impl Default for LinkMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl LinkMonitor {
    /// Create a monitor with the default 250-packet rolling window.
    pub fn new() -> Self {
        Self::with_window(ACL_LATENCY_WINDOW_SIZE)
    }

    /// Create a monitor with a custom rolling window size (minimum 1).
    pub fn with_window(window_size: usize) -> Self {
        let cap = window_size.max(1);
        Self {
            inner: Mutex::new(MonitorInner {
                window_size: cap,
                inflight: HashMap::new(),
                samples_ms: VecDeque::with_capacity(cap),
                total_completed: 0,
            }),
        }
    }

    /// Record that one ACL packet was sent on `handle` right now.
    pub fn record_acl_sent(&self, handle: u16) {
        self.record_acl_sent_at(handle, Instant::now());
    }

    /// Record that one ACL packet was sent on `handle` at a specific `Instant`.
    pub fn record_acl_sent_at(&self, handle: u16, sent_at: Instant) {
        if let Ok(mut guard) = self.inner.lock() {
            let queue = guard.inflight.entry(handle).or_default();
            Self::prune_stale_inflight(queue, sent_at);
            queue.push_back(sent_at);
        }
    }

    /// Roll back a previously recorded ACL send timestamp when `transport.send_acl` returns `Err`
    /// so an unsent packet never permanently skews latency pairing for subsequent packets.
    pub fn cancel_last_acl_sent(&self, handle: u16, sent_at: Instant) {
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(queue) = guard.inflight.get_mut(&handle) {
                if let Some(pos) = queue.iter().rposition(|&ts| ts == sent_at) {
                    queue.remove(pos);
                }
            }
        }
    }

    /// Record `completed_count` packets completed by the controller on `handle` right now.
    pub fn record_acl_completed(&self, handle: u16, completed_count: u16) {
        self.record_acl_completed_at(handle, completed_count, Instant::now());
    }

    /// Record `completed_count` packets completed on `handle` at `completed_at`.
    pub fn record_acl_completed_at(
        &self,
        handle: u16,
        completed_count: u16,
        completed_at: Instant,
    ) {
        if let Ok(mut guard) = self.inner.lock() {
            let mut measured = Vec::with_capacity(completed_count as usize);
            if let Some(queue) = guard.inflight.get_mut(&handle) {
                Self::prune_stale_inflight(queue, completed_at);
                for _ in 0..completed_count {
                    if let Some(sent_at) = queue.pop_front() {
                        let ms = completed_at
                            .saturating_duration_since(sent_at)
                            .as_secs_f64()
                            * 1000.0;
                        measured.push(ms);
                    } else {
                        break;
                    }
                }
            }
            for ms in measured {
                Self::push_sample_locked(&mut guard, ms);
            }
        }
    }

    fn prune_stale_inflight(queue: &mut VecDeque<Instant>, now: Instant) {
        while let Some(&front) = queue.front() {
            if now.saturating_duration_since(front) > STALE_INFLIGHT_TIMEOUT {
                queue.pop_front();
            } else {
                break;
            }
        }
    }

    /// Directly inject a latency sample in milliseconds (useful for tests or external transports).
    pub fn record_latency_sample_ms(&self, ms: f64) {
        if !ms.is_finite() || ms < 0.0 {
            return;
        }
        if let Ok(mut guard) = self.inner.lock() {
            Self::push_sample_locked(&mut guard, ms);
        }
    }

    /// Clear in-flight state for a disconnected ACL handle.
    pub fn clear_handle(&self, handle: u16) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.inflight.remove(&handle);
        }
    }

    /// Reset all samples and in-flight tracking.
    pub fn reset(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.inflight.clear();
            guard.samples_ms.clear();
            guard.total_completed = 0;
        }
    }

    /// Compute current rolling `p50` / `p95` / `max` statistics.
    pub fn stats(&self) -> AclLatencyStats {
        let Ok(guard) = self.inner.lock() else {
            return AclLatencyStats::default();
        };

        let inflight_packets: usize = guard.inflight.values().map(VecDeque::len).sum();
        let n = guard.samples_ms.len();
        if n == 0 {
            return AclLatencyStats {
                inflight_packets,
                total_completed: guard.total_completed,
                ..Default::default()
            };
        }

        let mut sorted: Vec<f64> = guard.samples_ms.iter().copied().collect();
        sorted.sort_by(|a, b| a.total_cmp(b));

        let sum: f64 = sorted.iter().sum();
        AclLatencyStats {
            sample_count: n,
            p50_ms: percentile(&sorted, 50.0),
            p95_ms: percentile(&sorted, 95.0),
            max_ms: *sorted.last().unwrap_or(&0.0),
            min_ms: *sorted.first().unwrap_or(&0.0),
            avg_ms: sum / (n as f64),
            inflight_packets,
            total_completed: guard.total_completed,
        }
    }

    /// Query controller RSSI, Link Quality, and AFH channel map for `handle` and pair with ACL latency stats.
    ///
    /// Controllers that do not implement one of these optional status commands simply produce `None`
    /// for that field rather than failing the entire snapshot.
    pub async fn read_link_health(
        &self,
        hci: &HciHost,
        handle: u16,
    ) -> BtResult<LinkHealthSnapshot> {
        let rssi_dbm = hci.read_rssi(handle).await.ok();
        let link_quality = hci.read_link_quality(handle).await.ok();
        let (afh_enabled, afh_channel_map, afh_active_channels) =
            match hci.read_afh_channel_map(handle).await {
                Ok((mode, map)) if mode != 0 => (true, Some(map), count_afh_active_channels(&map)),
                Ok(_) | Err(_) => (false, None, 0),
            };

        Ok(LinkHealthSnapshot {
            handle,
            rssi_dbm,
            link_quality,
            afh_enabled,
            afh_channel_map,
            afh_active_channels,
            acl_latency: self.stats(),
        })
    }

    /// Query live RF telemetry via `hci` and evaluate it with [`RfSignalCoach`] into an [`RfHealthSnapshot`].
    pub async fn read_rf_health(
        &self,
        hci: &HciHost,
        handle: u16,
        usb3_rfi_risk: bool,
    ) -> BtResult<RfHealthSnapshot> {
        let link_health = self.read_link_health(hci, handle).await?;
        Ok(RfHealthSnapshot::from_link_health(
            &link_health,
            usb3_rfi_risk,
        ))
    }

    /// Build an [`RfHealthSnapshot`] offline from explicit RF readings + current rolling ACL latency stats.
    #[must_use]
    pub fn build_rf_health_snapshot(
        &self,
        handle: u16,
        rssi_dbm: Option<i8>,
        link_quality: Option<u8>,
        afh_enabled: bool,
        afh_active_channels: Option<u8>,
        usb3_rfi_risk: bool,
    ) -> RfHealthSnapshot {
        let stats = self.stats();
        let has_samples = stats.sample_count > 0;
        let acl_p50_ms = has_samples.then_some(stats.p50_ms as f32);
        let acl_p95_ms = has_samples.then_some(stats.p95_ms as f32);
        let acl_max_ms = has_samples.then_some(stats.max_ms as f32);
        let input = RfHealthInput {
            acl_p50_ms,
            acl_p95_ms,
            rssi_dbm,
            link_quality,
            afh_active_channels,
            usb3_rfi_risk,
        };
        let assessment = RfSignalCoach::assess(&input);

        RfHealthSnapshot {
            handle,
            acl_p50_ms,
            acl_p95_ms,
            acl_max_ms,
            rssi_dbm,
            link_quality,
            afh_enabled,
            afh_active_channels,
            afh_total_channels: AFH_TOTAL_CHANNELS,
            usb3_rfi_risk,
            congested: assessment.congested,
            assessment,
        }
    }

    fn push_sample_locked(guard: &mut MonitorInner, ms: f64) {
        if guard.samples_ms.len() >= guard.window_size {
            guard.samples_ms.pop_front();
        }
        guard.samples_ms.push_back(ms);
        guard.total_completed = guard.total_completed.saturating_add(1);
    }
}

/// Count how many of the 79 Bluetooth BR/EDR RF channels are marked active (1) in a 10-byte AFH map.
pub fn count_afh_active_channels(map: &[u8; 10]) -> u8 {
    let mut active = 0u32;
    for (idx, &byte) in map.iter().enumerate() {
        // Bit 7 of byte 9 is reserved (channels 0..=78 occupy 79 bits).
        let masked = if idx == 9 { byte & 0x7F } else { byte };
        active += masked.count_ones();
    }
    active as u8
}

/// Compute linear-interpolated percentile (0.0..=100.0) over a non-empty sorted slice.
fn percentile(sorted: &[f64], pct: f64) -> f64 {
    debug_assert!(!sorted.is_empty());
    if sorted.len() == 1 {
        return sorted[0];
    }
    let clamped = pct.clamp(0.0, 100.0);
    let rank = (clamped / 100.0) * ((sorted.len() - 1) as f64);
    let lo = rank.floor() as usize;
    let hi = rank.ceil() as usize;
    let frac = rank - (lo as f64);
    sorted[lo] + (sorted[hi] - sorted[lo]) * frac
}
