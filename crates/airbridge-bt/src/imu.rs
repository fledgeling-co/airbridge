//! Optional AACP `PSM 0x1001` IMU (`0x0017` / `RtBuddy` `devmotion6`) & native H2
//! Head Gesture (`0x004E` / `0x004F`) stream manager.
//!
//! Strictly **OFF by default**: consumes zero Bluetooth ACL bandwidth and zero CPU
//! when disabled, and parses incoming Q15 telemetry through `airbridge-protocol`.

use crate::error::{BtError, BtResult};
use crate::l2cap::{psm, L2capChannel, L2capManager, DEFAULT_L2CAP_MTU};
use airbridge_protocol::aacp::{
    decode_devmotion6_sample, AacpFrame, DevMotion6Sample, HeadGestureNotification,
    NativeHeadGesture,
};
use airbridge_protocol::motion::Quaternion;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

/// Default IMU streaming rate in Hz (balanced for head tracking & ACL bandwidth).
pub const DEFAULT_IMU_RATE_HZ: u8 = 50;
/// Minimum allowed IMU streaming rate in Hz.
pub const MIN_IMU_RATE_HZ: u8 = 25;
/// Maximum allowed IMU streaming rate in Hz.
pub const MAX_IMU_RATE_HZ: u8 = 100;
/// Default ACL byte-rate budget reserved for IMU + gesture telemetry (`6 KB/s`).
///
/// At 100 Hz a 36-byte AACP `devmotion6` frame plus 4-byte L2CAP + 4-byte HCI ACL header
/// uses ~4.4 KB/s, leaving ample BR/EDR 2-DH5/3-DH5 airtime for A2DP audio.
pub const DEFAULT_IMU_ACL_BUDGET_BPS: u32 = 6_000;

/// Configuration for [`ImuStreamManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImuConfig {
    /// Target `devmotion6` sample rate in Hz (`50..=100` typical, clamped `25..=100`).
    pub target_rate_hz: u8,
    /// Maximum ACL throughput budget (bytes/sec) before flagging budget exceedance.
    pub max_acl_bytes_per_sec: u32,
}

impl Default for ImuConfig {
    fn default() -> Self {
        Self {
            target_rate_hz: DEFAULT_IMU_RATE_HZ,
            max_acl_bytes_per_sec: DEFAULT_IMU_ACL_BUDGET_BPS,
        }
    }
}

/// Decoded IMU telemetry sample broadcast by [`ImuStreamManager`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImuSample {
    /// Raw Q15/Q12/Q4 `RtBuddy` `devmotion6` sample parsed by `airbridge-protocol`.
    pub raw: DevMotion6Sample,
    /// Unit orientation quaternion decoded from Q15 components.
    pub quaternion: Quaternion,
    /// Linear acceleration `[ax, ay, az]` in standard gravity (`g`).
    pub accel_g: [f32; 3],
    /// Angular velocity `[gx, gy, gz]` in degrees per second (`deg/s`).
    pub gyro_dps: [f32; 3],
    /// Monotonic sample sequence counter from the earbuds.
    pub sequence: u16,
    /// On-device microsecond timestamp.
    pub timestamp_us: u32,
    /// Host wall-clock receive timestamp in Unix milliseconds.
    pub received_at_ms: u64,
}

impl ImuSample {
    /// Construct an [`ImuSample`] from a decoded [`DevMotion6Sample`].
    #[must_use]
    pub fn from_devmotion6(raw: DevMotion6Sample) -> Self {
        let received_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        Self {
            quaternion: raw.quaternion(),
            accel_g: raw.accel_g(),
            gyro_dps: raw.gyro_dps(),
            sequence: raw.sequence,
            timestamp_us: raw.timestamp_us,
            raw,
            received_at_ms,
        }
    }
}

/// Live IMU sample rate and ACL bandwidth telemetry snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ImuBandwidthStats {
    /// Whether `devmotion6` IMU streaming is currently enabled (`false` by default).
    pub enabled: bool,
    /// Whether native H2 on-chip head-gesture notifications are enabled (`false` by default).
    pub native_gestures_enabled: bool,
    /// Requested IMU rate in Hz (`0` when disabled).
    pub target_rate_hz: u8,
    /// Measured live IMU sample rate over the trailing 1-second window (Hz).
    pub imu_hz: f32,
    /// Measured ACL wire throughput over the trailing 1-second window (bytes/sec).
    pub acl_bytes_per_sec: f32,
    /// Configured ACL bandwidth budget (bytes/sec).
    pub acl_budget_bytes_per_sec: u32,
    /// `true` when `acl_bytes_per_sec <= acl_budget_bytes_per_sec` (always `true` when disabled).
    pub within_budget: bool,
    /// Cumulative decoded IMU samples since creation.
    pub total_samples: u64,
    /// Cumulative decoded native H2 head gestures since creation.
    pub total_gestures: u64,
    /// Cumulative malformed `devmotion6` payload parse errors.
    pub parse_errors: u64,
}

#[derive(Debug, Default)]
struct RollingRateWindow {
    /// `(received_at, acl_wire_bytes)` for samples received in the last 1 second.
    entries: VecDeque<(Instant, usize)>,
}

impl RollingRateWindow {
    fn prune(&mut self, now: Instant) {
        let cutoff = now.checked_sub(Duration::from_secs(1));
        while let Some(&(ts, _)) = self.entries.front() {
            if cutoff.is_some_and(|c| ts < c) {
                self.entries.pop_front();
            } else {
                break;
            }
        }
    }

    fn record(&mut self, now: Instant, acl_wire_bytes: usize) {
        self.prune(now);
        self.entries.push_back((now, acl_wire_bytes));
    }

    fn clear(&mut self) {
        self.entries.clear();
    }

    fn snapshot(&mut self, now: Instant) -> (f32, f32) {
        self.prune(now);
        let count = self.entries.len() as f32;
        let bytes: usize = self.entries.iter().map(|&(_, b)| b).sum();
        (count, bytes as f32)
    }
}

/// Optional AACP `PSM 0x1001` IMU & native H2 Head Gesture stream manager.
///
/// Always initializes in the **disabled** state (`is_enabled() == false`,
/// `is_native_gestures_enabled() == false`) so zero RF airtime or CPU is used unless
/// explicitly activated via [`Self::enable`] or [`Self::set_native_head_gestures`].
pub struct ImuStreamManager {
    channel: Option<Arc<L2capChannel>>,
    enabled: Arc<AtomicBool>,
    native_gestures_enabled: Arc<AtomicBool>,
    target_rate_hz: Arc<AtomicU8>,
    budget_bps: u32,
    window: Arc<StdMutex<RollingRateWindow>>,
    total_samples: Arc<AtomicU64>,
    total_gestures: Arc<AtomicU64>,
    parse_errors: Arc<AtomicU64>,
    sample_tx: broadcast::Sender<ImuSample>,
    gesture_notif_tx: broadcast::Sender<HeadGestureNotification>,
    native_gesture_tx: broadcast::Sender<NativeHeadGesture>,
    other_aacp_rx: Mutex<Option<mpsc::Receiver<AacpFrame>>>,
    rx_task: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for ImuStreamManager {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.rx_task.try_lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

/// Bounded queue depth for non-IMU AACP frames forwarded on an owned `PSM 0x1001` channel.
const OTHER_AACP_CHANNEL_CAPACITY: usize = 64;

impl ImuStreamManager {
    /// Attach an [`ImuStreamManager`] to an already-open AACP `L2capChannel` (`PSM 0x1001`).
    ///
    /// Starts **OFF** by default — does not transmit any `0x0017` or `0x004E` commands until
    /// [`Self::enable`] or [`Self::set_native_head_gestures`] is called. Any non-IMU AACP
    /// frames received on the channel are forwarded to [`Self::take_other_aacp_receiver`].
    pub fn new(channel: L2capChannel, config: ImuConfig) -> Arc<Self> {
        let channel = Arc::new(channel);
        let enabled = Arc::new(AtomicBool::new(false));
        let native_gestures_enabled = Arc::new(AtomicBool::new(false));
        let target_rate_hz = Arc::new(AtomicU8::new(0));
        let window = Arc::new(StdMutex::new(RollingRateWindow::default()));
        let total_samples = Arc::new(AtomicU64::new(0));
        let total_gestures = Arc::new(AtomicU64::new(0));
        let parse_errors = Arc::new(AtomicU64::new(0));
        let (sample_tx, _) = broadcast::channel(256);
        let (gesture_notif_tx, _) = broadcast::channel(64);
        let (native_gesture_tx, _) = broadcast::channel(64);
        let (other_tx, other_rx) = mpsc::channel(OTHER_AACP_CHANNEL_CAPACITY);

        let mgr = Arc::new(Self {
            channel: Some(channel.clone()),
            enabled,
            native_gestures_enabled,
            target_rate_hz,
            budget_bps: config.max_acl_bytes_per_sec.max(1024),
            window,
            total_samples,
            total_gestures,
            parse_errors,
            sample_tx,
            gesture_notif_tx,
            native_gesture_tx,
            other_aacp_rx: Mutex::new(Some(other_rx)),
            rx_task: Mutex::new(None),
        });

        let task_mgr: Weak<Self> = Arc::downgrade(&mgr);
        let task = tokio::spawn(async move {
            while let Some(raw_pdu) = channel.recv().await {
                let Some(mgr) = task_mgr.upgrade() else {
                    break;
                };
                match mgr.ingest_raw_pdu(&raw_pdu) {
                    Ok(Some(other_frame)) => match other_tx.try_send(other_frame) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            trace!("non-IMU AACP forwarding queue full; dropping frame");
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {}
                    },
                    Ok(None) => {}
                    Err(e) => {
                        trace!("ignoring unparseable AACP PDU on PSM 0x1001: {e}");
                    }
                }
            }
        });

        if let Ok(mut guard) = mgr.rx_task.try_lock() {
            *guard = Some(task);
        }
        mgr
    }

    /// Create a standalone/multiplexed [`ImuStreamManager`] without owning an L2CAP channel.
    ///
    /// Useful when an upper layer already owns `PSM 0x1001` and feeds frames into
    /// [`Self::ingest_aacp_frame`] while sending the AACP control bytes returned by
    /// [`Self::build_enable_frame`] / [`Self::build_disable_frame`].
    pub fn standalone(config: ImuConfig) -> Arc<Self> {
        let (sample_tx, _) = broadcast::channel(256);
        let (gesture_notif_tx, _) = broadcast::channel(64);
        let (native_gesture_tx, _) = broadcast::channel(64);
        Arc::new(Self {
            channel: None,
            enabled: Arc::new(AtomicBool::new(false)),
            native_gestures_enabled: Arc::new(AtomicBool::new(false)),
            target_rate_hz: Arc::new(AtomicU8::new(0)),
            budget_bps: config.max_acl_bytes_per_sec.max(1024),
            window: Arc::new(StdMutex::new(RollingRateWindow::default())),
            total_samples: Arc::new(AtomicU64::new(0)),
            total_gestures: Arc::new(AtomicU64::new(0)),
            parse_errors: Arc::new(AtomicU64::new(0)),
            sample_tx,
            gesture_notif_tx,
            native_gesture_tx,
            other_aacp_rx: Mutex::new(None),
            rx_task: Mutex::new(None),
        })
    }

    /// Open an outbound L2CAP `PSM 0x1001` (AACP) channel via [`L2capManager`] and attach an [`ImuStreamManager`].
    pub async fn connect(
        l2cap: &Arc<L2capManager>,
        acl_handle: u16,
        config: ImuConfig,
    ) -> BtResult<Arc<Self>> {
        let ch = l2cap
            .open_channel(acl_handle, psm::AACP, DEFAULT_L2CAP_MTU)
            .await?;
        Ok(Self::new(ch, config))
    }

    /// Stop the background L2CAP reader task (if owned).
    pub async fn shutdown(&self) {
        if let Some(handle) = self.rx_task.lock().await.take() {
            handle.abort();
        }
    }

    /// Returns `true` if `devmotion6` IMU streaming is currently enabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// Returns `true` if native H2 head-gesture notifications are enabled.
    pub fn is_native_gestures_enabled(&self) -> bool {
        self.native_gestures_enabled.load(Ordering::Acquire)
    }

    /// Subscribe to broadcast [`ImuSample`] updates.
    pub fn subscribe_samples(&self) -> broadcast::Receiver<ImuSample> {
        self.sample_tx.subscribe()
    }

    /// Subscribe to full [`HeadGestureNotification`] updates (gesture, confidence, sequence).
    pub fn subscribe_gesture_notifications(&self) -> broadcast::Receiver<HeadGestureNotification> {
        self.gesture_notif_tx.subscribe()
    }

    /// Subscribe to [`NativeHeadGesture`] (`Nod` / `Shake`) events.
    pub fn subscribe_native_gestures(&self) -> broadcast::Receiver<NativeHeadGesture> {
        self.native_gesture_tx.subscribe()
    }

    /// Take the receiver for non-IMU AACP frames arriving on an owned `PSM 0x1001` channel.
    pub async fn take_other_aacp_receiver(&self) -> Option<mpsc::Receiver<AacpFrame>> {
        self.other_aacp_rx.lock().await.take()
    }

    /// Enable `0x0017` `devmotion6` IMU streaming at `rate_hz` (`50..=100` typical, clamped `25..=100`).
    ///
    /// If attached to an `L2capChannel`, transmits the encoded AACP `ImuControl` frame immediately.
    pub async fn enable(&self, rate_hz: u8) -> BtResult<()> {
        let clamped = rate_hz.clamp(MIN_IMU_RATE_HZ, MAX_IMU_RATE_HZ);
        let frame = AacpFrame::start_imu_with_rate(clamped);
        if let Some(ch) = &self.channel {
            ch.send(&frame.encode()).await?;
        }
        self.target_rate_hz.store(clamped, Ordering::Release);
        self.enabled.store(true, Ordering::Release);
        debug!(rate_hz = clamped, "enabled AACP devmotion6 IMU stream");
        Ok(())
    }

    /// Disable `0x0017` `devmotion6` IMU streaming and clear rolling rate/bandwidth counters.
    ///
    /// If attached to an `L2capChannel`, transmits the encoded AACP `stop_imu()` frame immediately.
    pub async fn disable(&self) -> BtResult<()> {
        self.enabled.store(false, Ordering::Release);
        self.target_rate_hz.store(0, Ordering::Release);
        if let Ok(mut w) = self.window.lock() {
            w.clear();
        }
        if let Some(ch) = &self.channel {
            ch.send(&AacpFrame::stop_imu().encode()).await?;
        }
        debug!("disabled AACP devmotion6 IMU stream");
        Ok(())
    }

    /// Enable or disable native H2 on-chip head-gesture notifications (`0x004E`).
    pub async fn set_native_head_gestures(&self, enabled: bool) -> BtResult<()> {
        let frame = AacpFrame::set_head_gestures_enabled(enabled);
        if let Some(ch) = &self.channel {
            ch.send(&frame.encode()).await?;
        }
        self.native_gestures_enabled
            .store(enabled, Ordering::Release);
        debug!(enabled, "updated AACP H2 native head-gesture notifications");
        Ok(())
    }

    /// Build the raw AACP control bytes to start IMU streaming (for multiplexed channels).
    #[must_use]
    pub fn build_enable_frame(rate_hz: u8) -> Vec<u8> {
        AacpFrame::start_imu_with_rate(rate_hz.clamp(MIN_IMU_RATE_HZ, MAX_IMU_RATE_HZ)).encode()
    }

    /// Build the raw AACP control bytes to stop IMU streaming (for multiplexed channels).
    #[must_use]
    pub fn build_disable_frame() -> Vec<u8> {
        AacpFrame::stop_imu().encode()
    }

    /// Snapshot live `imu_hz`, ACL wire bandwidth (bytes/sec), budget status, and counters.
    pub fn stats(&self) -> ImuBandwidthStats {
        let enabled = self.enabled.load(Ordering::Acquire);
        let native_gestures_enabled = self.native_gestures_enabled.load(Ordering::Acquire);
        let (imu_hz, acl_bytes_per_sec) = if enabled {
            self.window
                .lock()
                .map(|mut w| w.snapshot(Instant::now()))
                .unwrap_or((0.0, 0.0))
        } else {
            (0.0, 0.0)
        };

        ImuBandwidthStats {
            enabled,
            native_gestures_enabled,
            target_rate_hz: self.target_rate_hz.load(Ordering::Acquire),
            imu_hz,
            acl_bytes_per_sec,
            acl_budget_bytes_per_sec: self.budget_bps,
            within_budget: !enabled || acl_bytes_per_sec <= (self.budget_bps as f32),
            total_samples: self.total_samples.load(Ordering::Relaxed),
            total_gestures: self.total_gestures.load(Ordering::Relaxed),
            parse_errors: self.parse_errors.load(Ordering::Relaxed),
        }
    }

    /// Decode a raw AACP L2CAP SDU (`PSM 0x1001`).
    ///
    /// Returns `Ok(None)` if the frame was consumed as IMU (`0x0018`) or Head Gesture (`0x004F`),
    /// or `Ok(Some(frame))` for any other AACP frame so callers can forward it.
    pub fn ingest_raw_pdu(&self, raw_pdu: &[u8]) -> BtResult<Option<AacpFrame>> {
        // Fast path: when both IMU and native gestures are OFF, still decode so non-IMU frames pass through,
        // while ignoring any unsolicited IMU data with zero Q15 decode or broadcast overhead.
        let frame = AacpFrame::decode(raw_pdu)
            .map_err(|e| BtError::Protocol(format!("AACP decode error: {e}")))?;
        if self.ingest_aacp_frame(&frame, raw_pdu.len()) {
            Ok(None)
        } else {
            Ok(Some(frame))
        }
    }

    /// Process a decoded [`AacpFrame`]. Returns `true` if handled as IMU or Head Gesture telemetry.
    pub fn ingest_aacp_frame(&self, frame: &AacpFrame, raw_sdu_len: usize) -> bool {
        match frame {
            AacpFrame::ImuData(payload) => {
                // Strictly zero-cost when disabled: do not decode Q15 or broadcast.
                if !self.enabled.load(Ordering::Acquire) {
                    return true;
                }
                match decode_devmotion6_sample(payload) {
                    Ok(dm6) => {
                        // Account for 4-byte L2CAP header + 4-byte HCI ACL header on the wire.
                        let acl_wire_bytes = raw_sdu_len.saturating_add(8);
                        if let Ok(mut w) = self.window.lock() {
                            w.record(Instant::now(), acl_wire_bytes);
                        }
                        self.total_samples.fetch_add(1, Ordering::Relaxed);
                        let sample = ImuSample::from_devmotion6(dm6);
                        let _ = self.sample_tx.send(sample);
                    }
                    Err(e) => {
                        self.parse_errors.fetch_add(1, Ordering::Relaxed);
                        warn!("failed to decode RtBuddy devmotion6 payload: {e}");
                    }
                }
                true
            }
            AacpFrame::HeadGestureEvent(notif) => {
                if !self.native_gestures_enabled.load(Ordering::Acquire) {
                    return true;
                }
                self.total_gestures.fetch_add(1, Ordering::Relaxed);
                let _ = self.gesture_notif_tx.send(*notif);
                let _ = self.native_gesture_tx.send(notif.gesture);
                true
            }
            _ => false,
        }
    }
}
