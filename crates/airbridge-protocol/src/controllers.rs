//! Deterministic automation & coaching state machines for AirPods:
//!
//! - [`AutoSwitchController`]: pulls AirPods onto the local host only after sustained
//!   local playback, never steals audio during an active remote phone call, and
//!   enforces a 5-second anti-ping-pong grace window after releases or handoffs.
//! - [`AutoPauseController`]: pauses local media on ear removal or remote handoff
//!   while explicitly ignoring `SOURCE_NONE` notifications emitted during local
//!   AVDTP suspend standby.
//! - [`BatteryCoach`]: 20% / 10% low-battery alerts, Case 100% charged alert,
//!   single-bud rotation coaching (`< 15%` vs `>= 60%`), and single-bud mono downmix.
//! - [`WalkAwayController`]: pauses & releases audio to iPhone when screen locks or
//!   RSSI stays below `-72 dBm` for `5 s`.
//! - [`RfSignalCoach`]: diagnoses ACL p95 spikes, weak RSSI, congested AFH channels
//!   (`< 40/79`), and USB 3.x RFI with actionable tips and `+10 ms` buffer recommendations.

use serde::{Deserialize, Serialize};

use crate::aacp::{AudioSourceInfo, AudioSourceType, EarDetection};

/// Default sustained local playback duration (ms) before pulling AirPods automatically.
pub const DEFAULT_SUSTAINED_PLAYBACK_MS: u64 = 1_200;

/// Default anti-ping-pong grace period (5 seconds) after a release or remote handoff.
pub const DEFAULT_ANTI_PING_PONG_GRACE_MS: u64 = 5_000;

/// Default window (ms) in which reinserting removed buds automatically resumes playback.
pub const DEFAULT_REINSERT_RESUME_WINDOW_MS: u64 = 30_000;

/// Default RSSI threshold (dBm) for walk-away handoff (`-72 dBm`).
pub const DEFAULT_WALK_AWAY_RSSI_DBM: i8 = -72;

/// Default sustained duration (5 seconds) below walk-away RSSI threshold.
pub const DEFAULT_WALK_AWAY_SUSTAIN_MS: u64 = 5_000;

/// Default cooldown (15 seconds) between walk-away triggers.
pub const DEFAULT_WALK_AWAY_COOLDOWN_MS: u64 = 15_000;

/// Configuration for [`AutoSwitchController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoSwitchConfig {
    pub enabled: bool,
    /// Continuous local audio playback required before claiming ownership (default `1_200 ms`).
    pub sustained_playback_ms: u64,
    /// Anti-ping-pong grace period after a handoff or local release (default `5_000 ms`).
    pub anti_ping_pong_grace_ms: u64,
}

impl Default for AutoSwitchConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            sustained_playback_ms: DEFAULT_SUSTAINED_PLAYBACK_MS,
            anti_ping_pong_grace_ms: DEFAULT_ANTI_PING_PONG_GRACE_MS,
        }
    }
}

/// Snapshot of system and AirPods state passed into [`AutoSwitchController::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AutoSwitchInput {
    pub connected: bool,
    pub local_audio_playing: bool,
    pub audio_owned_locally: bool,
    pub any_bud_in_ear: bool,
    /// Current audio source type active on a remote peer (e.g., iPhone call or media).
    pub remote_source: AudioSourceType,
}

/// Action decision returned by [`AutoSwitchController::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoSwitchDecision {
    NoAction,
    /// Sustained playback threshold met and all guards clear -> claim AirPods ownership!
    ClaimAudio,
    /// Blocked because a remote device has an active phone/voice call (`SOURCE_CALL`).
    SuppressedByCall,
    /// Blocked by the 5-second anti-ping-pong grace window after a handoff or release.
    SuppressedByGrace {
        remaining_ms: u64,
    },
    /// Local audio is playing, waiting for sustained playback threshold.
    WaitingSustainedPlayback {
        elapsed_ms: u64,
        required_ms: u64,
    },
}

/// Auto-Switch controller with sustained playback pull, phone-call guard, and 5 s anti-ping-pong grace.
#[derive(Debug, Clone)]
pub struct AutoSwitchController {
    config: AutoSwitchConfig,
    playback_started_ms: Option<u64>,
    grace_until_ms: Option<u64>,
}

impl Default for AutoSwitchController {
    fn default() -> Self {
        Self::new(AutoSwitchConfig::default())
    }
}

impl AutoSwitchController {
    #[must_use]
    pub fn new(config: AutoSwitchConfig) -> Self {
        Self {
            config,
            playback_started_ms: None,
            grace_until_ms: None,
        }
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.config.enabled = enabled;
        if !enabled {
            self.playback_started_ms = None;
        }
    }

    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Starts the 5-second anti-ping-pong grace window when audio hands off to a remote Apple device.
    pub fn record_remote_handoff(&mut self, now_ms: u64) {
        self.playback_started_ms = None;
        self.grace_until_ms = Some(now_ms.saturating_add(self.config.anti_ping_pong_grace_ms));
    }

    /// Starts the 5-second anti-ping-pong grace window after the user explicitly releases audio.
    pub fn record_local_release(&mut self, now_ms: u64) {
        self.playback_started_ms = None;
        self.grace_until_ms = Some(now_ms.saturating_add(self.config.anti_ping_pong_grace_ms));
    }

    /// Evaluates whether the local host should pull AirPods audio ownership at `now_ms`.
    pub fn evaluate(&mut self, input: &AutoSwitchInput, now_ms: u64) -> AutoSwitchDecision {
        if !self.config.enabled
            || !input.connected
            || input.audio_owned_locally
            || !input.any_bud_in_ear
        {
            self.playback_started_ms = None;
            return AutoSwitchDecision::NoAction;
        }

        // Phone-call guard: never steal AirPods from an active call on iPhone/iPad/Mac.
        if input.remote_source == AudioSourceType::Call {
            self.playback_started_ms = None;
            return AutoSwitchDecision::SuppressedByCall;
        }

        // 5-second anti-ping-pong grace window.
        if let Some(until) = self.grace_until_ms {
            if now_ms < until {
                self.playback_started_ms = None;
                return AutoSwitchDecision::SuppressedByGrace {
                    remaining_ms: until - now_ms,
                };
            }
            self.grace_until_ms = None;
        }

        if !input.local_audio_playing {
            self.playback_started_ms = None;
            return AutoSwitchDecision::NoAction;
        }

        let started = *self.playback_started_ms.get_or_insert(now_ms);
        let elapsed = now_ms.saturating_sub(started);
        if elapsed >= self.config.sustained_playback_ms {
            self.playback_started_ms = None;
            AutoSwitchDecision::ClaimAudio
        } else {
            AutoSwitchDecision::WaitingSustainedPlayback {
                elapsed_ms: elapsed,
                required_ms: self.config.sustained_playback_ms,
            }
        }
    }

    pub fn reset(&mut self) {
        self.playback_started_ms = None;
        self.grace_until_ms = None;
    }
}

/// Configuration for [`AutoPauseController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoPauseConfig {
    pub enabled: bool,
    /// Pause when one bud is removed from a two-bud worn state (standard AirPods UX).
    pub pause_on_single_ear_removal: bool,
    /// Automatically resume if removed bud(s) are reinserted within `reinsert_resume_window_ms`.
    pub resume_on_reinsert: bool,
    pub reinsert_resume_window_ms: u64,
}

impl Default for AutoPauseConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            pause_on_single_ear_removal: true,
            resume_on_reinsert: true,
            reinsert_resume_window_ms: DEFAULT_REINSERT_RESUME_WINDOW_MS,
        }
    }
}

/// Reason why [`AutoPauseController`] requested pausing local media playback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoPauseReason {
    EarRemoved,
    RemoteHandoff,
}

/// Action decision returned by [`AutoPauseController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoPauseDecision {
    NoAction,
    PauseMedia { reason: AutoPauseReason },
    ResumeMedia,
}

/// Auto-Pause controller handling ear-removal pause/resume and remote-handoff pause
/// while ignoring `SOURCE_NONE` emitted during local AVDTP suspend standby.
#[derive(Debug, Clone)]
pub struct AutoPauseController {
    config: AutoPauseConfig,
    local_mac: [u8; 6],
    last_ear: Option<EarDetection>,
    avdtp_suspended: bool,
    paused_at_ms: Option<u64>,
    paused_reason: Option<AutoPauseReason>,
}

impl AutoPauseController {
    #[must_use]
    pub fn new(local_mac: [u8; 6], config: AutoPauseConfig) -> Self {
        Self {
            config,
            local_mac,
            last_ear: None,
            avdtp_suspended: false,
            paused_at_ms: None,
            paused_reason: None,
        }
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.config.enabled = enabled;
        if !enabled {
            self.paused_at_ms = None;
            self.paused_reason = None;
        }
    }

    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Updates the local adapter Bluetooth address used to distinguish local vs remote sources.
    pub fn set_local_mac(&mut self, local_mac: [u8; 6]) {
        self.local_mac = local_mac;
    }

    /// Notifies the controller when the local AVDTP stream enters or leaves standby suspend.
    /// While suspended, incoming `AudioSourceType::None` notifications are ignored.
    pub fn set_avdtp_suspended(&mut self, suspended: bool) {
        self.avdtp_suspended = suspended;
    }

    #[must_use]
    pub const fn is_avdtp_suspended(&self) -> bool {
        self.avdtp_suspended
    }

    /// Processes an AACP ear-detection update (`0x0006`).
    pub fn on_ear_detection(
        &mut self,
        ear: EarDetection,
        local_media_playing: bool,
        now_ms: u64,
    ) -> AutoPauseDecision {
        let prev = self.last_ear.replace(ear);
        if !self.config.enabled {
            return AutoPauseDecision::NoAction;
        }
        let Some(prev) = prev else {
            return AutoPauseDecision::NoAction;
        };

        let removed = if self.config.pause_on_single_ear_removal {
            (prev.both_in_ear() && !ear.both_in_ear()) || (prev.any_in_ear() && !ear.any_in_ear())
        } else {
            prev.any_in_ear() && !ear.any_in_ear()
        };

        if removed {
            if local_media_playing {
                self.paused_at_ms = Some(now_ms);
                self.paused_reason = Some(AutoPauseReason::EarRemoved);
                return AutoPauseDecision::PauseMedia {
                    reason: AutoPauseReason::EarRemoved,
                };
            }
            return AutoPauseDecision::NoAction;
        }

        let reinserted = if self.config.pause_on_single_ear_removal {
            (!prev.both_in_ear() && ear.both_in_ear()) || (!prev.any_in_ear() && ear.any_in_ear())
        } else {
            !prev.any_in_ear() && ear.any_in_ear()
        };

        if reinserted && self.config.resume_on_reinsert {
            if let (Some(paused_at), Some(AutoPauseReason::EarRemoved)) =
                (self.paused_at_ms, self.paused_reason)
            {
                self.paused_at_ms = None;
                self.paused_reason = None;
                if now_ms.saturating_sub(paused_at) <= self.config.reinsert_resume_window_ms
                    && !local_media_playing
                {
                    return AutoPauseDecision::ResumeMedia;
                }
            }
        }

        AutoPauseDecision::NoAction
    }

    /// Processes an AACP active audio-source notification (`0x000E`).
    pub fn on_audio_source(
        &mut self,
        source: AudioSourceInfo,
        local_media_playing: bool,
        now_ms: u64,
    ) -> AutoPauseDecision {
        if !self.config.enabled {
            return AutoPauseDecision::NoAction;
        }

        // Explicitly ignore SOURCE_NONE while AVDTP is locally suspended (and in general,
        // SOURCE_NONE does not indicate another Apple device claimed audio).
        if source.source_type == AudioSourceType::None {
            return AutoPauseDecision::NoAction;
        }

        if source.mac == self.local_mac {
            return AutoPauseDecision::NoAction;
        }

        if matches!(
            source.source_type,
            AudioSourceType::Media | AudioSourceType::Call
        ) {
            self.paused_at_ms = Some(now_ms);
            self.paused_reason = Some(AutoPauseReason::RemoteHandoff);
            if local_media_playing {
                return AutoPauseDecision::PauseMedia {
                    reason: AutoPauseReason::RemoteHandoff,
                };
            }
        }

        AutoPauseDecision::NoAction
    }

    pub fn reset(&mut self) {
        self.last_ear = None;
        self.avdtp_suspended = false;
        self.paused_at_ms = None;
        self.paused_reason = None;
    }
}

// ============================================================================
// Phase 2: BatteryCoach, WalkAwayController, RfSignalCoach
// ============================================================================

/// Earbud side for low-battery and single-bud rotation alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudSide {
    Left,
    Right,
}

/// Alert classification emitted by [`BatteryCoach`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BatteryAlertKind {
    LowLeft20,
    LowRight20,
    LowSingle20,
    CriticalLeft10,
    CriticalRight10,
    CriticalSingle10,
    CaseFullyCharged,
    SingleBudRotation {
        low_side: BudSide,
        low_pct: u8,
        high_pct: u8,
    },
}

/// User-facing battery alert emitted by [`BatteryCoach`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatteryAlert {
    pub kind: BatteryAlertKind,
    pub message: String,
    pub critical: bool,
}

/// Inputs evaluated by [`BatteryCoach::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BatteryCoachInput {
    pub left_pct: Option<u8>,
    pub right_pct: Option<u8>,
    pub case_pct: Option<u8>,
    pub single_pct: Option<u8>,
    pub left_charging: bool,
    pub right_charging: bool,
    pub case_charging: bool,
    pub single_charging: bool,
    pub ear: EarDetection,
    pub is_over_ear: bool,
}

/// Output of [`BatteryCoach::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BatteryCoachOutput {
    /// Newly triggered deduplicated alerts (for toast/notification banners).
    pub newly_triggered: Vec<BatteryAlert>,
    /// Currently active battery alerts (suitable for persistent UI banners).
    pub active_alerts: Vec<BatteryAlert>,
    /// `true` when exactly one earbud is worn on a dual-bud headset -> enable mono downmix!
    pub should_mono_downmix: bool,
}

/// Tracks AirPods battery thresholds (`20%` / `10%`), Case `100%` fully charged,
/// single-bud rotation coaching (`< 15%` vs `>= 60%`), and single-bud mono downmix.
#[derive(Debug, Clone, Default)]
pub struct BatteryCoach {
    left_20_fired: bool,
    left_10_fired: bool,
    right_20_fired: bool,
    right_10_fired: bool,
    single_20_fired: bool,
    single_10_fired: bool,
    case_full_fired: bool,
    rotation_fired: bool,
}

impl BatteryCoach {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluates current battery telemetry and ear-detection state.
    pub fn evaluate(&mut self, input: &BatteryCoachInput) -> BatteryCoachOutput {
        let mut newly_triggered = Vec::new();
        let mut active_alerts = Vec::new();

        Self::check_bud(
            input.left_pct,
            input.left_charging,
            "Left AirPod",
            BatteryAlertKind::LowLeft20,
            BatteryAlertKind::CriticalLeft10,
            &mut self.left_20_fired,
            &mut self.left_10_fired,
            &mut newly_triggered,
            &mut active_alerts,
        );
        Self::check_bud(
            input.right_pct,
            input.right_charging,
            "Right AirPod",
            BatteryAlertKind::LowRight20,
            BatteryAlertKind::CriticalRight10,
            &mut self.right_20_fired,
            &mut self.right_10_fired,
            &mut newly_triggered,
            &mut active_alerts,
        );
        Self::check_bud(
            input.single_pct,
            input.single_charging,
            "AirPods Max",
            BatteryAlertKind::LowSingle20,
            BatteryAlertKind::CriticalSingle10,
            &mut self.single_20_fired,
            &mut self.single_10_fired,
            &mut newly_triggered,
            &mut active_alerts,
        );

        // Case fully charged at 100% (re-arms when case drops below 95%).
        if let Some(case_pct) = input.case_pct {
            if case_pct < 95 {
                self.case_full_fired = false;
            } else if case_pct >= 100 && input.case_charging {
                let alert = BatteryAlert {
                    kind: BatteryAlertKind::CaseFullyCharged,
                    message: "AirPods charging case is fully charged (100%).".to_owned(),
                    critical: false,
                };
                if !self.case_full_fired {
                    self.case_full_fired = true;
                    newly_triggered.push(alert.clone());
                }
                active_alerts.push(alert);
            }
        }

        // Single-bud rotation coaching: one bud < 15% while the other is >= 60%.
        let rotation = match (input.left_pct, input.right_pct) {
            (Some(l), Some(r)) if l < 15 && r >= 60 => Some((BudSide::Left, l, r)),
            (Some(l), Some(r)) if r < 15 && l >= 60 => Some((BudSide::Right, r, l)),
            _ => None,
        };
        if let Some((low_side, low_pct, high_pct)) = rotation {
            let (low_label, high_label) = match low_side {
                BudSide::Left => ("Left", "Right"),
                BudSide::Right => ("Right", "Left"),
            };
            let alert = BatteryAlert {
                kind: BatteryAlertKind::SingleBudRotation {
                    low_side,
                    low_pct,
                    high_pct,
                },
                message: format!(
                    "{low_label} bud is at {low_pct}% while {high_label} is at {high_pct}%; dock {low_label} to recharge and keep listening in mono."
                ),
                critical: false,
            };
            if !self.rotation_fired {
                self.rotation_fired = true;
                newly_triggered.push(alert.clone());
            }
            active_alerts.push(alert);
        } else if let (Some(l), Some(r)) = (input.left_pct, input.right_pct) {
            if l >= 20 && r >= 20 {
                self.rotation_fired = false;
            }
        }

        let should_mono_downmix =
            !input.is_over_ear && input.ear.any_in_ear() && !input.ear.both_in_ear();

        BatteryCoachOutput {
            newly_triggered,
            active_alerts,
            should_mono_downmix,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_bud(
        pct: Option<u8>,
        charging: bool,
        label: &str,
        kind_20: BatteryAlertKind,
        kind_10: BatteryAlertKind,
        fired_20: &mut bool,
        fired_10: &mut bool,
        newly_triggered: &mut Vec<BatteryAlert>,
        active_alerts: &mut Vec<BatteryAlert>,
    ) {
        let Some(level) = pct else {
            return;
        };
        if level >= 25 {
            *fired_20 = false;
        }
        if level >= 15 {
            *fired_10 = false;
        }
        if charging {
            return;
        }
        if level <= 10 {
            let alert = BatteryAlert {
                kind: kind_10,
                message: format!("{label} battery critical ({level}%)."),
                critical: true,
            };
            if !*fired_10 {
                *fired_10 = true;
                *fired_20 = true;
                newly_triggered.push(alert.clone());
            }
            active_alerts.push(alert);
        } else if level <= 20 {
            let alert = BatteryAlert {
                kind: kind_20,
                message: format!("{label} battery low ({level}%)."),
                critical: false,
            };
            if !*fired_20 {
                *fired_20 = true;
                newly_triggered.push(alert.clone());
            }
            active_alerts.push(alert);
        }
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Configuration for [`WalkAwayController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalkAwayConfig {
    pub enabled: bool,
    /// Trigger walk-away when RSSI drops below this dBm threshold (default `-72`).
    pub rssi_threshold_dbm: i8,
    /// Continuous duration (ms) below `rssi_threshold_dbm` required (default `5_000 ms`).
    pub rssi_sustain_ms: u64,
    /// Trigger walk-away immediately when OS session screen locks.
    pub trigger_on_screen_lock: bool,
    /// Cooldown (ms) between consecutive walk-away handoffs (default `15_000 ms`).
    pub cooldown_ms: u64,
}

impl Default for WalkAwayConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            rssi_threshold_dbm: DEFAULT_WALK_AWAY_RSSI_DBM,
            rssi_sustain_ms: DEFAULT_WALK_AWAY_SUSTAIN_MS,
            trigger_on_screen_lock: true,
            cooldown_ms: DEFAULT_WALK_AWAY_COOLDOWN_MS,
        }
    }
}

/// Inputs evaluated by [`WalkAwayController::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WalkAwayInput {
    pub connected: bool,
    pub audio_owned_locally: bool,
    pub screen_locked: bool,
    pub rssi_dbm: Option<i8>,
}

/// Trigger reason for [`WalkAwayDecision::PauseAndReleaseToPhone`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum WalkAwayReason {
    ScreenLocked,
    SustainedLowRssi { rssi_dbm: i8, duration_ms: u64 },
}

/// Decision returned by [`WalkAwayController::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkAwayDecision {
    NoAction,
    PauseAndReleaseToPhone { reason: WalkAwayReason },
}

/// Smart Walk-Away Handoff controller pausing local media and releasing AirPods to iPhone
/// when the desktop screen locks or RSSI stays below `-72 dBm` for `5 s`.
#[derive(Debug, Clone)]
pub struct WalkAwayController {
    config: WalkAwayConfig,
    prev_screen_locked: bool,
    low_rssi_since_ms: Option<u64>,
    last_trigger_ms: Option<u64>,
}

impl Default for WalkAwayController {
    fn default() -> Self {
        Self::new(WalkAwayConfig::default())
    }
}

impl WalkAwayController {
    #[must_use]
    pub fn new(config: WalkAwayConfig) -> Self {
        Self {
            config,
            prev_screen_locked: false,
            low_rssi_since_ms: None,
            last_trigger_ms: None,
        }
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.config.enabled = enabled;
        if !enabled {
            self.low_rssi_since_ms = None;
        }
    }

    /// Evaluates screen-lock and sustained weak-RSSI walk-away conditions at `now_ms`.
    pub fn evaluate(&mut self, input: &WalkAwayInput, now_ms: u64) -> WalkAwayDecision {
        let just_locked = !self.prev_screen_locked && input.screen_locked;
        self.prev_screen_locked = input.screen_locked;

        if !self.config.enabled || !input.connected || !input.audio_owned_locally {
            self.low_rssi_since_ms = None;
            return WalkAwayDecision::NoAction;
        }

        if let Some(last) = self.last_trigger_ms {
            if now_ms.saturating_sub(last) < self.config.cooldown_ms {
                return WalkAwayDecision::NoAction;
            }
        }

        if self.config.trigger_on_screen_lock && just_locked {
            self.low_rssi_since_ms = None;
            self.last_trigger_ms = Some(now_ms);
            return WalkAwayDecision::PauseAndReleaseToPhone {
                reason: WalkAwayReason::ScreenLocked,
            };
        }

        if let Some(rssi) = input.rssi_dbm {
            if rssi < self.config.rssi_threshold_dbm {
                let start = *self.low_rssi_since_ms.get_or_insert(now_ms);
                let elapsed = now_ms.saturating_sub(start);
                if elapsed >= self.config.rssi_sustain_ms {
                    self.low_rssi_since_ms = None;
                    self.last_trigger_ms = Some(now_ms);
                    return WalkAwayDecision::PauseAndReleaseToPhone {
                        reason: WalkAwayReason::SustainedLowRssi {
                            rssi_dbm: rssi,
                            duration_ms: elapsed,
                        },
                    };
                }
            } else {
                self.low_rssi_since_ms = None;
            }
        } else {
            self.low_rssi_since_ms = None;
        }

        WalkAwayDecision::NoAction
    }

    pub fn reset(&mut self) {
        self.prev_screen_locked = false;
        self.low_rssi_since_ms = None;
        self.last_trigger_ms = None;
    }
}

/// Overall RF link health severity computed by [`RfSignalCoach`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RfSeverity {
    #[default]
    Good,
    Advisory,
    Warning,
}

/// Machine-readable diagnostic tip code emitted by [`RfSignalCoach`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RfTipCode {
    HighAclJitter,
    WeakRssi,
    CongestedAfhSpectrum,
    Usb3Interference,
}

/// Actionable RF troubleshooting tip surfaced in desktop Hardware tab and iOS companion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RfCoachTip {
    pub code: RfTipCode,
    pub severity: RfSeverity,
    pub title: String,
    pub detail: String,
}

/// Live RF health inputs to [`RfSignalCoach::assess`].
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct RfHealthInput {
    pub acl_p50_ms: Option<f32>,
    pub acl_p95_ms: Option<f32>,
    pub rssi_dbm: Option<i8>,
    pub link_quality: Option<u8>,
    /// Active Bluetooth Classic AFH channels out of `79` (`< 40` indicates 2.4 GHz congestion).
    pub afh_active_channels: Option<u8>,
    /// `true` when the USB BT adapter is attached to or adjacent to a noisy USB 3.x xHCI port.
    pub usb3_rfi_risk: bool,
}

/// Result of [`RfSignalCoach::assess`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RfCoachAssessment {
    pub severity: RfSeverity,
    pub congested: bool,
    pub tips: Vec<RfCoachTip>,
    /// Recommended extra buffer headroom in milliseconds (`0` when clean, `+10` when degraded).
    pub recommended_buffer_delta_ms: i16,
}

/// Stateless 2.4 GHz RF link coach evaluating ACL p95, RSSI, AFH channels, and USB 3.x RFI.
pub struct RfSignalCoach;

impl RfSignalCoach {
    /// Evaluates link telemetry and emits actionable RF tips + optional `+10 ms` buffer recommendation.
    #[must_use]
    pub fn assess(input: &RfHealthInput) -> RfCoachAssessment {
        let mut tips = Vec::new();
        let mut worst = RfSeverity::Good;
        let mut needs_extra_buffer = false;

        if let Some(p95) = input.acl_p95_ms {
            if p95.is_finite() && p95 >= 22.0 {
                let sev = if p95 >= 35.0 {
                    RfSeverity::Warning
                } else {
                    RfSeverity::Advisory
                };
                worst = max_severity(worst, sev);
                needs_extra_buffer = true;
                tips.push(RfCoachTip {
                    code: RfTipCode::HighAclJitter,
                    severity: sev,
                    title: format!("Elevated Bluetooth jitter (ACL p95 {:.0} ms)", p95),
                    detail: "Move the USB adapter into line of sight or add +10 ms buffer headroom to prevent crackles.".to_owned(),
                });
            }
        }

        if let Some(rssi) = input.rssi_dbm {
            if rssi <= -70 {
                let sev = if rssi <= -78 {
                    RfSeverity::Warning
                } else {
                    RfSeverity::Advisory
                };
                worst = max_severity(worst, sev);
                needs_extra_buffer = true;
                tips.push(RfCoachTip {
                    code: RfTipCode::WeakRssi,
                    severity: sev,
                    title: format!("Weak Bluetooth signal ({rssi} dBm)"),
                    detail: "Use a short USB 2.0 extension cable to place the dongle on your desk away from the PC chassis.".to_owned(),
                });
            }
        }

        if let Some(ch) = input.afh_active_channels {
            if ch < 40 {
                let sev = if ch < 25 {
                    RfSeverity::Warning
                } else {
                    RfSeverity::Advisory
                };
                worst = max_severity(worst, sev);
                needs_extra_buffer = true;
                tips.push(RfCoachTip {
                    code: RfTipCode::CongestedAfhSpectrum,
                    severity: sev,
                    title: format!("2.4 GHz congestion ({ch}/79 AFH channels active)"),
                    detail: "Nearby Wi-Fi or wireless dongles are crowding 2.4 GHz. Switch PC/router Wi-Fi to 5/6 GHz if available.".to_owned(),
                });
            }
        }

        if input.usb3_rfi_risk {
            worst = max_severity(worst, RfSeverity::Advisory);
            needs_extra_buffer = true;
            tips.push(RfCoachTip {
                code: RfTipCode::Usb3Interference,
                severity: RfSeverity::Advisory,
                title: "USB 3.x 2.4 GHz interference risk".to_owned(),
                detail: "Plug the Bluetooth dongle into a dedicated USB 2.0 port or a shielded USB 2.0 extension cable.".to_owned(),
            });
        }

        RfCoachAssessment {
            severity: worst,
            congested: !tips.is_empty(),
            tips,
            recommended_buffer_delta_ms: if needs_extra_buffer { 10 } else { 0 },
        }
    }
}

const fn max_severity(a: RfSeverity, b: RfSeverity) -> RfSeverity {
    match (a, b) {
        (RfSeverity::Warning, _) | (_, RfSeverity::Warning) => RfSeverity::Warning,
        (RfSeverity::Advisory, _) | (_, RfSeverity::Advisory) => RfSeverity::Advisory,
        _ => RfSeverity::Good,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aacp::EarState;

    #[test]
    fn auto_switch_sustained_playback_call_guard_and_5s_grace() {
        let mut ctrl = AutoSwitchController::default();
        let mut input = AutoSwitchInput {
            connected: true,
            local_audio_playing: true,
            audio_owned_locally: false,
            any_bud_in_ear: true,
            remote_source: AudioSourceType::Media,
        };

        assert_eq!(
            ctrl.evaluate(&input, 1_000),
            AutoSwitchDecision::WaitingSustainedPlayback {
                elapsed_ms: 0,
                required_ms: 1_200
            }
        );
        input.local_audio_playing = false;
        assert_eq!(ctrl.evaluate(&input, 1_800), AutoSwitchDecision::NoAction);

        input.local_audio_playing = true;
        input.remote_source = AudioSourceType::Call;
        assert_eq!(
            ctrl.evaluate(&input, 2_000),
            AutoSwitchDecision::SuppressedByCall
        );

        input.remote_source = AudioSourceType::None;
        assert!(matches!(
            ctrl.evaluate(&input, 3_000),
            AutoSwitchDecision::WaitingSustainedPlayback { .. }
        ));
        assert_eq!(ctrl.evaluate(&input, 4_200), AutoSwitchDecision::ClaimAudio);

        ctrl.record_remote_handoff(5_000);
        assert_eq!(
            ctrl.evaluate(&input, 7_000),
            AutoSwitchDecision::SuppressedByGrace {
                remaining_ms: 3_000
            }
        );
        assert_eq!(
            ctrl.evaluate(&input, 10_000),
            AutoSwitchDecision::WaitingSustainedPlayback {
                elapsed_ms: 0,
                required_ms: 1_200
            }
        );
        assert_eq!(
            ctrl.evaluate(&input, 11_200),
            AutoSwitchDecision::ClaimAudio
        );
    }

    #[test]
    fn auto_pause_ear_removal_reinsert_remote_handoff_and_avdtp_suspend_ignore() {
        let local_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01];
        let iphone_mac = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
        let mut ctrl = AutoPauseController::new(local_mac, AutoPauseConfig::default());

        let both_in = EarDetection {
            primary: EarState::InEar,
            secondary: EarState::InEar,
        };
        let one_out = EarDetection {
            primary: EarState::InEar,
            secondary: EarState::OutOfEar,
        };

        assert_eq!(
            ctrl.on_ear_detection(both_in, true, 1_000),
            AutoPauseDecision::NoAction
        );
        assert_eq!(
            ctrl.on_ear_detection(one_out, true, 2_000),
            AutoPauseDecision::PauseMedia {
                reason: AutoPauseReason::EarRemoved
            }
        );
        assert_eq!(
            ctrl.on_ear_detection(both_in, false, 5_000),
            AutoPauseDecision::ResumeMedia
        );

        ctrl.set_avdtp_suspended(true);
        assert_eq!(
            ctrl.on_audio_source(
                AudioSourceInfo {
                    mac: iphone_mac,
                    source_type: AudioSourceType::None
                },
                true,
                6_000
            ),
            AutoPauseDecision::NoAction
        );

        ctrl.set_avdtp_suspended(false);
        assert_eq!(
            ctrl.on_audio_source(
                AudioSourceInfo {
                    mac: iphone_mac,
                    source_type: AudioSourceType::Media
                },
                true,
                7_000
            ),
            AutoPauseDecision::PauseMedia {
                reason: AutoPauseReason::RemoteHandoff
            }
        );

        assert_eq!(
            ctrl.on_audio_source(
                AudioSourceInfo {
                    mac: local_mac,
                    source_type: AudioSourceType::Media
                },
                true,
                8_000
            ),
            AutoPauseDecision::NoAction
        );
    }

    #[test]
    fn auto_switch_local_release_grace_and_auto_pause_reinsert_window_expiry() {
        let mut sw = AutoSwitchController::default();
        let input = AutoSwitchInput {
            connected: true,
            local_audio_playing: true,
            audio_owned_locally: false,
            any_bud_in_ear: true,
            remote_source: AudioSourceType::None,
        };
        sw.record_local_release(1_000);
        assert_eq!(
            sw.evaluate(&input, 4_000),
            AutoSwitchDecision::SuppressedByGrace {
                remaining_ms: 2_000
            }
        );

        let local_mac = [1, 2, 3, 4, 5, 6];
        let mut ap = AutoPauseController::new(local_mac, AutoPauseConfig::default());
        let both_in = EarDetection {
            primary: EarState::InEar,
            secondary: EarState::InEar,
        };
        let both_out = EarDetection {
            primary: EarState::OutOfEar,
            secondary: EarState::OutOfEar,
        };
        assert_eq!(
            ap.on_ear_detection(both_in, true, 1_000),
            AutoPauseDecision::NoAction
        );
        assert_eq!(
            ap.on_ear_detection(both_out, true, 2_000),
            AutoPauseDecision::PauseMedia {
                reason: AutoPauseReason::EarRemoved
            }
        );
        assert_eq!(
            ap.on_ear_detection(both_in, false, 35_000),
            AutoPauseDecision::NoAction
        );
    }

    #[test]
    fn battery_coach_alerts_rotation_and_single_bud_mono_downmix() {
        let mut coach = BatteryCoach::new();
        let out = coach.evaluate(&BatteryCoachInput {
            left_pct: Some(12),
            right_pct: Some(78),
            case_pct: Some(100),
            single_pct: None,
            left_charging: false,
            right_charging: false,
            case_charging: true,
            single_charging: false,
            ear: EarDetection {
                primary: EarState::InEar,
                secondary: EarState::InCase,
            },
            is_over_ear: false,
        });

        assert!(out.should_mono_downmix);
        assert!(out
            .newly_triggered
            .iter()
            .any(|a| a.kind == BatteryAlertKind::LowLeft20));
        assert!(out
            .newly_triggered
            .iter()
            .any(|a| a.kind == BatteryAlertKind::CaseFullyCharged));
        assert!(out.newly_triggered.iter().any(|a| matches!(
            a.kind,
            BatteryAlertKind::SingleBudRotation {
                low_side: BudSide::Left,
                low_pct: 12,
                high_pct: 78
            }
        )));

        // Re-evaluating at same percentages deduplicates newly_triggered while keeping active_alerts.
        let out2 = coach.evaluate(&BatteryCoachInput {
            left_pct: Some(9),
            right_pct: Some(78),
            case_pct: Some(100),
            single_pct: None,
            left_charging: false,
            right_charging: false,
            case_charging: true,
            single_charging: false,
            ear: EarDetection {
                primary: EarState::InEar,
                secondary: EarState::InEar,
            },
            is_over_ear: false,
        });
        assert!(!out2.should_mono_downmix);
        assert_eq!(out2.newly_triggered.len(), 1);
        assert_eq!(
            out2.newly_triggered[0].kind,
            BatteryAlertKind::CriticalLeft10
        );
        assert!(out2.newly_triggered[0].critical);
    }

    #[test]
    fn battery_coach_suppresses_over_ear_low_alerts_while_charging() {
        let mut coach = BatteryCoach::new();
        let charging = coach.evaluate(&BatteryCoachInput {
            single_pct: Some(8),
            single_charging: true,
            is_over_ear: true,
            ..BatteryCoachInput::default()
        });
        assert!(charging.newly_triggered.is_empty());
        assert!(charging.active_alerts.is_empty());

        let unplugged = coach.evaluate(&BatteryCoachInput {
            single_pct: Some(8),
            single_charging: false,
            is_over_ear: true,
            ..BatteryCoachInput::default()
        });
        assert_eq!(unplugged.newly_triggered.len(), 1);
        assert_eq!(
            unplugged.newly_triggered[0].kind,
            BatteryAlertKind::CriticalSingle10
        );
    }

    #[test]
    fn walk_away_screen_lock_and_sustained_weak_rssi() {
        let mut ctrl = WalkAwayController::default();

        // Weak RSSI (-75 dBm) must persist 5 s before firing.
        let weak = WalkAwayInput {
            connected: true,
            audio_owned_locally: true,
            screen_locked: false,
            rssi_dbm: Some(-75),
        };
        assert_eq!(ctrl.evaluate(&weak, 1_000), WalkAwayDecision::NoAction);
        assert_eq!(ctrl.evaluate(&weak, 5_999), WalkAwayDecision::NoAction);
        assert!(matches!(
            ctrl.evaluate(&weak, 6_000),
            WalkAwayDecision::PauseAndReleaseToPhone {
                reason: WalkAwayReason::SustainedLowRssi { rssi_dbm: -75, .. }
            }
        ));

        // Cooldown prevents immediate re-trigger; after cooldown screen lock triggers immediately.
        let locked = WalkAwayInput {
            connected: true,
            audio_owned_locally: true,
            screen_locked: true,
            rssi_dbm: Some(-52),
        };
        assert_eq!(
            ctrl.evaluate(&locked, 25_000),
            WalkAwayDecision::PauseAndReleaseToPhone {
                reason: WalkAwayReason::ScreenLocked
            }
        );
    }

    #[test]
    fn rf_signal_coach_diagnoses_congestion_and_recommends_buffer_headroom() {
        let clean = RfSignalCoach::assess(&RfHealthInput {
            acl_p50_ms: Some(4.0),
            acl_p95_ms: Some(10.0),
            rssi_dbm: Some(-52),
            link_quality: Some(254),
            afh_active_channels: Some(72),
            usb3_rfi_risk: false,
        });
        assert_eq!(clean.severity, RfSeverity::Good);
        assert!(!clean.congested);
        assert!(clean.tips.is_empty());
        assert_eq!(clean.recommended_buffer_delta_ms, 0);

        let degraded = RfSignalCoach::assess(&RfHealthInput {
            acl_p50_ms: Some(9.0),
            acl_p95_ms: Some(38.0),
            rssi_dbm: Some(-79),
            link_quality: Some(190),
            afh_active_channels: Some(32),
            usb3_rfi_risk: true,
        });
        assert_eq!(degraded.severity, RfSeverity::Warning);
        assert!(degraded.congested);
        assert_eq!(degraded.tips.len(), 4);
        assert_eq!(degraded.recommended_buffer_delta_ms, 10);
    }

    #[test]
    fn auto_pause_remote_handoff_while_paused_clears_ear_removed_resume() {
        let local_mac = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
        let phone_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let mut ctrl = AutoPauseController::new(local_mac, AutoPauseConfig::default());

        // Start with both ears in, then remove one -> pauses local media (`EarRemoved`).
        assert_eq!(
            ctrl.on_ear_detection(
                EarDetection {
                    primary: EarState::InEar,
                    secondary: EarState::InEar,
                },
                true,
                1_000,
            ),
            AutoPauseDecision::NoAction
        );
        assert_eq!(
            ctrl.on_ear_detection(
                EarDetection {
                    primary: EarState::InEar,
                    secondary: EarState::OutOfEar,
                },
                true,
                2_000,
            ),
            AutoPauseDecision::PauseMedia {
                reason: AutoPauseReason::EarRemoved,
            }
        );

        // Phone call hands off while local media is already paused (`local_media_playing = false`).
        assert_eq!(
            ctrl.on_audio_source(
                AudioSourceInfo {
                    mac: phone_mac,
                    source_type: AudioSourceType::Call,
                },
                false,
                4_000,
            ),
            AutoPauseDecision::NoAction
        );

        // Reinserting the bud within 30 s must NOT resume PC media over the phone call.
        assert_eq!(
            ctrl.on_ear_detection(
                EarDetection {
                    primary: EarState::InEar,
                    secondary: EarState::InEar,
                },
                false,
                5_000,
            ),
            AutoPauseDecision::NoAction
        );
    }
}
