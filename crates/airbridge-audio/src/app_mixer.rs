//! Per-application audio session enumeration and lock-free real-time mixer controls.
//!
//! - On **macOS 14.2+**, enumerates audio-producing processes via CoreAudio
//!   `kAudioHardwarePropertyProcessObjectList`, consolidates browser/WebKit/Electron helpers
//!   under their parent application, and feeds [`AppMixerControl`] into [`crate::system_dsp::SystemDsp`]
//!   so custom-volume, muted, or per-app-EQ apps are tapped via `CATapDescription`
//!   (`initStereoMixdownOfProcesses`) and mixed lock-free with per-sample gain slewing.
//! - On **Windows**, enumerates and adjusts active WASAPI `IAudioSessionManager2` /
//!   `ISimpleAudioVolume` sessions directly.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use airbridge_protocol::eq::EqConfig;
use serde::{Deserialize, Serialize};

use crate::eq::EqControl;
use crate::platform::PlatformError;

/// One application currently playing (or carrying a custom mixer override) on the host OS.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioAppSession {
    /// Stable normalized identifier (`"com.apple.music"`, `"chrome"`, `"discord"`, etc.).
    pub app_id: String,
    /// Friendly display name shown in the Sound mixer (`"Music"`, `"Chrome"`, `"Discord"`).
    pub display_name: String,
    /// Process/executable name for matching watched app/game rules (`"Music"`, `"chrome.exe"`).
    pub process_name: String,
    /// All active OS PIDs belonging to this application (including audio helper processes).
    pub pids: Vec<u32>,
    /// Linear volume scalar (`0.0..=1.0`).
    pub volume: f32,
    /// Whether this application is muted.
    pub muted: bool,
    /// `true` while the OS reports active audio output from this application.
    pub is_playing: bool,
}

/// Desired real-time mix override for one application inside [`crate::system_dsp::SystemDsp`].
#[derive(Debug, Clone, PartialEq)]
pub struct AppMixTarget {
    pub app_id: String,
    pub pids: Vec<u32>,
    pub volume: f32,
    pub muted: bool,
    /// Optional per-app Parametric EQ configuration (independent of the global EQ).
    pub eq_config: Option<EqConfig>,
}

impl AppMixTarget {
    /// Returns `true` if this app requires a dedicated per-process tap (attenuated, muted, or
    /// running its own per-app EQ preset).
    #[must_use]
    pub fn needs_dedicated_tap(&self) -> bool {
        !self.pids.is_empty() && (self.muted || self.volume < 0.999 || self.eq_config.is_some())
    }

    /// Effective linear gain (`0.0` when muted, otherwise clamped `0.0..=1.0`).
    #[must_use]
    pub fn effective_gain(&self) -> f32 {
        if self.muted || !self.volume.is_finite() {
            0.0
        } else {
            self.volume.clamp(0.0, 1.0)
        }
    }
}

/// Runtime slot shared lock-free between the control plane and the real-time audio callback.
#[derive(Clone)]
pub struct AppMixSlotHandle {
    pub app_id: String,
    pub pids: Vec<u32>,
    pub gain_bits: Arc<AtomicU32>,
    pub custom_eq: Option<EqControl>,
}

impl AppMixSlotHandle {
    /// Reads the current target linear gain (`0.0..=1.0`) lock-free.
    #[inline]
    #[must_use]
    pub fn target_gain(&self) -> f32 {
        let g = f32::from_bits(self.gain_bits.load(Ordering::Relaxed));
        if g.is_finite() {
            g.clamp(0.0, 1.0)
        } else {
            1.0
        }
    }
}

#[derive(Default)]
struct MixerInner {
    slots: BTreeMap<String, AppMixSlotHandle>,
}

/// Thread-safe per-app mixer controller shared between the daemon and [`crate::system_dsp::SystemDsp`].
///
/// Volume/mute and per-app EQ band updates happen lock-free without bumping `topology_version`,
/// so moving a slider or changing an app's preset never restarts CoreAudio taps.
#[derive(Clone, Default)]
pub struct AppMixerControl {
    inner: Arc<Mutex<MixerInner>>,
    topology_version: Arc<AtomicU64>,
}

impl AppMixerControl {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Monotonic counter incremented only when the set of tapped `(app_id, pids)` or custom-EQ
    /// presence changes.
    #[must_use]
    pub fn topology_version(&self) -> u64 {
        self.topology_version.load(Ordering::Acquire)
    }

    /// Returns `true` when at least one app currently has a dedicated tap override.
    #[must_use]
    pub fn has_active_overrides(&self) -> bool {
        self.inner
            .lock()
            .map(|g| !g.slots.is_empty())
            .unwrap_or(false)
    }

    /// Snapshot of all active per-app tap slots for [`crate::system_dsp::SystemDsp`].
    #[must_use]
    pub fn active_slots(&self) -> Vec<AppMixSlotHandle> {
        self.inner
            .lock()
            .map(|g| g.slots.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Deduplicated list of PIDs currently captured by dedicated per-app taps (so the global tap
    /// excludes them and never double-captures audio).
    #[must_use]
    pub fn tapped_pids(&self) -> Vec<i32> {
        let Ok(guard) = self.inner.lock() else {
            return Vec::new();
        };
        let mut pids: Vec<i32> = guard
            .slots
            .values()
            .flat_map(|s| s.pids.iter().copied())
            .filter_map(|p| i32::try_from(p).ok())
            .filter(|&p| p > 0)
            .collect();
        pids.sort_unstable();
        pids.dedup();
        pids
    }

    /// Reconciles the active per-app mixer slots against `targets`.
    ///
    /// Returns `true` if the tap topology changed (requiring tap reconfiguration).
    pub fn sync_targets(&self, targets: Vec<AppMixTarget>) -> bool {
        let Ok(mut guard) = self.inner.lock() else {
            return false;
        };
        let mut topology_changed = false;
        let mut next: BTreeMap<String, AppMixSlotHandle> = BTreeMap::new();

        for mut target in targets {
            target.pids.sort_unstable();
            target.pids.dedup();
            if !target.needs_dedicated_tap() {
                continue;
            }
            let gain = target.effective_gain();
            if let Some(existing) = guard.slots.remove(&target.app_id) {
                existing.gain_bits.store(gain.to_bits(), Ordering::Relaxed);
                let pids_changed = existing.pids != target.pids;
                let custom_eq_changed = existing.custom_eq.is_some() != target.eq_config.is_some();
                if pids_changed || custom_eq_changed {
                    topology_changed = true;
                }
                let custom_eq = match (existing.custom_eq, target.eq_config) {
                    (Some(ctrl), Some(cfg)) => {
                        ctrl.set_config(cfg);
                        Some(ctrl)
                    }
                    (None, Some(cfg)) => Some(EqControl::new(cfg)),
                    (_, None) => None,
                };
                next.insert(
                    target.app_id.clone(),
                    AppMixSlotHandle {
                        app_id: target.app_id,
                        pids: target.pids,
                        gain_bits: existing.gain_bits,
                        custom_eq,
                    },
                );
            } else {
                topology_changed = true;
                let custom_eq = target.eq_config.map(EqControl::new);
                next.insert(
                    target.app_id.clone(),
                    AppMixSlotHandle {
                        app_id: target.app_id,
                        pids: target.pids,
                        gain_bits: Arc::new(AtomicU32::new(gain.to_bits())),
                        custom_eq,
                    },
                );
            }
        }

        if !guard.slots.is_empty() {
            topology_changed = true;
        }
        guard.slots = next;
        if topology_changed {
            self.topology_version.fetch_add(1, Ordering::Release);
        }
        topology_changed
    }

    /// Fast-path lock-free volume/mute update for an already-tapped app.
    /// Returns `true` if updated in-place without needing a full topology sync.
    pub fn update_gain_in_place(&self, app_id: &str, volume: f32, muted: bool) -> bool {
        let Ok(guard) = self.inner.lock() else {
            return false;
        };
        let Some(slot) = guard.slots.get(app_id) else {
            return false;
        };
        let g = if muted || !volume.is_finite() {
            0.0
        } else {
            volume.clamp(0.0, 1.0)
        };
        slot.gain_bits.store(g.to_bits(), Ordering::Relaxed);
        true
    }
}

/// Click-free per-sample gain slewer used to scale and mix per-app stereo `i16` buffers.
#[derive(Debug, Clone)]
pub struct AppMixSmoother {
    current_gain: f32,
    slew_coeff: f32,
}

impl AppMixSmoother {
    /// Creates a new smoother with a `~6 ms` time constant at `sample_rate` (48 kHz).
    #[must_use]
    pub fn new(sample_rate: u32, initial_gain: f32) -> Self {
        let sr = (sample_rate.max(8_000)) as f32;
        let slew_coeff = 1.0 - (-1.0 / (0.006 * sr)).exp();
        Self {
            current_gain: initial_gain.clamp(0.0, 1.0),
            slew_coeff,
        }
    }

    /// Applies smooth per-sample stereo gain scaling in-place.
    pub fn apply_stereo_i16_in_place(&mut self, pcm: &mut [i16], target_gain: f32) {
        let target = if target_gain.is_finite() {
            target_gain.clamp(0.0, 1.0)
        } else {
            1.0
        };
        if (self.current_gain - target).abs() < 1e-4 {
            self.current_gain = target;
            if (target - 1.0).abs() < 1e-4 {
                return;
            }
            if target < 1e-4 {
                pcm.fill(0);
                return;
            }
            for s in pcm.iter_mut() {
                *s = (f32::from(*s) * target).round().clamp(-32768.0, 32767.0) as i16;
            }
            return;
        }
        for frame in pcm.as_chunks_mut::<2>().0 {
            self.current_gain += (target - self.current_gain) * self.slew_coeff;
            let g = self.current_gain;
            frame[0] = (f32::from(frame[0]) * g).round().clamp(-32768.0, 32767.0) as i16;
            frame[1] = (f32::from(frame[1]) * g).round().clamp(-32768.0, 32767.0) as i16;
        }
    }

    /// Saturating-adds `src` into `dst` (matching length).
    pub fn mix_add_i16(dst: &mut [i16], src: &[i16]) {
        for (d, &s) in dst.iter_mut().zip(src.iter()) {
            *d = d.saturating_add(s);
        }
    }
}

/// Normalizes OS process metadata (macOS bundle ID / localized name or Windows exe name) into a
/// clean `(app_id, display_name, process_name)` tuple, consolidating browser/WebKit/Electron audio
/// helper processes under their parent application.
///
/// Returns `None` for GamePods itself and internal OS audio daemons that should never appear in
/// the user-facing Sound mixer.
#[must_use]
pub fn normalize_app_identity(
    bundle_id: Option<&str>,
    localized_name: Option<&str>,
    process_name: &str,
) -> Option<(String, String, String)> {
    let bid_raw = bundle_id.map(str::trim).unwrap_or("");
    let bid_lower = bid_raw.to_ascii_lowercase();
    let loc_raw = localized_name.map(str::trim).unwrap_or("");
    let proc_base = process_name
        .trim()
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .trim();
    let proc_lower = proc_base.to_ascii_lowercase();
    let loc_lower = loc_raw.to_ascii_lowercase();

    // Never show GamePods itself (or its WebKit helper).
    if bid_lower.contains("gamepods")
        || bid_lower.contains("airpodlink")
        || proc_lower.starts_with("gamepods")
        || loc_lower == "gamepods"
        || loc_lower.starts_with("gamepods ")
    {
        return None;
    }

    // Skip low-level system audio/accessibility/simulator daemons.
    const IGNORED_BUNDLES: &[&str] = &[
        "com.apple.controlcenter",
        "com.apple.powerchime",
        "com.apple.universalaccessd",
        "com.apple.siri",
        "com.apple.siri-settings",
        "com.apple.coresimulator",
        "com.apple.quicklook",
        "com.apple.systemuiserver",
        "com.apple.audio",
    ];
    if IGNORED_BUNDLES.iter().any(|p| bid_lower.starts_with(p)) {
        return None;
    }
    const IGNORED_PROCS: &[&str] = &[
        "coreaudiod",
        "bluetoothd",
        "audiodg.exe",
        "system",
        "idle",
        "svchost.exe",
        "powerchime",
        "universalaccessd",
        "simaudioprocessorservice",
        "windowserver",
    ];
    if IGNORED_PROCS.contains(&proc_lower.as_str()) {
        return None;
    }

    // Consolidate macOS WebKit GPU/Media helper processes (e.g. "Safari Graphics and Media",
    // "Speedify Graphics and Media") back onto their parent app name.
    if bid_lower.starts_with("com.apple.webkit.") {
        for suffix in [" Graphics and Media", " Networking", " Web Content", " GPU"] {
            if let Some(parent) = loc_raw.strip_suffix(suffix).map(str::trim) {
                if !parent.is_empty() && !parent.eq_ignore_ascii_case("gamepods") {
                    let id = parent.to_ascii_lowercase();
                    return Some((id, parent.to_string(), parent.to_string()));
                }
            }
        }
        return None;
    }

    // Strip common macOS Electron/Chromium helper suffixes from bundle ID and localized name.
    let clean_bid = bid_lower
        .strip_suffix(".helper.renderer")
        .or_else(|| bid_lower.strip_suffix(".helper.gpu"))
        .or_else(|| bid_lower.strip_suffix(".helper.plugin"))
        .or_else(|| bid_lower.strip_suffix(".helper"))
        .unwrap_or(&bid_lower);

    let strip_helper_label = |s: &str| -> String {
        let mut out = s.trim();
        if let Some(idx) = out.find(" Helper") {
            out = out[..idx].trim();
        }
        if let Some(idx) = out.find(" (Renderer)") {
            out = out[..idx].trim();
        }
        if let Some(idx) = out.find(" (GPU)") {
            out = out[..idx].trim();
        }
        out.to_string()
    };

    // Friendly well-known app display labels (consistent with Windows game/app picker).
    let canonical_from_key = |k: &str| -> Option<(&'static str, &'static str)> {
        match k {
            "com.google.chrome" | "chrome" | "google chrome" => Some(("chrome", "Chrome")),
            "com.microsoft.edgemac" | "msedge" | "microsoft edge" => Some(("msedge", "Edge")),
            "com.hnc.discord" | "discord" => Some(("discord", "Discord")),
            "com.spotify.client" | "spotify" => Some(("spotify", "Spotify")),
            "com.apple.music" | "music" => Some(("music", "Music")),
            "com.apple.safari" | "safari" => Some(("safari", "Safari")),
            "com.tinyspeck.slackmacgap" | "slack" => Some(("slack", "Slack")),
            "us.zoom.xos" | "zoom" | "zoom.us" => Some(("zoom", "Zoom")),
            "com.microsoft.teams2" | "com.microsoft.teams" | "ms-teams" | "teams" => {
                Some(("teams", "Teams"))
            }
            "org.mozilla.firefox" | "firefox" => Some(("firefox", "Firefox")),
            "com.brave.browser" | "brave" | "brave browser" => Some(("brave", "Brave")),
            "company.thebrowser.browser" | "arc" => Some(("arc", "Arc")),
            "com.apple.tv" | "tv" => Some(("tv", "Apple TV")),
            "com.apple.podcasts" | "podcasts" => Some(("podcasts", "Podcasts")),
            "com.valvesoftware.steam" | "steam" => Some(("steam", "Steam")),
            _ => None,
        }
    };

    let proc_stem = proc_lower.strip_suffix(".exe").unwrap_or(&proc_lower);
    let cleaned_loc = strip_helper_label(loc_raw);
    let cleaned_loc_lower = cleaned_loc.to_ascii_lowercase();

    if let Some((canon_id, canon_display)) = canonical_from_key(clean_bid)
        .or_else(|| canonical_from_key(&cleaned_loc_lower))
        .or_else(|| canonical_from_key(proc_stem))
    {
        let proc_out = if !proc_base.is_empty() {
            if proc_base.contains(" Helper") {
                canon_display.to_string()
            } else {
                proc_base.to_string()
            }
        } else {
            canon_display.to_string()
        };
        return Some((canon_id.to_string(), canon_display.to_string(), proc_out));
    }

    let display = if !cleaned_loc.is_empty() {
        cleaned_loc
    } else if !proc_base.is_empty() {
        strip_helper_label(proc_base.strip_suffix(".exe").unwrap_or(proc_base))
    } else if !clean_bid.is_empty() {
        clean_bid
            .rsplit('.')
            .next()
            .unwrap_or(clean_bid)
            .to_string()
    } else {
        return None;
    };

    if display.is_empty() {
        return None;
    }

    let app_id = if !clean_bid.is_empty() {
        clean_bid.to_string()
    } else if !proc_stem.is_empty() {
        proc_stem.to_string()
    } else {
        display.to_ascii_lowercase()
    };

    let proc_out = if !proc_base.is_empty() && !proc_base.contains(" Helper") {
        proc_base.to_string()
    } else {
        display.clone()
    };

    Some((app_id, display, proc_out))
}

/// Lists applications currently producing audio on the host OS.
#[must_use]
pub fn list_active_audio_apps() -> Vec<AudioAppSession> {
    #[cfg(target_os = "macos")]
    {
        crate::platform::macos::list_macos_audio_apps()
    }
    #[cfg(target_os = "windows")]
    {
        crate::platform::windows::list_windows_audio_apps()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Vec::new()
    }
}

/// Applies per-app volume/mute directly via the OS audio session mixer where supported (Windows
/// WASAPI `ISimpleAudioVolume`). On macOS this is handled in real time by [`AppMixerControl`]
/// inside [`crate::system_dsp::SystemDsp`].
pub fn apply_os_app_volume(app_id: &str, volume: f32, muted: bool) -> Result<bool, PlatformError> {
    #[cfg(target_os = "windows")]
    {
        crate::platform::windows::set_windows_app_audio(app_id, volume, muted)?;
        Ok(true)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (app_id, volume, muted);
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use airbridge_protocol::eq::EqPreset;

    #[test]
    fn normalizes_macos_webkit_and_chromium_helpers_and_filters_self() {
        assert_eq!(
            normalize_app_identity(
                Some("com.apple.WebKit.GPU"),
                Some("Speedify Graphics and Media"),
                "com.apple.WebKit.GPU"
            ),
            Some(("speedify".into(), "Speedify".into(), "Speedify".into()))
        );
        assert_eq!(
            normalize_app_identity(
                Some("com.google.Chrome.helper"),
                Some("Google Chrome Helper (Renderer)"),
                "Google Chrome Helper"
            ),
            Some(("chrome".into(), "Chrome".into(), "Chrome".into()))
        );
        assert_eq!(
            normalize_app_identity(Some("com.apple.Music"), Some("Music"), "Music"),
            Some(("music".into(), "Music".into(), "Music".into()))
        );
        assert_eq!(
            normalize_app_identity(None, None, "Discord.exe"),
            Some(("discord".into(), "Discord".into(), "Discord.exe".into()))
        );
        assert_eq!(
            normalize_app_identity(
                Some("app.fledgeling.gamepods.mac"),
                Some("GamePods"),
                "gamepods-tray"
            ),
            None
        );
        assert_eq!(
            normalize_app_identity(
                Some("com.apple.WebKit.GPU"),
                Some("GamePods Graphics and Media"),
                "com.apple.WebKit.GPU"
            ),
            None
        );
    }

    #[test]
    fn mixer_control_keeps_topology_stable_during_lock_free_gain_changes() {
        let mixer = AppMixerControl::new();
        assert_eq!(mixer.topology_version(), 0);
        assert!(!mixer.has_active_overrides());

        // Untouched 100% app needs no dedicated tap.
        let changed = mixer.sync_targets(vec![AppMixTarget {
            app_id: "music".into(),
            pids: vec![1001],
            volume: 1.0,
            muted: false,
            eq_config: None,
        }]);
        assert!(!changed);
        assert_eq!(mixer.topology_version(), 0);

        // Attenuating Music adds a tap slot once.
        let changed = mixer.sync_targets(vec![AppMixTarget {
            app_id: "music".into(),
            pids: vec![1001],
            volume: 0.5,
            muted: false,
            eq_config: None,
        }]);
        assert!(changed);
        assert_eq!(mixer.topology_version(), 1);
        assert_eq!(mixer.tapped_pids(), vec![1001]);

        // Subsequent volume/mute updates keep topology_version unchanged!
        let changed = mixer.sync_targets(vec![AppMixTarget {
            app_id: "music".into(),
            pids: vec![1001],
            volume: 0.25,
            muted: false,
            eq_config: None,
        }]);
        assert!(!changed);
        assert_eq!(mixer.topology_version(), 1);
        assert!((mixer.active_slots()[0].target_gain() - 0.25).abs() < 1e-4);

        assert!(mixer.update_gain_in_place("music", 0.75, true));
        assert_eq!(mixer.active_slots()[0].target_gain(), 0.0);

        // Adding a per-app EQ toggles custom_eq presence -> bumps topology.
        let eq = EqConfig {
            preset: EqPreset::FpsFootsteps,
            enabled: true,
            ..Default::default()
        };
        let changed = mixer.sync_targets(vec![AppMixTarget {
            app_id: "music".into(),
            pids: vec![1001],
            volume: 1.0,
            muted: false,
            eq_config: Some(eq),
        }]);
        assert!(changed);
        assert_eq!(mixer.topology_version(), 2);
        assert!(mixer.active_slots()[0].custom_eq.is_some());
    }

    #[test]
    fn smoother_scales_and_mutes_without_overflow() {
        let mut sm = AppMixSmoother::new(48_000, 0.5);
        let mut buf = vec![10_000i16; 960];
        sm.apply_stereo_i16_in_place(&mut buf, 0.5);
        assert_eq!(buf[0], 5_000);

        sm.apply_stereo_i16_in_place(&mut buf, 0.0);
        // Smoothly decays toward zero over 10 ms (~1.7 time constants -> well below 2500).
        assert!(buf[958] < 1_500);
    }
}
