//! Apple AirPods and Beats hardware model identification table.
//!
//! Maps Bluetooth Continuity Product IDs (PIDs) and Apple hardware A-numbers to
//! device capabilities such as low-latency AAC-ELD / Game Mode support,
//! over-ear form factor, ANC/Adaptive modes, and optical heart-rate sensing.

use serde::{Deserialize, Serialize};

/// Broad product family for Apple wireless audio devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AirPodsFamily {
    AirPods,
    AirPodsPro,
    AirPodsMax,
    Beats,
    Unknown,
}

/// Static capability descriptor for an AirPods or Beats hardware model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AirPodsModelInfo {
    /// Primary Bluetooth Continuity Product ID (e.g., `0x2027` for AirPods Pro 3).
    pub pid: u16,
    /// Additional PIDs associated with the same model (e.g., case/variant PIDs).
    pub alt_pids: &'static [u16],
    /// Apple hardware A-numbers (e.g., `A3063`, `A3064`, `A3065`).
    pub model_numbers: &'static [&'static str],
    /// Human-readable full product name.
    pub name: &'static str,
    /// Compact name suitable for Dynamic Island / tight UI pills.
    pub short_name: &'static str,
    /// Product family classification.
    pub family: AirPodsFamily,
    /// Apple silicon audio chip family (`W1`, `H1`, `H2`, or `Unknown`).
    pub chip: &'static str,
    /// Supports Active Noise Cancellation / Transparency switching.
    pub supports_anc: bool,
    /// Supports Adaptive Audio listening mode.
    pub supports_adaptive: bool,
    /// Supports low-latency AAC-ELD / Game Mode jitter buffer tuning.
    pub low_latency_capable: bool,
    /// Over-ear / on-ear headphone form factor (no dual-bud charging case).
    pub is_over_ear: bool,
    /// Equipped with optical PPG heart-rate sensor (e.g., AirPods Pro 3).
    pub supports_heart_rate: bool,
    /// Reports charging-case battery telemetry.
    pub has_case_battery: bool,
}

impl AirPodsModelInfo {
    /// Returns `true` if the given BLE Product ID matches this model.
    #[must_use]
    pub fn matches_pid(&self, pid: u16) -> bool {
        self.pid == pid || self.alt_pids.contains(&pid)
    }

    /// Returns `true` if the given Apple A-number matches this model (case-insensitive).
    #[must_use]
    pub fn matches_model_number(&self, candidate: &str) -> bool {
        let trimmed = candidate.trim();
        self.model_numbers
            .iter()
            .any(|num| num.eq_ignore_ascii_case(trimmed))
    }
}

/// Fallback descriptor for unrecognized Beats headphones/earbuds.
pub const BEATS_FALLBACK_MODEL: AirPodsModelInfo = AirPodsModelInfo {
    pid: 0x2000,
    alt_pids: &[],
    model_numbers: &[],
    name: "Beats Audio",
    short_name: "Beats",
    family: AirPodsFamily::Beats,
    chip: "Unknown",
    supports_anc: false,
    supports_adaptive: false,
    low_latency_capable: false,
    is_over_ear: false,
    supports_heart_rate: false,
    has_case_battery: true,
};

/// Fallback descriptor when neither PID, A-number, nor name identifies a known model.
pub const UNKNOWN_APPLE_AUDIO_MODEL: AirPodsModelInfo = AirPodsModelInfo {
    pid: 0x0000,
    alt_pids: &[],
    model_numbers: &[],
    name: "AirPods",
    short_name: "AirPods",
    family: AirPodsFamily::Unknown,
    chip: "Unknown",
    supports_anc: false,
    supports_adaptive: false,
    low_latency_capable: false,
    is_over_ear: false,
    supports_heart_rate: false,
    has_case_battery: true,
};

/// Known Apple AirPods and Beats models indexed by Continuity PID and A-numbers.
pub const AIRPODS_MODELS: &[AirPodsModelInfo] = &[
    // --- AirPods (standard lineup, generations 1 through 5) ---
    AirPodsModelInfo {
        pid: 0x2002,
        alt_pids: &[],
        model_numbers: &["A1523", "A1722"],
        name: "AirPods (1st generation)",
        short_name: "AirPods 1",
        family: AirPodsFamily::AirPods,
        chip: "W1",
        supports_anc: false,
        supports_adaptive: false,
        low_latency_capable: false,
        is_over_ear: false,
        supports_heart_rate: false,
        has_case_battery: true,
    },
    AirPodsModelInfo {
        pid: 0x200F,
        alt_pids: &[],
        model_numbers: &["A2031", "A2032"],
        name: "AirPods (2nd generation)",
        short_name: "AirPods 2",
        family: AirPodsFamily::AirPods,
        chip: "H1",
        supports_anc: false,
        supports_adaptive: false,
        low_latency_capable: false,
        is_over_ear: false,
        supports_heart_rate: false,
        has_case_battery: true,
    },
    AirPodsModelInfo {
        pid: 0x2013,
        alt_pids: &[],
        model_numbers: &["A2564", "A2565"],
        name: "AirPods (3rd generation)",
        short_name: "AirPods 3",
        family: AirPodsFamily::AirPods,
        chip: "H1",
        supports_anc: false,
        supports_adaptive: false,
        low_latency_capable: false,
        is_over_ear: false,
        supports_heart_rate: false,
        has_case_battery: true,
    },
    AirPodsModelInfo {
        pid: 0x2019,
        alt_pids: &[],
        model_numbers: &["A3050", "A3053", "A3054"],
        name: "AirPods 4",
        short_name: "AirPods 4",
        family: AirPodsFamily::AirPods,
        chip: "H2",
        supports_anc: false,
        supports_adaptive: false,
        low_latency_capable: true,
        is_over_ear: false,
        supports_heart_rate: false,
        has_case_battery: true,
    },
    AirPodsModelInfo {
        pid: 0x201B,
        alt_pids: &[],
        model_numbers: &["A3055", "A3056", "A3057"],
        name: "AirPods 4 (ANC)",
        short_name: "AirPods 4 ANC",
        family: AirPodsFamily::AirPods,
        chip: "H2",
        supports_anc: true,
        supports_adaptive: true,
        low_latency_capable: true,
        is_over_ear: false,
        supports_heart_rate: false,
        has_case_battery: true,
    },
    AirPodsModelInfo {
        pid: 0x2028,
        alt_pids: &[0x203E],
        model_numbers: &["A3200", "A3201", "A3202"],
        name: "AirPods 5",
        short_name: "AirPods 5",
        family: AirPodsFamily::AirPods,
        chip: "H2",
        supports_anc: true,
        supports_adaptive: true,
        low_latency_capable: true,
        is_over_ear: false,
        supports_heart_rate: false,
        has_case_battery: true,
    },
    // --- AirPods Pro lineup ---
    AirPodsModelInfo {
        pid: 0x200E,
        alt_pids: &[],
        model_numbers: &["A2083", "A2084"],
        name: "AirPods Pro (1st generation)",
        short_name: "Pro 1",
        family: AirPodsFamily::AirPodsPro,
        chip: "H1",
        supports_anc: true,
        supports_adaptive: false,
        low_latency_capable: false,
        is_over_ear: false,
        supports_heart_rate: false,
        has_case_battery: true,
    },
    AirPodsModelInfo {
        pid: 0x2014,
        alt_pids: &[],
        model_numbers: &["A2698", "A2699", "A2618"],
        name: "AirPods Pro 2 (Lightning)",
        short_name: "Pro 2",
        family: AirPodsFamily::AirPodsPro,
        chip: "H2",
        supports_anc: true,
        supports_adaptive: true,
        low_latency_capable: true,
        is_over_ear: false,
        supports_heart_rate: false,
        has_case_battery: true,
    },
    AirPodsModelInfo {
        pid: 0x2024,
        alt_pids: &[],
        model_numbers: &["A3047", "A3048", "A3049"],
        name: "AirPods Pro 2 (USB-C)",
        short_name: "Pro 2 USB-C",
        family: AirPodsFamily::AirPodsPro,
        chip: "H2",
        supports_anc: true,
        supports_adaptive: true,
        low_latency_capable: true,
        is_over_ear: false,
        supports_heart_rate: false,
        has_case_battery: true,
    },
    AirPodsModelInfo {
        pid: 0x2027,
        alt_pids: &[0x203F],
        model_numbers: &["A3063", "A3064", "A3065"],
        name: "AirPods Pro 3",
        short_name: "Pro 3",
        family: AirPodsFamily::AirPodsPro,
        chip: "H2",
        supports_anc: true,
        supports_adaptive: true,
        low_latency_capable: true,
        is_over_ear: false,
        supports_heart_rate: true,
        has_case_battery: true,
    },
    // --- AirPods Max lineup ---
    AirPodsModelInfo {
        pid: 0x200A,
        alt_pids: &[],
        model_numbers: &["A2096"],
        name: "AirPods Max (Lightning)",
        short_name: "Max",
        family: AirPodsFamily::AirPodsMax,
        chip: "H1",
        supports_anc: true,
        supports_adaptive: false,
        low_latency_capable: false,
        is_over_ear: true,
        supports_heart_rate: false,
        has_case_battery: false,
    },
    AirPodsModelInfo {
        pid: 0x201F,
        alt_pids: &[],
        model_numbers: &["A3184"],
        name: "AirPods Max (USB-C)",
        short_name: "Max USB-C",
        family: AirPodsFamily::AirPodsMax,
        chip: "H1",
        supports_anc: true,
        supports_adaptive: false,
        low_latency_capable: true,
        is_over_ear: true,
        supports_heart_rate: false,
        has_case_battery: false,
    },
    AirPodsModelInfo {
        pid: 0x202F,
        alt_pids: &[0x202D],
        model_numbers: &["A3284", "A3454"],
        name: "AirPods Max 2",
        short_name: "Max 2",
        family: AirPodsFamily::AirPodsMax,
        chip: "H2",
        supports_anc: true,
        supports_adaptive: true,
        low_latency_capable: true,
        is_over_ear: true,
        supports_heart_rate: false,
        has_case_battery: false,
    },
    AirPodsModelInfo {
        pid: 0x2035,
        alt_pids: &[],
        model_numbers: &["A3384"],
        name: "AirPods Max 3",
        short_name: "Max 3",
        family: AirPodsFamily::AirPodsMax,
        chip: "H3",
        supports_anc: true,
        supports_adaptive: true,
        low_latency_capable: true,
        is_over_ear: true,
        supports_heart_rate: true,
        has_case_battery: false,
    },
    // --- Beats models ---
    AirPodsModelInfo {
        pid: 0x2003,
        alt_pids: &[],
        model_numbers: &["A1747"],
        name: "Powerbeats3",
        short_name: "Powerbeats3",
        family: AirPodsFamily::Beats,
        chip: "W1",
        supports_anc: false,
        supports_adaptive: false,
        low_latency_capable: false,
        is_over_ear: false,
        supports_heart_rate: false,
        has_case_battery: false,
    },
    AirPodsModelInfo {
        pid: 0x2005,
        alt_pids: &[],
        model_numbers: &["A1763"],
        name: "BeatsX",
        short_name: "BeatsX",
        family: AirPodsFamily::Beats,
        chip: "W1",
        supports_anc: false,
        supports_adaptive: false,
        low_latency_capable: false,
        is_over_ear: false,
        supports_heart_rate: false,
        has_case_battery: false,
    },
    AirPodsModelInfo {
        pid: 0x2006,
        alt_pids: &[],
        model_numbers: &["A1796"],
        name: "Beats Solo3 Wireless",
        short_name: "Solo3",
        family: AirPodsFamily::Beats,
        chip: "W1",
        supports_anc: false,
        supports_adaptive: false,
        low_latency_capable: false,
        is_over_ear: true,
        supports_heart_rate: false,
        has_case_battery: false,
    },
    AirPodsModelInfo {
        pid: 0x2009,
        alt_pids: &[],
        model_numbers: &["A1914"],
        name: "Beats Studio3 Wireless",
        short_name: "Studio3",
        family: AirPodsFamily::Beats,
        chip: "W1",
        supports_anc: true,
        supports_adaptive: false,
        low_latency_capable: false,
        is_over_ear: true,
        supports_heart_rate: false,
        has_case_battery: false,
    },
    AirPodsModelInfo {
        pid: 0x200B,
        alt_pids: &[],
        model_numbers: &["A2047", "A2048"],
        name: "Powerbeats Pro",
        short_name: "Powerbeats Pro",
        family: AirPodsFamily::Beats,
        chip: "H1",
        supports_anc: false,
        supports_adaptive: false,
        low_latency_capable: false,
        is_over_ear: false,
        supports_heart_rate: false,
        has_case_battery: true,
    },
    AirPodsModelInfo {
        pid: 0x200C,
        alt_pids: &[],
        model_numbers: &["A1881"],
        name: "Beats Solo Pro",
        short_name: "Solo Pro",
        family: AirPodsFamily::Beats,
        chip: "H1",
        supports_anc: true,
        supports_adaptive: false,
        low_latency_capable: false,
        is_over_ear: true,
        supports_heart_rate: false,
        has_case_battery: false,
    },
    AirPodsModelInfo {
        pid: 0x200D,
        alt_pids: &[],
        model_numbers: &["A2015"],
        name: "Powerbeats",
        short_name: "Powerbeats",
        family: AirPodsFamily::Beats,
        chip: "H1",
        supports_anc: false,
        supports_adaptive: false,
        low_latency_capable: false,
        is_over_ear: false,
        supports_heart_rate: false,
        has_case_battery: false,
    },
    AirPodsModelInfo {
        pid: 0x2010,
        alt_pids: &[],
        model_numbers: &["A2295"],
        name: "Beats Flex",
        short_name: "Beats Flex",
        family: AirPodsFamily::Beats,
        chip: "W1",
        supports_anc: false,
        supports_adaptive: false,
        low_latency_capable: false,
        is_over_ear: false,
        supports_heart_rate: false,
        has_case_battery: false,
    },
    AirPodsModelInfo {
        pid: 0x2011,
        alt_pids: &[],
        model_numbers: &["A2512", "A2513"],
        name: "Beats Studio Buds",
        short_name: "Studio Buds",
        family: AirPodsFamily::Beats,
        chip: "Custom",
        supports_anc: true,
        supports_adaptive: false,
        low_latency_capable: false,
        is_over_ear: false,
        supports_heart_rate: false,
        has_case_battery: true,
    },
    AirPodsModelInfo {
        pid: 0x2012,
        alt_pids: &[],
        model_numbers: &["A2576", "A2577"],
        name: "Beats Fit Pro",
        short_name: "Fit Pro",
        family: AirPodsFamily::Beats,
        chip: "H1",
        supports_anc: true,
        supports_adaptive: false,
        low_latency_capable: false,
        is_over_ear: false,
        supports_heart_rate: false,
        has_case_battery: true,
    },
    AirPodsModelInfo {
        pid: 0x2016,
        alt_pids: &[],
        model_numbers: &["A2871", "A2872"],
        name: "Beats Studio Buds+",
        short_name: "Studio Buds+",
        family: AirPodsFamily::Beats,
        chip: "Custom",
        supports_anc: true,
        supports_adaptive: false,
        low_latency_capable: false,
        is_over_ear: false,
        supports_heart_rate: false,
        has_case_battery: true,
    },
    AirPodsModelInfo {
        pid: 0x2017,
        alt_pids: &[],
        model_numbers: &["A2924"],
        name: "Beats Studio Pro",
        short_name: "Studio Pro",
        family: AirPodsFamily::Beats,
        chip: "Custom",
        supports_anc: true,
        supports_adaptive: false,
        low_latency_capable: true,
        is_over_ear: true,
        supports_heart_rate: false,
        has_case_battery: false,
    },
    AirPodsModelInfo {
        pid: 0x201D,
        alt_pids: &[],
        model_numbers: &["A3157", "A3158"],
        name: "Powerbeats Pro 2",
        short_name: "Powerbeats Pro 2",
        family: AirPodsFamily::Beats,
        chip: "H2",
        supports_anc: true,
        supports_adaptive: false,
        low_latency_capable: true,
        is_over_ear: false,
        supports_heart_rate: true,
        has_case_battery: true,
    },
    AirPodsModelInfo {
        pid: 0x2025,
        alt_pids: &[],
        model_numbers: &["A3140"],
        name: "Beats Solo 4",
        short_name: "Solo 4",
        family: AirPodsFamily::Beats,
        chip: "Custom",
        supports_anc: false,
        supports_adaptive: false,
        low_latency_capable: false,
        is_over_ear: true,
        supports_heart_rate: false,
        has_case_battery: false,
    },
];

/// Current Beats models whose Continuity Product ID has not been confirmed yet.
///
/// They are matched by Bluetooth name only (see [`lookup_beats_by_name`]); `pid` is `0x0000`
/// and these rows are deliberately absent from [`AIRPODS_MODELS`], so a PID lookup can never
/// return them. Capabilities follow Beats' published specs (Apple Beats User Guide, iOS 27).
/// `low_latency_capable` stays `false` until a model is seen accepting AAC-ELD on a real link.
pub const NAME_MATCHED_BEATS_MODELS: &[AirPodsModelInfo] = &[
    // Beats 360 (Sept 2026): over-ear, custom Beats chip, adaptive ANC + Transparency.
    AirPodsModelInfo {
        pid: 0x0000,
        alt_pids: &[],
        model_numbers: &[],
        name: "Beats 360",
        short_name: "Beats 360",
        family: AirPodsFamily::Beats,
        chip: "Custom",
        supports_anc: true,
        supports_adaptive: false,
        low_latency_capable: false,
        is_over_ear: true,
        supports_heart_rate: false,
        has_case_battery: false,
    },
    // Powerbeats Fit (Oct 2025): earbuds, Apple H1, ANC + Transparency, charging case.
    AirPodsModelInfo {
        pid: 0x0000,
        alt_pids: &[],
        model_numbers: &[],
        name: "Powerbeats Fit",
        short_name: "Powerbeats Fit",
        family: AirPodsFamily::Beats,
        chip: "H1",
        supports_anc: true,
        supports_adaptive: false,
        low_latency_capable: false,
        is_over_ear: false,
        supports_heart_rate: false,
        has_case_battery: true,
    },
    // Beats Solo Buds (June 2024): earbuds, custom Beats chip, no ANC; the case has no battery.
    AirPodsModelInfo {
        pid: 0x0000,
        alt_pids: &[],
        model_numbers: &[],
        name: "Beats Solo Buds",
        short_name: "Solo Buds",
        family: AirPodsFamily::Beats,
        chip: "Custom",
        supports_anc: false,
        supports_adaptive: false,
        low_latency_capable: false,
        is_over_ear: false,
        supports_heart_rate: false,
        has_case_battery: false,
    },
];

/// Bluetooth-name needles for Beats models, most specific first so "Powerbeats Pro 2" never
/// matches the "Powerbeats Pro" or "Powerbeats" needles. Each entry names a model by its
/// table `name`, which keeps the needle list and the capability rows in one place.
const BEATS_NAME_NEEDLES: &[(&str, &str)] = &[
    ("beats 360", "Beats 360"),
    ("powerbeats fit", "Powerbeats Fit"),
    ("solo buds", "Beats Solo Buds"),
    ("powerbeats pro 2", "Powerbeats Pro 2"),
    ("powerbeats pro", "Powerbeats Pro"),
    ("powerbeats3", "Powerbeats3"),
    ("powerbeats", "Powerbeats"),
    ("studio buds +", "Beats Studio Buds+"),
    ("studio buds+", "Beats Studio Buds+"),
    ("studio buds", "Beats Studio Buds"),
    ("studio pro", "Beats Studio Pro"),
    ("studio3", "Beats Studio3 Wireless"),
    ("solo 4", "Beats Solo 4"),
    ("solo pro", "Beats Solo Pro"),
    ("solo3", "Beats Solo3 Wireless"),
    ("fit pro", "Beats Fit Pro"),
    ("beats flex", "Beats Flex"),
    ("beatsx", "BeatsX"),
];

/// Identifies a Beats model from its Bluetooth friendly name (e.g. "Luke's Beats 360").
/// Returns `None` for a Beats name that matches no known model; callers fall back to
/// [`BEATS_FALLBACK_MODEL`].
#[must_use]
pub fn lookup_beats_by_name(name: &str) -> Option<&'static AirPodsModelInfo> {
    let lower = name.to_ascii_lowercase();
    let (_, model_name) = BEATS_NAME_NEEDLES
        .iter()
        .find(|(needle, _)| lower.contains(needle))?;
    AIRPODS_MODELS
        .iter()
        .chain(NAME_MATCHED_BEATS_MODELS.iter())
        .find(|model| model.name == *model_name)
}

/// Looks up a model by its Apple Bluetooth Continuity Product ID.
#[must_use]
pub fn lookup_by_pid(pid: u16) -> Option<&'static AirPodsModelInfo> {
    AIRPODS_MODELS.iter().find(|model| model.matches_pid(pid))
}

/// Looks up a model by an Apple hardware A-number (e.g., `"A3063"` or `"a3048"`).
#[must_use]
pub fn lookup_by_model_number(model_number: &str) -> Option<&'static AirPodsModelInfo> {
    let trimmed = model_number.trim();
    if trimmed.is_empty() {
        return None;
    }
    AIRPODS_MODELS
        .iter()
        .find(|model| model.matches_model_number(trimmed))
}

/// Returns `true` if `pid` falls in Apple's `0x2000..=0x20FF` wireless audio PID block.
#[must_use]
pub fn is_apple_audio_pid(pid: u16) -> bool {
    (0x2000..=0x20FF).contains(&pid)
}

/// Returns `true` if a Bluetooth friendly name appears to be a Beats audio product.
#[must_use]
pub fn is_beats_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("beats") || lower.contains("powerbeats")
}

/// Best-effort model resolution combining A-number, BLE PID, and friendly device name.
///
/// Precedence:
/// 1. Exact hardware A-number (`model_number`)
/// 2. Known BLE Product ID (`pid`)
/// 3. Friendly name heuristics (Pro 3 / Pro 2 / Max / Beats fallback)
/// 4. Generic Beats fallback for unknown Beats names or [`UNKNOWN_APPLE_AUDIO_MODEL`]
#[must_use]
pub fn detect_model(
    pid: Option<u16>,
    model_number: Option<&str>,
    device_name: Option<&str>,
) -> &'static AirPodsModelInfo {
    if let Some(num) = model_number {
        if let Some(found) = lookup_by_model_number(num) {
            return found;
        }
    }

    if let Some(p) = pid {
        if let Some(found) = lookup_by_pid(p) {
            return found;
        }
    }

    if let Some(name) = device_name {
        let lower = name.to_ascii_lowercase();
        if is_beats_name(&lower) {
            return lookup_beats_by_name(&lower).unwrap_or(&BEATS_FALLBACK_MODEL);
        }
        if lower.contains("airpods pro 3") {
            if let Some(m) = lookup_by_pid(0x2027) {
                return m;
            }
        }
        if lower.contains("airpods pro 2") {
            if let Some(m) = lookup_by_pid(0x2024) {
                return m;
            }
        }
        if lower.contains("airpods pro 1") {
            if let Some(m) = lookup_by_pid(0x200E) {
                return m;
            }
        }
        if lower.contains("airpods max 3") {
            if let Some(m) = lookup_by_pid(0x2035) {
                return m;
            }
        }
        if lower.contains("airpods max 2") {
            if let Some(m) = lookup_by_pid(0x202F) {
                return m;
            }
        }
        if lower.contains("airpods max 1")
            || (lower.contains("airpods max") && lower.contains("lightning"))
        {
            if let Some(m) = lookup_by_pid(0x200A) {
                return m;
            }
        }
        if lower.contains("airpods max") {
            if let Some(m) = lookup_by_pid(0x201F) {
                return m;
            }
        }
        if lower.contains("airpods pro") {
            if let Some(m) = lookup_by_pid(0x200E) {
                return m;
            }
        }
        if lower.contains("airpods 5") {
            if let Some(m) = lookup_by_pid(0x2028) {
                return m;
            }
        }
        if lower.contains("airpods 4") {
            if let Some(m) = lookup_by_pid(0x2019) {
                return m;
            }
        }
        if lower.contains("airpods 3") {
            if let Some(m) = lookup_by_pid(0x2013) {
                return m;
            }
        }
    }

    &UNKNOWN_APPLE_AUDIO_MODEL
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn airpods_pro_3_primary_and_alt_pids() {
        let m1 = lookup_by_pid(0x2027).expect("Pro 3 primary PID");
        let m2 = lookup_by_pid(0x203F).expect("Pro 3 alternate PID");
        assert_eq!(m1.name, "AirPods Pro 3");
        assert_eq!(m1, m2);
        assert!(m1.low_latency_capable);
        assert!(m1.supports_heart_rate);
        assert!(m1.supports_anc);
        assert!(m1.supports_adaptive);
        assert!(!m1.is_over_ear);
        assert!(m1.has_case_battery);
    }

    #[test]
    fn airpods_pro_2_variants_by_pid_and_a_number() {
        let lightning = lookup_by_pid(0x2014).expect("Pro 2 Lightning");
        let usbc = lookup_by_pid(0x2024).expect("Pro 2 USB-C");
        assert_eq!(lookup_by_model_number("A2698"), Some(lightning));
        assert_eq!(lookup_by_model_number("a3048"), Some(usbc));
        assert!(lightning.low_latency_capable);
        assert!(usbc.low_latency_capable);
        assert!(!usbc.supports_heart_rate);
    }

    #[test]
    fn airpods_1_through_5_and_max_variants() {
        let ap1 = lookup_by_pid(0x2002).unwrap();
        let ap2 = lookup_by_pid(0x200F).unwrap();
        let ap3 = lookup_by_pid(0x2013).unwrap();
        let ap4 = lookup_by_pid(0x2019).unwrap();
        let ap4_anc = lookup_by_pid(0x201B).unwrap();
        let ap5 = lookup_by_pid(0x2028).unwrap();
        assert!(!ap1.low_latency_capable);
        assert!(!ap2.low_latency_capable);
        assert!(!ap3.low_latency_capable);
        assert!(ap4.low_latency_capable);
        assert!(ap4_anc.supports_anc);
        assert!(ap5.low_latency_capable);

        let max1 = lookup_by_pid(0x200A).unwrap();
        let max_usbc = lookup_by_pid(0x201F).unwrap();
        let max2 = lookup_by_pid(0x202F).unwrap();
        let max2_bt = lookup_by_pid(0x202D).unwrap();
        let max3 = lookup_by_pid(0x2035).unwrap();
        assert!(max1.is_over_ear && !max1.has_case_battery && !max1.low_latency_capable);
        assert!(max_usbc.is_over_ear && max_usbc.low_latency_capable);
        assert!(max2.is_over_ear && max2.low_latency_capable && max2.supports_adaptive);
        assert_eq!(max2_bt, max2);
        assert!(max3.is_over_ear && max3.low_latency_capable && max3.supports_adaptive);
        assert_eq!(
            detect_model(None, None, Some("Luke's AirPods Max #3")),
            max_usbc
        );
        assert_eq!(
            detect_model(None, None, Some("Luke's AirPods Max (Lightning)")),
            max1
        );
        assert_eq!(detect_model(None, None, Some("Luke's AirPods Max 1")), max1);
        assert_eq!(detect_model(None, None, Some("Luke's AirPods Max 3")), max3);
        assert_eq!(detect_model(None, None, Some("Luke's AirPods 3")), ap3);
    }

    #[test]
    fn beats_known_and_fallback_detection() {
        let pb2 = lookup_by_pid(0x201D).unwrap();
        assert_eq!(pb2.family, AirPodsFamily::Beats);
        assert!(pb2.supports_heart_rate);

        let fallback = detect_model(Some(0x2099), None, Some("Luke's Beats Custom"));
        assert_eq!(fallback.family, AirPodsFamily::Beats);
        assert_eq!(fallback.name, "Beats Audio");

        let unknown = detect_model(None, None, Some("Some Other Headset"));
        assert_eq!(unknown.family, AirPodsFamily::Unknown);
    }

    #[test]
    fn current_beats_lineup_is_recognised_by_name() {
        let b360 = detect_model(None, None, Some("Luke's Beats 360"));
        assert_eq!(b360.name, "Beats 360");
        assert!(b360.is_over_ear && b360.supports_anc && !b360.has_case_battery);
        assert!(
            !b360.low_latency_capable,
            "Gaming mode stays off until AAC-ELD is confirmed"
        );

        let fit = detect_model(None, None, Some("Powerbeats Fit"));
        assert_eq!(fit.name, "Powerbeats Fit");
        assert!(fit.supports_anc && fit.has_case_battery && !fit.supports_heart_rate);

        let solo_buds = detect_model(None, None, Some("Beats Solo Buds"));
        assert_eq!(solo_buds.name, "Beats Solo Buds");
        assert!(!solo_buds.supports_anc && !solo_buds.has_case_battery);

        // Most specific needle wins.
        assert_eq!(
            detect_model(None, None, Some("Powerbeats Pro 2")).name,
            "Powerbeats Pro 2"
        );
        assert_eq!(
            detect_model(None, None, Some("Powerbeats Pro")).name,
            "Powerbeats Pro"
        );
        assert_eq!(
            detect_model(None, None, Some("Beats Studio Buds +")).name,
            "Beats Studio Buds+"
        );
        assert_eq!(
            detect_model(None, None, Some("Beats Studio Buds")).name,
            "Beats Studio Buds"
        );
        assert_eq!(
            detect_model(None, None, Some("Beats Studio Pro")).name,
            "Beats Studio Pro"
        );
        assert_eq!(
            detect_model(None, None, Some("Beats Solo 4")).name,
            "Beats Solo 4"
        );
        assert_eq!(
            detect_model(None, None, Some("Beats Fit Pro")).name,
            "Beats Fit Pro"
        );
        assert_eq!(
            detect_model(None, None, Some("Beats Flex")).name,
            "Beats Flex"
        );
    }

    #[test]
    fn name_matched_beats_rows_never_answer_a_pid_lookup() {
        assert!(lookup_by_pid(0x0000).is_none());
        for model in NAME_MATCHED_BEATS_MODELS {
            assert_eq!(model.pid, 0x0000);
            assert!(AIRPODS_MODELS.iter().all(|known| known.name != model.name));
        }
        // A PID still beats the name: a real Powerbeats Pro 2 advert renamed "Beats 360" stays Pro 2.
        assert_eq!(
            detect_model(Some(0x201D), None, Some("Beats 360")).name,
            "Powerbeats Pro 2"
        );
    }

    #[test]
    fn every_beats_needle_resolves_to_a_table_row() {
        for (needle, model_name) in BEATS_NAME_NEEDLES {
            let found = lookup_beats_by_name(needle)
                .unwrap_or_else(|| panic!("needle {needle} -> {model_name}"));
            assert_eq!(found.name, *model_name);
        }
    }

    #[test]
    fn detect_model_prefers_a_number_over_name() {
        let detected = detect_model(None, Some("A3063"), Some("AirPods"));
        assert_eq!(detected.pid, 0x2027);
        assert!(detected.supports_heart_rate);
    }
}
