//! Sound profiles, 10-band Parametric EQ configuration, Apple Personalized Audio
//! audiogram derivation, and validation clamps.
//!
//! Pure-Rust, zero-OS-dependency types shared between `airbridge-audio`'s
//! real-time biquad cascade DSP, `airbridge-protocol::profiles` per-app EQ
//! rules, `gamepods-daemon`, desktop UI, iOS (`GamePodsCore.xcframework`),
//! and Android (JNI).

use serde::{Deserialize, Serialize};

use crate::models::{detect_model, AirPodsFamily, AirPodsModelInfo};

/// Number of bands in the GamePods parametric equalizer.
pub const EQ_BAND_COUNT: usize = 10;

/// Standard ISO octave center frequencies (Hz) for the 10-band EQ.
pub const EQ_DEFAULT_FREQS_HZ: [f32; EQ_BAND_COUNT] = [
    31.0, 62.0, 125.0, 250.0, 500.0, 1_000.0, 2_000.0, 4_000.0, 8_000.0, 16_000.0,
];

/// Standard 8 clinical/Apple Headphone Accommodations audiogram frequencies (Hz).
pub const AUDIOGRAM_STANDARD_FREQS_HZ: [f32; 8] = [
    125.0, 250.0, 500.0, 1_000.0, 2_000.0, 4_000.0, 6_000.0, 8_000.0,
];

/// Minimum allowed band gain in decibels.
pub const EQ_MIN_GAIN_DB: f32 = -12.0;

/// Maximum allowed band gain in decibels.
pub const EQ_MAX_GAIN_DB: f32 = 12.0;

/// Maximum automatic gain derived from an audiogram (leaves headroom before soft limiter).
pub const AUDIOGRAM_MAX_BOOST_DB: f32 = 9.0;

/// Minimum allowed band frequency (Hz).
pub const EQ_MIN_FREQ_HZ: f32 = 20.0;

/// Maximum allowed band frequency (Hz).
pub const EQ_MAX_FREQ_HZ: f32 = 20_000.0;

/// Minimum allowed biquad quality factor `Q`.
pub const EQ_MIN_Q: f32 = 0.25;

/// Maximum allowed biquad quality factor `Q`.
pub const EQ_MAX_Q: f32 = 12.0;

/// Default peaking biquad `Q` factor (~1 octave bandwidth).
pub const EQ_DEFAULT_Q: f32 = 1.41;

/// Acoustic calibration target for a specific Apple AirPods or Beats hardware model.
///
/// Covers all 9 modern AirPods generations across AirPods Pro (1–3), open-ear AirPods (3–5),
/// and over-ear AirPods Max (1–3), plus all 17 supported Beats headphones and earbuds, plus
/// [`Self::Auto`] which tracks the connected headset automatically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum AcousticModelProfile {
    /// Automatically resolve acoustic calibration from the connected AirPods or Beats model.
    #[default]
    #[serde(rename = "auto")]
    Auto,
    /// AirPods Pro (1st gen, A2083/A2084, H1) — sealed in-ear.
    #[serde(rename = "airpods_pro_1")]
    AirPodsPro1,
    /// AirPods Pro 2 (Lightning A2698 & USB-C A3048, H2) — sealed in-ear.
    #[serde(rename = "airpods_pro_2")]
    AirPodsPro2,
    /// AirPods Pro 3 (A3063–A3065, H2 multiport + foam-infused tips) — sealed in-ear.
    #[serde(rename = "airpods_pro_3")]
    AirPodsPro3,
    /// AirPods (3rd gen, A2564/A2565, H1) — open-fit earbud.
    #[serde(rename = "airpods_3")]
    AirPods3,
    /// AirPods 4 & AirPods 4 ANC (A3050–A3057, H2) — open-fit earbud.
    #[serde(rename = "airpods_4")]
    AirPods4,
    /// AirPods 5 (A3200–A3202, H2 multiport open-ear + ANC) — open-fit earbud.
    #[serde(rename = "airpods_5")]
    AirPods5,
    /// AirPods Max 1st gen (Lightning A2096 & USB-C H1 A3184) — over-ear.
    #[serde(rename = "airpods_max_1")]
    AirPodsMax1,
    /// AirPods Max 2 (A3284, dual H2, 2026) — over-ear.
    #[serde(rename = "airpods_max_2")]
    AirPodsMax2,
    /// AirPods Max 3 (A3384, forward-compatible over-ear baseline).
    #[serde(rename = "airpods_max_3")]
    AirPodsMax3,
    /// Beats 360 (2026 flagship customizable over-ear, adaptive ANC).
    #[serde(rename = "beats_360")]
    Beats360,
    /// Beats Studio Pro (A2924, USB-C + wireless over-ear).
    #[serde(rename = "beats_studio_pro")]
    BeatsStudioPro,
    /// Beats Solo 4 (A3140, on-ear).
    #[serde(rename = "beats_solo_4")]
    BeatsSolo4,
    /// Beats Solo Pro (A1881, H1 on-ear ANC).
    #[serde(rename = "beats_solo_pro")]
    BeatsSoloPro,
    /// Beats Studio3 Wireless (A1914, W1 over-ear ANC).
    #[serde(rename = "beats_studio_3")]
    BeatsStudio3,
    /// Beats Solo3 Wireless (A1796, W1 on-ear).
    #[serde(rename = "beats_solo_3")]
    BeatsSolo3,
    /// Powerbeats Pro 2 (A3157/A3158, H2 sport earhook + ANC + HR).
    #[serde(rename = "powerbeats_pro_2")]
    PowerbeatsPro2,
    /// Powerbeats Fit (2025, H1 compact wingtip + ANC).
    #[serde(rename = "powerbeats_fit")]
    PowerbeatsFit,
    /// Beats Fit Pro (A2576/A2577, H1 wingtip + ANC).
    #[serde(rename = "beats_fit_pro")]
    BeatsFitPro,
    /// Beats Studio Buds+ (A2871/A2872, sealed in-ear + ANC).
    #[serde(rename = "beats_studio_buds_plus")]
    BeatsStudioBudsPlus,
    /// Beats Studio Buds (A2512/A2513, sealed in-ear + ANC).
    #[serde(rename = "beats_studio_buds")]
    BeatsStudioBuds,
    /// Beats Solo Buds (2024, sealed in-ear, no ANC).
    #[serde(rename = "beats_solo_buds")]
    BeatsSoloBuds,
    /// Powerbeats Pro (A2047/A2048, H1 sport earhook).
    #[serde(rename = "powerbeats_pro")]
    PowerbeatsPro,
    /// Powerbeats (4th gen, A2015, H1 neckband).
    #[serde(rename = "powerbeats")]
    Powerbeats,
    /// Powerbeats3 Wireless (A1747, W1 sport neckband).
    #[serde(rename = "powerbeats_3")]
    Powerbeats3,
    /// Beats Flex (A2295, W1 neckband).
    #[serde(rename = "beats_flex")]
    BeatsFlex,
    /// BeatsX (A1763, W1 neckband).
    #[serde(rename = "beats_x")]
    BeatsX,
}

/// Metadata descriptor for an acoustic headphone model calibration profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcousticModelDescriptor {
    pub id: AcousticModelProfile,
    pub name: &'static str,
    pub short_name: &'static str,
    pub family: &'static str,
    pub form_factor: &'static str,
    pub acoustic_note: &'static str,
    pub forward_compatible: bool,
    /// Measured/estimated stock frequency response relative to Harman Neutral (`0.0 dB`)
    /// at `[31, 62, 125, 250, 500, 1k, 2k, 4k, 8k, 16k Hz]`.
    #[serde(default = "default_zero_response")]
    pub default_response_db: [f32; EQ_BAND_COUNT],
}

const fn default_zero_response() -> [f32; EQ_BAND_COUNT] {
    [0.0; EQ_BAND_COUNT]
}

/// All 9 concrete calibrated AirPods hardware generations in UI presentation order.
pub const CALIBRATED_AIRPODS_MODELS: &[AcousticModelProfile] = &[
    AcousticModelProfile::AirPodsPro1,
    AcousticModelProfile::AirPodsPro2,
    AcousticModelProfile::AirPodsPro3,
    AcousticModelProfile::AirPods3,
    AcousticModelProfile::AirPods4,
    AcousticModelProfile::AirPods5,
    AcousticModelProfile::AirPodsMax1,
    AcousticModelProfile::AirPodsMax2,
    AcousticModelProfile::AirPodsMax3,
];

/// All 17 concrete calibrated Beats hardware models in UI presentation order.
pub const CALIBRATED_BEATS_MODELS: &[AcousticModelProfile] = &[
    AcousticModelProfile::Beats360,
    AcousticModelProfile::BeatsStudioPro,
    AcousticModelProfile::BeatsSolo4,
    AcousticModelProfile::BeatsSoloPro,
    AcousticModelProfile::BeatsStudio3,
    AcousticModelProfile::BeatsSolo3,
    AcousticModelProfile::PowerbeatsPro2,
    AcousticModelProfile::PowerbeatsFit,
    AcousticModelProfile::BeatsFitPro,
    AcousticModelProfile::BeatsStudioBudsPlus,
    AcousticModelProfile::BeatsStudioBuds,
    AcousticModelProfile::BeatsSoloBuds,
    AcousticModelProfile::PowerbeatsPro,
    AcousticModelProfile::Powerbeats,
    AcousticModelProfile::Powerbeats3,
    AcousticModelProfile::BeatsFlex,
    AcousticModelProfile::BeatsX,
];

/// All selectable model-tuning options (`Auto` first, then all 9 AirPods and 17 Beats models).
pub const SELECTABLE_ACOUSTIC_MODELS: &[AcousticModelProfile] = &[
    AcousticModelProfile::Auto,
    AcousticModelProfile::AirPodsPro1,
    AcousticModelProfile::AirPodsPro2,
    AcousticModelProfile::AirPodsPro3,
    AcousticModelProfile::AirPods3,
    AcousticModelProfile::AirPods4,
    AcousticModelProfile::AirPods5,
    AcousticModelProfile::AirPodsMax1,
    AcousticModelProfile::AirPodsMax2,
    AcousticModelProfile::AirPodsMax3,
    AcousticModelProfile::Beats360,
    AcousticModelProfile::BeatsStudioPro,
    AcousticModelProfile::BeatsSolo4,
    AcousticModelProfile::BeatsSoloPro,
    AcousticModelProfile::BeatsStudio3,
    AcousticModelProfile::BeatsSolo3,
    AcousticModelProfile::PowerbeatsPro2,
    AcousticModelProfile::PowerbeatsFit,
    AcousticModelProfile::BeatsFitPro,
    AcousticModelProfile::BeatsStudioBudsPlus,
    AcousticModelProfile::BeatsStudioBuds,
    AcousticModelProfile::BeatsSoloBuds,
    AcousticModelProfile::PowerbeatsPro,
    AcousticModelProfile::Powerbeats,
    AcousticModelProfile::Powerbeats3,
    AcousticModelProfile::BeatsFlex,
    AcousticModelProfile::BeatsX,
];

impl AcousticModelProfile {
    /// Canonical `snake_case` wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::AirPodsPro1 => "airpods_pro_1",
            Self::AirPodsPro2 => "airpods_pro_2",
            Self::AirPodsPro3 => "airpods_pro_3",
            Self::AirPods3 => "airpods_3",
            Self::AirPods4 => "airpods_4",
            Self::AirPods5 => "airpods_5",
            Self::AirPodsMax1 => "airpods_max_1",
            Self::AirPodsMax2 => "airpods_max_2",
            Self::AirPodsMax3 => "airpods_max_3",
            Self::Beats360 => "beats_360",
            Self::BeatsStudioPro => "beats_studio_pro",
            Self::BeatsSolo4 => "beats_solo_4",
            Self::BeatsSoloPro => "beats_solo_pro",
            Self::BeatsStudio3 => "beats_studio_3",
            Self::BeatsSolo3 => "beats_solo_3",
            Self::PowerbeatsPro2 => "powerbeats_pro_2",
            Self::PowerbeatsFit => "powerbeats_fit",
            Self::BeatsFitPro => "beats_fit_pro",
            Self::BeatsStudioBudsPlus => "beats_studio_buds_plus",
            Self::BeatsStudioBuds => "beats_studio_buds",
            Self::BeatsSoloBuds => "beats_solo_buds",
            Self::PowerbeatsPro => "powerbeats_pro",
            Self::Powerbeats => "powerbeats",
            Self::Powerbeats3 => "powerbeats_3",
            Self::BeatsFlex => "beats_flex",
            Self::BeatsX => "beats_x",
        }
    }

    /// Parses canonical wire IDs and user-friendly aliases case-insensitively.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let normalized = raw.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        match normalized.as_str() {
            "auto" | "automatic" | "detected" | "default" => Some(Self::Auto),
            "airpods_pro_1" | "pro_1" | "pro1" | "airpods_pro" | "a2083" | "a2084" => {
                Some(Self::AirPodsPro1)
            }
            "airpods_pro_2"
            | "pro_2"
            | "pro2"
            | "airpods_pro_2_usbc"
            | "airpods_pro_2_lightning"
            | "a2698"
            | "a2699"
            | "a2618"
            | "a3047"
            | "a3048"
            | "a3049" => Some(Self::AirPodsPro2),
            "airpods_pro_3" | "pro_3" | "pro3" | "a3063" | "a3064" | "a3065" => {
                Some(Self::AirPodsPro3)
            }
            "airpods_3" | "ap3" | "airpods3" | "a2564" | "a2565" => Some(Self::AirPods3),
            "airpods_4" | "airpods_4_anc" | "ap4" | "airpods4" | "a3050" | "a3053" | "a3054"
            | "a3055" | "a3056" | "a3057" => Some(Self::AirPods4),
            "airpods_5" | "ap5" | "airpods5" | "a3200" | "a3201" | "a3202" => Some(Self::AirPods5),
            "airpods_max_1"
            | "max_1"
            | "max1"
            | "airpods_max"
            | "airpods_max_usbc"
            | "airpods_max_lightning"
            | "a2096"
            | "a3184" => Some(Self::AirPodsMax1),
            "airpods_max_2" | "max_2" | "max2" | "a3284" => Some(Self::AirPodsMax2),
            "airpods_max_3" | "max_3" | "max3" | "a3384" => Some(Self::AirPodsMax3),
            "beats_360" | "beats360" => Some(Self::Beats360),
            "beats_studio_pro" | "studio_pro" | "a2924" => Some(Self::BeatsStudioPro),
            "beats_solo_4" | "solo_4" | "solo4" | "a3140" => Some(Self::BeatsSolo4),
            "beats_solo_pro" | "solo_pro" | "a1881" => Some(Self::BeatsSoloPro),
            "beats_studio_3" | "beats_studio3" | "beats_studio3_wireless" | "studio3" | "a1914" => {
                Some(Self::BeatsStudio3)
            }
            "beats_solo_3" | "beats_solo3" | "beats_solo3_wireless" | "solo3" | "a1796" => {
                Some(Self::BeatsSolo3)
            }
            "powerbeats_pro_2" | "powerbeats_pro2" | "pbp2" | "a3157" | "a3158" => {
                Some(Self::PowerbeatsPro2)
            }
            "powerbeats_fit" | "pfit" => Some(Self::PowerbeatsFit),
            "beats_fit_pro" | "fit_pro" | "a2576" | "a2577" => Some(Self::BeatsFitPro),
            "beats_studio_buds_plus"
            | "beats_studio_buds+"
            | "studio_buds_plus"
            | "studio_buds+"
            | "a2871"
            | "a2872" => Some(Self::BeatsStudioBudsPlus),
            "beats_studio_buds" | "studio_buds" | "a2512" | "a2513" => Some(Self::BeatsStudioBuds),
            "beats_solo_buds" | "solo_buds" => Some(Self::BeatsSoloBuds),
            "powerbeats_pro" | "a2047" | "a2048" => Some(Self::PowerbeatsPro),
            "powerbeats" | "powerbeats_4" | "powerbeats4" | "a2015" => Some(Self::Powerbeats),
            "powerbeats_3" | "powerbeats3" | "a1747" => Some(Self::Powerbeats3),
            "beats_flex" | "flex" | "a2295" => Some(Self::BeatsFlex),
            "beats_x" | "beatsx" | "a1763" => Some(Self::BeatsX),
            _ => None,
        }
    }

    /// Maps a detected [`AirPodsModelInfo`] (AirPods or Beats) to its calibrated acoustic profile.
    #[must_use]
    pub fn from_model_info(info: &AirPodsModelInfo) -> Self {
        match info.pid {
            0x200E => Self::AirPodsPro1,
            0x2014 | 0x2024 => Self::AirPodsPro2,
            0x2027 | 0x203F => Self::AirPodsPro3,
            0x2013 => Self::AirPods3,
            0x2019 | 0x201B => Self::AirPods4,
            0x2028 | 0x203E => Self::AirPods5,
            0x200A | 0x201F => Self::AirPodsMax1,
            0x202F => Self::AirPodsMax2,
            0x2035 => Self::AirPodsMax3,
            0x2003 => Self::Powerbeats3,
            0x2005 => Self::BeatsX,
            0x2006 => Self::BeatsSolo3,
            0x2009 => Self::BeatsStudio3,
            0x200B => Self::PowerbeatsPro,
            0x200C => Self::BeatsSoloPro,
            0x200D => Self::Powerbeats,
            0x2010 => Self::BeatsFlex,
            0x2011 => Self::BeatsStudioBuds,
            0x2012 => Self::BeatsFitPro,
            0x2016 => Self::BeatsStudioBudsPlus,
            0x2017 => Self::BeatsStudioPro,
            0x201D => Self::PowerbeatsPro2,
            0x2025 => Self::BeatsSolo4,
            _ => match info.name {
                "Beats 360" => Self::Beats360,
                "Powerbeats Fit" => Self::PowerbeatsFit,
                "Beats Solo Buds" => Self::BeatsSoloBuds,
                _ if info.family == AirPodsFamily::Beats && info.is_over_ear => {
                    Self::BeatsStudioPro
                }
                _ if info.family == AirPodsFamily::Beats => Self::BeatsFitPro,
                _ if info.is_over_ear => Self::AirPodsMax2,
                _ => Self::AirPodsPro2,
            },
        }
    }

    /// Best-effort acoustic profile detection from optional PID, A-number, and device name.
    #[must_use]
    pub fn detect(pid: Option<u16>, model_number: Option<&str>, device_name: Option<&str>) -> Self {
        Self::from_model_info(detect_model(pid, model_number, device_name))
    }

    /// Resolves `Auto` to a concrete hardware model (never returns [`Self::Auto`]).
    #[must_use]
    pub const fn resolve(self, detected: Option<Self>) -> Self {
        match self {
            Self::Auto => match detected {
                Some(Self::Auto) | None => Self::AirPodsPro2,
                Some(concrete) => concrete,
            },
            concrete => concrete,
        }
    }

    /// Full user-facing label.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Auto => "Auto (Detected)",
            Self::AirPodsPro1 => "AirPods Pro 1",
            Self::AirPodsPro2 => "AirPods Pro 2",
            Self::AirPodsPro3 => "AirPods Pro 3",
            Self::AirPods3 => "AirPods 3",
            Self::AirPods4 => "AirPods 4",
            Self::AirPods5 => "AirPods 5",
            Self::AirPodsMax1 => "AirPods Max 1",
            Self::AirPodsMax2 => "AirPods Max 2",
            Self::AirPodsMax3 => "AirPods Max 3",
            Self::Beats360 => "Beats 360",
            Self::BeatsStudioPro => "Beats Studio Pro",
            Self::BeatsSolo4 => "Beats Solo 4",
            Self::BeatsSoloPro => "Beats Solo Pro",
            Self::BeatsStudio3 => "Beats Studio3 Wireless",
            Self::BeatsSolo3 => "Beats Solo3 Wireless",
            Self::PowerbeatsPro2 => "Powerbeats Pro 2",
            Self::PowerbeatsFit => "Powerbeats Fit",
            Self::BeatsFitPro => "Beats Fit Pro",
            Self::BeatsStudioBudsPlus => "Beats Studio Buds+",
            Self::BeatsStudioBuds => "Beats Studio Buds",
            Self::BeatsSoloBuds => "Beats Solo Buds",
            Self::PowerbeatsPro => "Powerbeats Pro",
            Self::Powerbeats => "Powerbeats",
            Self::Powerbeats3 => "Powerbeats3",
            Self::BeatsFlex => "Beats Flex",
            Self::BeatsX => "BeatsX",
        }
    }

    /// Compact badge label for tight flyouts and flip cover screens.
    #[must_use]
    pub const fn short_name(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::AirPodsPro1 => "Pro 1",
            Self::AirPodsPro2 => "Pro 2",
            Self::AirPodsPro3 => "Pro 3",
            Self::AirPods3 => "AirPods 3",
            Self::AirPods4 => "AirPods 4",
            Self::AirPods5 => "AirPods 5",
            Self::AirPodsMax1 => "Max 1",
            Self::AirPodsMax2 => "Max 2",
            Self::AirPodsMax3 => "Max 3",
            Self::Beats360 => "Beats 360",
            Self::BeatsStudioPro => "Studio Pro",
            Self::BeatsSolo4 => "Solo 4",
            Self::BeatsSoloPro => "Solo Pro",
            Self::BeatsStudio3 => "Studio3",
            Self::BeatsSolo3 => "Solo3",
            Self::PowerbeatsPro2 => "Powerbeats Pro 2",
            Self::PowerbeatsFit => "Powerbeats Fit",
            Self::BeatsFitPro => "Fit Pro",
            Self::BeatsStudioBudsPlus => "Studio Buds+",
            Self::BeatsStudioBuds => "Studio Buds",
            Self::BeatsSoloBuds => "Solo Buds",
            Self::PowerbeatsPro => "Powerbeats Pro",
            Self::Powerbeats => "Powerbeats",
            Self::Powerbeats3 => "Powerbeats3",
            Self::BeatsFlex => "Beats Flex",
            Self::BeatsX => "BeatsX",
        }
    }

    /// Product family label for grouped pickers.
    #[must_use]
    pub const fn family_name(self) -> &'static str {
        match self {
            Self::Auto => "Automatic",
            Self::AirPodsPro1 | Self::AirPodsPro2 | Self::AirPodsPro3 => "AirPods Pro",
            Self::AirPods3 | Self::AirPods4 | Self::AirPods5 => "AirPods",
            Self::AirPodsMax1 | Self::AirPodsMax2 | Self::AirPodsMax3 => "AirPods Max",
            Self::Beats360
            | Self::BeatsStudioPro
            | Self::BeatsSolo4
            | Self::BeatsSoloPro
            | Self::BeatsStudio3
            | Self::BeatsSolo3 => "Beats Headphones",
            Self::PowerbeatsPro2
            | Self::PowerbeatsFit
            | Self::BeatsFitPro
            | Self::BeatsStudioBudsPlus
            | Self::BeatsStudioBuds
            | Self::BeatsSoloBuds
            | Self::PowerbeatsPro
            | Self::Powerbeats
            | Self::Powerbeats3
            | Self::BeatsFlex
            | Self::BeatsX => "Beats Earbuds",
        }
    }

    /// Acoustic form factor classification.
    #[must_use]
    pub const fn form_factor(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::AirPodsPro1
            | Self::AirPodsPro2
            | Self::AirPodsPro3
            | Self::PowerbeatsPro2
            | Self::PowerbeatsFit
            | Self::BeatsFitPro
            | Self::BeatsStudioBudsPlus
            | Self::BeatsStudioBuds
            | Self::BeatsSoloBuds
            | Self::PowerbeatsPro
            | Self::Powerbeats
            | Self::Powerbeats3
            | Self::BeatsFlex
            | Self::BeatsX => "in_ear_sealed",
            Self::AirPods3 | Self::AirPods4 | Self::AirPods5 => "open_ear",
            Self::AirPodsMax1
            | Self::AirPodsMax2
            | Self::AirPodsMax3
            | Self::Beats360
            | Self::BeatsStudioPro
            | Self::BeatsSolo4
            | Self::BeatsSoloPro
            | Self::BeatsStudio3
            | Self::BeatsSolo3 => "over_ear",
        }
    }

    #[must_use]
    pub const fn is_over_ear(self) -> bool {
        matches!(
            self,
            Self::AirPodsMax1
                | Self::AirPodsMax2
                | Self::AirPodsMax3
                | Self::Beats360
                | Self::BeatsStudioPro
                | Self::BeatsSolo4
                | Self::BeatsSoloPro
                | Self::BeatsStudio3
                | Self::BeatsSolo3
        )
    }

    #[must_use]
    pub const fn is_open_ear(self) -> bool {
        matches!(self, Self::AirPods3 | Self::AirPods4 | Self::AirPods5)
    }

    /// Marks generations whose tuning is a forward-compatible baseline awaiting shipping hardware lab sweeps.
    #[must_use]
    pub const fn is_forward_compatible(self) -> bool {
        matches!(self, Self::AirPodsMax3)
    }

    /// Concise acoustic calibration note explaining what this model's stock curve sounds like
    /// and what its Neutral (Harman) compensation corrects.
    #[must_use]
    pub const fn acoustic_note(self) -> &'static str {
        match self {
            Self::Auto => "Automatically calibrates sound profiles from your connected AirPods or Beats stock curve.",
            Self::AirPodsPro1 => "Stock tuning is warm around 250–500 Hz with relaxed 2–16 kHz treble; Neutral clears lower-mid warmth and restores upper clarity.",
            Self::AirPodsPro2 => "Stock tuning has a +1.5 dB bass/lower-mid lift and gentle 2–4 kHz dip; Neutral tightens lows and opens vocal/instrument presence.",
            Self::AirPodsPro3 => "Stock tuning is V-shaped with elevated sub/mid-bass, recessed mids, and an 8 kHz sparkle peak; Neutral balances bass, mids, and treble.",
            Self::AirPods3 => "Unsealed open-fit rolls off steeply below 60 Hz with a +2.5 dB 2 kHz peak and soft 4–8 kHz treble; Neutral adds excursion-safe bass support and smooths 2–8 kHz.",
            Self::AirPods4 => "Open-fit tuning boosts 125–250 Hz and 1 kHz with a deep 4 kHz dip; Neutral cleans mid-bass bloom and restores 4–8 kHz detail safely.",
            Self::AirPods5 => "Refined open-fit baseline with mild 125–250 Hz warmth and relaxed 4 kHz presence; Neutral tightens lower mids and lifts clarity.",
            Self::AirPodsMax1 => "Stock over-ear curve carries +2–3 dB warm bass, a +2 dB 1 kHz push, and a -2 to -4 dB 2–8 kHz dip; Neutral tightens bass and opens upper mids and treble.",
            Self::AirPodsMax2 => "Dual-H2 over-ear curve retains warm +1.5–2 dB bass and relaxed 2–8 kHz upper presence; Neutral tightens low-end weight and restores treble clarity.",
            Self::AirPodsMax3 => "Forward-compatible over-ear baseline derived from AirPods Max acoustic measurements.",
            Self::Beats360 => "Stock over-ear curve carries +3 dB bass lift, a 2 kHz presence bump, a steep 4 kHz dip, and uneven 8 kHz treble; Neutral trims bass and smooths 2–8 kHz.",
            Self::BeatsStudioPro => "Stock curve scoops 250–500 Hz (-3.5 dB) with forward 2 kHz and bright 8 kHz treble; Neutral restores lower-mid warmth and tames upper glare.",
            Self::BeatsSolo4 => "Stock on-ear tuning is lean below 500 Hz with a sharp +4 dB 4 kHz peak; Neutral fills bass/low-mid body and smooths 4 kHz brightness.",
            Self::BeatsSoloPro => "Stock on-ear tuning dips 125 Hz to 2 kHz and spikes sharply across 4–16 kHz; Neutral restores midrange fullness and tames bright treble.",
            Self::BeatsStudio3 => "Classic warm +4.5 dB 250 Hz mid-bass bloom with recessed 2–4 kHz detail; Neutral clears low-mid mud and opens vocal/treble clarity.",
            Self::BeatsSolo3 => "Strong +4.5 dB 125–250 Hz mid-bass bump with scooped 500 Hz to 2 kHz mids; Neutral tightens bass bloom and brings vocals back forward.",
            Self::PowerbeatsPro2 => "Workout-tuned V-shape with lean 125–500 Hz lower mids and bright 2 kHz / 8 kHz energy; Neutral fills low-mids and smooths sharp highs.",
            Self::PowerbeatsFit => "H1 sport tuning closely tracks Beats Fit Pro with <100 Hz sub-bass, recessed 125–500 Hz, and lifted 2–8 kHz; Neutral evens mids and upper treble.",
            Self::BeatsFitPro => "Slightly V-shaped with +1.5 dB sub-bass, -2 dB 250–500 Hz scoop, and bright 8 kHz sparkle; Neutral warms lower mids and tames 8 kHz.",
            Self::BeatsStudioBudsPlus => "Lifted sub-bass, recessed 250–500 Hz, forward 2 kHz, and bright upper treble; Neutral restores lower-mid body and smooths 2 kHz / 16 kHz.",
            Self::BeatsStudioBuds => "Lean 62–250 Hz low-mids with forward 1–2 kHz and bright 16 kHz treble; Neutral fills warm bass/mid body and relaxes upper-mid/air glare.",
            Self::BeatsSoloBuds => "Deeply recessed 250–500 Hz (-3.5 dB) with a strong +4.5 dB 2 kHz shout peak and dark 8–16 kHz roll-off; Neutral balances mids and restores air.",
            Self::PowerbeatsPro => "Warm 31–125 Hz bass, slight 500 Hz dip, and rolled-off 4–16 kHz treble; Neutral tightens lows and opens upper-treble clarity.",
            Self::Powerbeats => "Warm low end with a -3 dB 4 kHz dip and +3.5 dB 8 kHz peak; Neutral smooths treble unevenness and tightens bass.",
            Self::Powerbeats3 => "Heavy classic +4.5 dB bass boost with recessed 500 Hz and -4 dB 4 kHz treble; Neutral clears bass bloom and restores vocal/treble detail.",
            Self::BeatsFlex => "Strong +5 dB 31–250 Hz bass shelf with a deep -6.5 dB 4 kHz dip; Neutral tames heavy bass and brings back upper-mid clarity.",
            Self::BeatsX => "Warm +3 dB bass and +2.5 dB 1 kHz push with a deep -6 dB 4 kHz treble dip; Neutral balances low end and lifts recessed treble.",
        }
    }

    /// Measured or estimated stock frequency response deviation (dB) relative to Harman Neutral
    /// (`0.0 dB` across all bands) at `[31, 62, 125, 250, 500, 1k, 2k, 4k, 8k, 16k Hz]`.
    ///
    /// Positive values mean the headset plays louder than Harman Neutral at that frequency;
    /// negative values mean it plays quieter than Harman Neutral. Grounded in B&K 5128
    /// (RTINGS, HypetheSonics), KEMAR (Oratory1990), HMS II.3 (RTINGS), GRAS, DHRME,
    /// SoundGuys, Frandroid, and Danawa/0db measurements.
    #[must_use]
    pub const fn default_response_db(self) -> [f32; EQ_BAND_COUNT] {
        match self {
            // --- Apple AirPods ---
            // HypetheSonics B&K 5128 (AutoEQ): mild 250-500 Hz warmth, relaxed 2-16 kHz treble.
            Self::AirPodsPro1 => [-0.5, 0.0, 0.0, 1.0, 2.0, 0.5, -1.0, -2.0, -2.0, -3.0],
            // RTINGS B&K 5128 + HypetheSonics GRAS consensus: warm +1.5 dB bass/lower-mids, -1.5/-2 dB 2-4 kHz.
            Self::Auto | Self::AirPodsPro2 => [1.5, 0.5, 0.5, 1.5, 1.5, 0.0, -1.5, -2.0, 0.0, -1.5],
            // SoundGuys / Headphonesty (FW 8A358): distinct V-shape — stronger sub/mid-bass, scooped mids, 8 kHz peak.
            Self::AirPodsPro3 => [3.0, 2.5, 1.5, 0.5, -0.5, -1.0, -1.5, 0.5, 2.5, 1.5],
            // RTINGS B&K 5128 + Super Review: steep unsealed <60 Hz roll-off, +2.5 dB 2 kHz peak, recessed 4-8 kHz.
            Self::AirPods3 => [-8.0, -1.5, 0.0, 0.5, -0.5, 0.0, 2.5, -2.0, -2.5, -1.5],
            // RTINGS B&K 5128 + SoundGuys: unsealed sub roll-off, +2.5 dB 125-250 Hz compensation hump, deep -6 dB 4 kHz dip.
            Self::AirPods4 => [-2.5, 1.0, 2.5, 2.5, 1.5, 2.0, 0.0, -6.0, -2.5, 1.0],
            // Forward-refined open-fit H2/multiport baseline anchored to AirPods 4 lab trends.
            Self::AirPods5 => [-2.0, 0.5, 1.5, 1.5, 1.0, 1.0, 0.0, -4.0, -1.5, 0.5],
            // Oratory1990 KEMAR + RTINGS B&K 5128 consensus: +2-3 dB warm bass, +2 dB 1 kHz push, -2 to -4 dB 2-8 kHz dip.
            Self::AirPodsMax1 => [3.0, 2.0, 2.0, 2.5, 1.5, 2.0, -2.0, -4.0, -2.5, 1.5],
            // Dual-H2 over-ear closed-back chamber anchored to AirPods Max 1 lab curves (moderated ~25%).
            Self::AirPodsMax2 => [2.0, 1.5, 1.5, 2.0, 1.0, 1.5, -1.5, -3.0, -2.0, 0.5],
            // Forward-compatible H3 over-ear baseline anchored to AirPods Max 2.
            Self::AirPodsMax3 => [1.5, 1.0, 1.0, 1.5, 0.5, 1.0, -1.0, -2.0, -1.5, 0.0],
            // --- Apple Beats ---
            // RTINGS (+3 dB bass, balanced mids, uneven +1 dB treble) + Frandroid (2-3 kHz bump, steep 4 kHz dip) + Danawa/0db.
            Self::Beats360 => [3.0, 2.5, 1.5, 0.0, -0.5, 0.5, 2.0, -3.5, 2.0, -1.5],
            // RTINGS B&K 5128 (AutoEQ): sub-bass bump, -3.5 dB 250 Hz scoop, +2 dB 2 kHz, +2.5 dB 8 kHz.
            Self::BeatsStudioPro => [2.5, -2.0, 0.0, -3.5, -1.5, 0.5, 2.0, 1.0, 2.5, -3.0],
            // RTINGS B&K 5128 (AutoEQ): lean bass/low-mids (-1.5/-2 dB), sharp +4 dB 4 kHz peak, -3 dB air.
            Self::BeatsSolo4 => [-1.5, -1.0, -2.0, -2.0, -1.5, 1.5, -0.5, 4.0, 1.5, -3.0],
            // RTINGS HMS II.3 (AutoEQ): recessed 125 Hz-2 kHz, bright 4-16 kHz treble lift.
            Self::BeatsSoloPro => [0.5, 0.5, -1.5, -1.5, -2.0, -0.5, -3.0, 3.5, 5.5, 4.5],
            // RTINGS HMS II.3 (AutoEQ): -3 dB sub rolloff, +4.5 dB 250 Hz bloom, -3.5/-3 dB 2-4 kHz dip.
            Self::BeatsStudio3 => [-3.0, 1.5, 1.5, 4.5, 0.0, 0.0, -3.5, -3.0, 0.5, 1.0],
            // RTINGS HMS II.3 (AutoEQ): +4.5 dB 125-250 Hz mid-bass boom, -3.5 dB 500 Hz-1 kHz scoop.
            Self::BeatsSolo3 => [0.0, 2.0, 4.5, 4.0, -3.5, -3.5, -2.0, -1.5, 2.0, -1.5],
            // DHRME + RTINGS v2.3 (+1 dB bass, scooped mids, sharp treble) + SoundGuys ANC-on curve.
            Self::PowerbeatsPro2 => [1.0, 0.5, -1.0, -1.5, -1.5, 1.0, 2.0, -0.5, 2.5, 1.0],
            // SoundGuys (<100 Hz sub-bass, 100-900 Hz dip, 2-7 kHz detail, >8 kHz drop) + Engadget (~Beats Fit Pro).
            Self::PowerbeatsFit => [1.5, 0.5, -1.0, -2.0, -1.5, 0.0, 1.5, 0.0, 2.0, -1.0],
            // RTINGS HMS II.3 (AutoEQ): +1.5 dB sub-bass, -2 dB 250-500 Hz scoop, +2.5 dB 8 kHz sparkle.
            Self::BeatsFitPro => [1.5, 0.5, -1.0, -2.0, -1.5, 0.0, 1.5, -0.5, 2.5, 1.0],
            // RTINGS HMS II.3 + Kazi consensus: warm sub-bass, -2 dB 250 Hz scoop, +2 dB 2 kHz & 16 kHz.
            Self::BeatsStudioBudsPlus => [1.5, 1.0, -0.5, -2.0, -1.5, 1.0, 2.0, -1.0, 1.5, 2.0],
            // RTINGS HMS II.3 (AutoEQ): -3 dB 250 Hz scoop, +1.5/+2 dB 1-2 kHz, +3.5 dB 16 kHz.
            Self::BeatsStudioBuds => [1.0, -1.5, -2.0, -3.0, 0.0, 1.5, 2.0, -1.0, 1.5, 3.5],
            // RTINGS B&K 5128 (AutoEQ): -3.5 dB 500 Hz scoop, +4.5 dB 2 kHz shout peak, -3.5/-5 dB 8-16 kHz.
            Self::BeatsSoloBuds => [1.5, 1.0, -1.5, -2.5, -3.5, 1.5, 4.5, 1.5, -3.5, -5.0],
            // RTINGS HMS II.3 (AutoEQ): warm 31-125 Hz, mild 500 Hz dip, -2/-4.5 dB 4-16 kHz roll-off.
            Self::PowerbeatsPro => [1.0, 0.5, 1.0, -0.5, -1.5, 0.0, 1.0, -2.0, 0.0, -4.5],
            // RTINGS HMS II.3 Powerbeats 4 (AutoEQ): warm bass, -3 dB 4 kHz dip, +3.5 dB 8 kHz peak.
            Self::Powerbeats => [1.5, 1.0, 1.5, 0.0, -1.0, 0.0, 0.5, -3.0, 3.5, -4.0],
            // RTINGS HMS II.3 (AutoEQ): heavy +4.5 dB bass bloom, -2.5 dB 500 Hz, -4 dB 4 kHz.
            Self::Powerbeats3 => [4.5, 4.0, 3.0, 0.5, -2.5, 1.0, 1.0, -4.0, 1.0, -4.5],
            // RTINGS HMS II.3 (AutoEQ): strong +5 dB 31-125 Hz bass, deep -6.5 dB 4 kHz dip, +4 dB 16 kHz.
            Self::BeatsFlex => [5.0, 4.5, 3.5, 2.0, 0.0, 2.0, -1.0, -6.5, -2.0, 4.0],
            // RTINGS HMS II.3 (AutoEQ): +3 dB bass, +2.5 dB 1 kHz, deep -6 dB 4 kHz dip.
            Self::BeatsX => [3.0, 3.0, 2.5, 0.5, -1.0, 2.5, 1.0, -6.0, -2.5, 2.0],
        }
    }

    /// 10-band Neutral (Harman IE 2019v2 / Over-Ear 2018 & B&K 5128 JM-1) compensation gains (dB)
    /// at `[31, 62, 125, 250, 500, 1k, 2k, 4k, 8k, 16k Hz]`.
    ///
    /// Accounts for adjacent-band peaking filter overlap (`Q = 1.41`) and caps open-ear
    /// sub-bass boosts for driver excursion safety.
    #[must_use]
    pub const fn neutral_compensation_gains(self) -> [f32; EQ_BAND_COUNT] {
        match self {
            // --- Apple AirPods ---
            Self::AirPodsPro1 => [0.5, 0.0, 0.0, -1.0, -2.0, -0.5, 1.0, 2.0, 2.0, 2.5],
            Self::Auto | Self::AirPodsPro2 => {
                [-1.5, -0.5, -0.5, -1.5, -1.5, 0.0, 1.5, 2.0, 0.0, 1.5]
            }
            Self::AirPodsPro3 => [-3.0, -2.5, -1.5, -0.5, 0.5, 1.0, 1.5, -0.5, -2.5, -1.5],
            Self::AirPods3 => [3.5, 1.5, 0.0, -0.5, 0.5, 0.0, -2.5, 2.0, 2.5, 1.5],
            Self::AirPods4 => [2.5, -1.0, -2.5, -2.5, -1.5, -2.0, 0.0, 5.0, 2.5, -1.0],
            Self::AirPods5 => [2.0, -0.5, -1.5, -1.5, -1.0, -1.0, 0.0, 3.5, 1.5, -0.5],
            Self::AirPodsMax1 => [-3.0, -1.5, -1.5, -2.0, -1.0, -2.0, 1.5, 3.5, 2.0, -1.5],
            Self::AirPodsMax2 => [-2.0, -1.0, -1.0, -1.5, -0.5, -1.5, 1.5, 3.0, 2.0, -0.5],
            Self::AirPodsMax3 => [-1.5, -0.5, -1.0, -1.0, -0.5, -1.0, 1.0, 2.0, 1.5, 0.0],
            // --- Apple Beats ---
            Self::Beats360 => [-3.0, -2.0, -1.5, 0.0, 0.5, -0.5, -2.0, 3.5, -2.0, 1.5],
            Self::BeatsStudioPro => [-2.5, 2.0, 0.0, 3.5, 1.5, -0.5, -2.0, -1.0, -2.5, 2.5],
            Self::BeatsSolo4 => [1.5, 1.0, 1.5, 2.0, 1.5, -1.5, 0.5, -4.0, -1.5, 3.0],
            Self::BeatsSoloPro => [-0.5, -0.5, 1.5, 1.5, 2.0, 0.5, 3.0, -3.5, -5.0, -4.5],
            Self::BeatsStudio3 => [3.0, -1.5, -1.5, -4.5, 0.0, 0.0, 3.0, 3.0, -0.5, -1.0],
            Self::BeatsSolo3 => [0.0, -2.0, -4.0, -4.0, 3.5, 3.5, 2.0, 1.5, -2.0, 1.5],
            Self::PowerbeatsPro2 => [-1.0, -0.5, 1.0, 1.5, 1.5, -1.0, -2.0, 0.5, -2.5, -1.0],
            Self::PowerbeatsFit => [-1.5, -0.5, 1.0, 2.0, 1.5, 0.0, -1.5, 0.0, -2.0, 1.0],
            Self::BeatsFitPro => [-1.5, -0.5, 1.0, 2.0, 1.5, 0.0, -1.5, 0.5, -2.5, -1.0],
            Self::BeatsStudioBudsPlus => [-1.5, -1.0, 0.5, 2.0, 1.5, -1.0, -2.0, 1.0, -1.5, -2.0],
            Self::BeatsStudioBuds => [-1.0, 1.5, 2.0, 3.0, 0.0, -1.5, -2.0, 1.0, -1.5, -3.5],
            Self::BeatsSoloBuds => [-1.5, -1.0, 1.5, 2.5, 3.5, -1.5, -4.5, -1.5, 3.5, 4.5],
            Self::PowerbeatsPro => [-1.0, -0.5, -1.0, 0.5, 1.5, 0.0, -1.0, 2.0, 0.0, 4.0],
            Self::Powerbeats => [-1.5, -1.0, -1.5, 0.0, 1.0, 0.0, -0.5, 3.0, -3.5, 3.5],
            Self::Powerbeats3 => [-4.5, -3.5, -3.0, -0.5, 2.5, -1.0, -1.0, 4.0, -1.0, 4.0],
            Self::BeatsFlex => [-5.0, -4.0, -3.5, -2.0, 0.0, -2.0, 1.0, 6.0, 2.0, -4.0],
            Self::BeatsX => [-3.0, -2.5, -2.5, -0.5, 1.0, -2.5, -1.0, 5.5, 2.5, -2.0],
        }
    }

    /// Descriptor metadata for UI pickers.
    #[must_use]
    pub const fn descriptor(self) -> AcousticModelDescriptor {
        AcousticModelDescriptor {
            id: self,
            name: self.display_name(),
            short_name: self.short_name(),
            family: self.family_name(),
            form_factor: self.form_factor(),
            acoustic_note: self.acoustic_note(),
            forward_compatible: self.is_forward_compatible(),
            default_response_db: self.default_response_db(),
        }
    }

    /// Full ordered catalog of selectable acoustic model profiles (`Auto` + all 9 models).
    #[must_use]
    pub fn catalog() -> Vec<AcousticModelDescriptor> {
        SELECTABLE_ACOUSTIC_MODELS
            .iter()
            .copied()
            .map(Self::descriptor)
            .collect()
    }
}

/// Grouping category for sound profiles across Desktop, iOS, and Android pickers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SoundProfileCategory {
    Reference,
    GamingAndVoice,
    Music,
    Personal,
}

impl SoundProfileCategory {
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Reference => "Reference",
            Self::GamingAndVoice => "Gaming & Voice",
            Self::Music => "Music",
            Self::Personal => "Personal",
        }
    }
}

/// Named sound profile / EQ preset curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EqPreset {
    #[default]
    Flat,
    /// Listener-preferred neutral curve grounded in Harman IE 2019v2 / B&K 5128 JM-1 research.
    Neutral,
    /// Synthesized from high-end hi-fi/studio curves (Sennheiser, Focal, Audeze, diffuse-field).
    AudiophileReference,
    FpsFootsteps,
    VocalClarity,
    LateNight,
    Pop,
    Rock,
    WarmBass,
    Electronic,
    Acoustic,
    Jazz,
    /// Derived from synced Apple Health Audiogram (`HKAudiogramSample`) or local macOS `PersonalAudio`.
    ApplePersonalized,
    Custom,
}

/// Full metadata descriptor for one sound profile, shared via JSON over JNI and C FFI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SoundProfileDescriptor {
    pub id: EqPreset,
    pub name: &'static str,
    pub short_name: &'static str,
    pub category: SoundProfileCategory,
    pub category_name: &'static str,
    pub summary: &'static str,
    pub reference_basis: &'static str,
    pub late_night_compressor: bool,
    pub bands: [EqBand; EQ_BAND_COUNT],
}

/// All selectable built-in sound profiles in UX presentation order (excludes `Custom`).
pub const SELECTABLE_EQ_PRESETS: &[EqPreset] = &[
    EqPreset::Flat,
    EqPreset::Neutral,
    EqPreset::AudiophileReference,
    EqPreset::FpsFootsteps,
    EqPreset::VocalClarity,
    EqPreset::LateNight,
    EqPreset::Pop,
    EqPreset::Rock,
    EqPreset::WarmBass,
    EqPreset::Electronic,
    EqPreset::Acoustic,
    EqPreset::Jazz,
    EqPreset::ApplePersonalized,
];

/// Top quick-pick sound profiles surfaced directly without opening the full grouped menu.
pub const QUICK_PICK_EQ_PRESETS: &[EqPreset] = &[
    EqPreset::Flat,
    EqPreset::Neutral,
    EqPreset::AudiophileReference,
    EqPreset::FpsFootsteps,
    EqPreset::ApplePersonalized,
];

impl EqPreset {
    /// Canonical `snake_case` wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Flat => "flat",
            Self::Neutral => "neutral",
            Self::AudiophileReference => "audiophile_reference",
            Self::FpsFootsteps => "fps_footsteps",
            Self::VocalClarity => "vocal_clarity",
            Self::LateNight => "late_night",
            Self::Pop => "pop",
            Self::Rock => "rock",
            Self::WarmBass => "warm_bass",
            Self::Electronic => "electronic",
            Self::Acoustic => "acoustic",
            Self::Jazz => "jazz",
            Self::ApplePersonalized => "apple_personalized",
            Self::Custom => "custom",
        }
    }

    /// Parses canonical wire IDs and user-friendly aliases case-insensitively.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let normalized = raw.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        match normalized.as_str() {
            "flat" | "off" | "bypass" => Some(Self::Flat),
            "neutral" | "harman" | "neutral_harman" | "balanced_neutral" => Some(Self::Neutral),
            "audiophile_reference"
            | "audiophile"
            | "reference"
            | "studio"
            | "studio_reference"
            | "hifi" => Some(Self::AudiophileReference),
            "fps_footsteps" | "fps" | "fps_game" | "footsteps" | "gaming" => {
                Some(Self::FpsFootsteps)
            }
            "vocal_clarity" | "vocal" | "vocals" | "podcast" | "speech" => Some(Self::VocalClarity),
            "late_night" | "night" | "lnc" => Some(Self::LateNight),
            "pop" => Some(Self::Pop),
            "rock" => Some(Self::Rock),
            "warm_bass" | "bass" | "hip_hop" | "hiphop" | "hip_hop_bass" => Some(Self::WarmBass),
            "electronic" | "edm" | "dance" => Some(Self::Electronic),
            "acoustic" | "classical" | "acoustic_classical" => Some(Self::Acoustic),
            "jazz" => Some(Self::Jazz),
            "apple_personalized"
            | "apple"
            | "personalized"
            | "audiogram"
            | "headphone_accommodations" => Some(Self::ApplePersonalized),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }

    /// Full user-facing title.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Flat => "Flat",
            Self::Neutral => "Neutral (Harman)",
            Self::AudiophileReference => "Audiophile Reference",
            Self::FpsFootsteps => "FPS Game",
            Self::VocalClarity => "Vocal & Podcast",
            Self::LateNight => "Late Night",
            Self::Pop => "Pop",
            Self::Rock => "Rock",
            Self::WarmBass => "Hip-Hop & Bass",
            Self::Electronic => "Electronic",
            Self::Acoustic => "Acoustic & Classical",
            Self::Jazz => "Jazz",
            Self::ApplePersonalized => "Apple Personalised",
            Self::Custom => "Custom",
        }
    }

    /// Compact pill/chip label suitable for narrow flyouts and flip cover screens.
    #[must_use]
    pub const fn short_name(self) -> &'static str {
        match self {
            Self::Flat => "Flat",
            Self::Neutral => "Neutral",
            Self::AudiophileReference => "Reference",
            Self::FpsFootsteps => "FPS",
            Self::VocalClarity => "Vocal",
            Self::LateNight => "Night",
            Self::Pop => "Pop",
            Self::Rock => "Rock",
            Self::WarmBass => "Bass",
            Self::Electronic => "EDM",
            Self::Acoustic => "Acoustic",
            Self::Jazz => "Jazz",
            Self::ApplePersonalized => "Apple",
            Self::Custom => "Custom",
        }
    }

    /// Category for grouped pickers.
    #[must_use]
    pub const fn category(self) -> SoundProfileCategory {
        match self {
            Self::Flat | Self::Neutral | Self::AudiophileReference => {
                SoundProfileCategory::Reference
            }
            Self::FpsFootsteps | Self::VocalClarity | Self::LateNight => {
                SoundProfileCategory::GamingAndVoice
            }
            Self::Pop
            | Self::Rock
            | Self::WarmBass
            | Self::Electronic
            | Self::Acoustic
            | Self::Jazz => SoundProfileCategory::Music,
            Self::ApplePersonalized | Self::Custom => SoundProfileCategory::Personal,
        }
    }

    /// Concise 1-line user-facing description (no jargon).
    #[must_use]
    pub const fn summary(self) -> &'static str {
        match self {
            Self::Flat => "Unprocessed audio using your AirPods' factory tuning.",
            Self::Neutral => "Clean, balanced tuning matched to listener-preferred neutral sound.",
            Self::AudiophileReference => {
                "Natural mids, tight sub-bass, and open detail inspired by reference hi-fi headphones."
            }
            Self::FpsFootsteps => "Reduces low rumble and lifts 2–8 kHz footsteps and reload cues.",
            Self::VocalClarity => "Clears boominess and brings dialogue and podcasts forward.",
            Self::LateNight => "Gentle loudness curve with dynamic compression for low-volume listening.",
            Self::Pop => "Punchy low end, crisp vocals, and airy top end for modern mixes.",
            Self::Rock => "Driven bass guitar, cleaner lower mids, and extra guitar and cymbal bite.",
            Self::WarmBass => "Deep sub-bass and warm mid-bass weight with smooth highs.",
            Self::Electronic => "Extended sub-bass slam, tight mids, and crisp synth sparkle.",
            Self::Acoustic => "Natural warmth for strings, piano, and open concert-hall harmonics.",
            Self::Jazz => "Warm upright bass, clear horns, and gentle ride-cymbal shimmer.",
            Self::ApplePersonalized => {
                "Applies your synced Apple Health audiogram or macOS Headphone Accommodations."
            }
            Self::Custom => "Uses your manual 10-band equaliser settings.",
        }
    }

    /// Technical provenance note for docs and expanded detail views.
    #[must_use]
    pub const fn reference_basis(self) -> &'static str {
        match self {
            Self::Flat => "Bit-exact 0 dB bypass (stock AirPods Adaptive EQ).",
            Self::Neutral => "Harman IE 2019v2 / Over-Ear 2018 & B&K 5128 JM-1 per-model compensation.",
            Self::AudiophileReference => {
                "B&K 5128 JM-1 / studio-reference tilt over Neutral (tighter bass, linear mids, relaxed 4 kHz glare, open air)."
            }
            Self::FpsFootsteps => "Neutral baseline + 1–4 kHz footstep/reload cues with 31–250 Hz rumble trim to stop upward masking.",
            Self::VocalClarity => "Neutral baseline + 500 Hz to 4 kHz speech intelligibility with 31–125 Hz boom cut and 8 kHz sibilance trim.",
            Self::LateNight => "Neutral baseline + ISO 226 low-SPL loudness contour and soft-knee dynamic compressor.",
            Self::Pop => "Neutral baseline + restrained U-contour with clean 250 Hz and lifted 2–4 kHz vocal presence.",
            Self::Rock => "Neutral baseline + 62–125 Hz kick/bass drive, 250–500 Hz clearance, and 2–8 kHz guitar bite.",
            Self::WarmBass => "Neutral baseline + smooth +3.5 dB sub/mid-bass shelf with uncoloured midrange and smooth highs.",
            Self::Electronic => "Neutral baseline + deep 31–62 Hz sub-bass slam, clean lower mids, and crisp 4–16 kHz synth air.",
            Self::Acoustic => "Neutral baseline + taut low end, natural 250–500 Hz instrument body, and open 4–16 kHz hall air.",
            Self::Jazz => "Neutral baseline + warm 62–500 Hz upright bass/body, smooth 4 kHz brass, and gentle 8–16 kHz ride sheen.",
            Self::ApplePersonalized => {
                "Derived from Apple HealthKit HKAudiogramSample or macOS PersonalAudio."
            }
            Self::Custom => "User-edited 10-band RBJ biquad parameters.",
        }
    }

    /// Returns the validated 10-band gain/Q layout for this built-in preset using the default
    /// `AirPods Pro 2` baseline.
    ///
    /// Prefer [`Self::bands_for_model`] when targeting a specific AirPods generation.
    #[must_use]
    pub fn bands(self) -> [EqBand; EQ_BAND_COUNT] {
        self.bands_for_model(AcousticModelProfile::AirPodsPro2)
    }

    /// Returns the validated, model-calibrated 10-band gain/Q layout for `model`.
    ///
    /// Every active sound profile starts from the connected AirPods' Neutral (Harman)
    /// compensation baseline (`neutral_compensation_gains`) and adds a psychoacoustically
    /// shaped, `Q = 1.41` overlap-aware contour delta on top of Neutral, so switching AirPods
    /// generations preserves the same intended sound signature without stacking bass bloat or
    /// harsh treble peaks.
    ///
    /// - `Flat`, `Custom`, and `ApplePersonalized` return a flat zero fallback (the daemon
    ///   supplies synced audiogram bands for `ApplePersonalized`).
    /// - `Neutral` applies the exact per-model Harman / B&K 5128 JM-1 compensation curve.
    /// - `AudiophileReference`, Gaming, Voice, and Music profiles apply their target contour
    ///   delta directly over `neutral`, keeping open-ear AirPods 3/4/5 sub-bass boosts within
    ///   excursion-safe bounds (`<= +4.5 dB` at 31/62 Hz).
    #[must_use]
    pub fn bands_for_model(self, model: AcousticModelProfile) -> [EqBand; EQ_BAND_COUNT] {
        let resolved = model.resolve(None);
        let neutral = resolved.neutral_compensation_gains();

        let gains: [f32; EQ_BAND_COUNT] = match self {
            Self::Flat | Self::Custom | Self::ApplePersonalized => [0.0; EQ_BAND_COUNT],
            Self::Neutral => neutral,
            other => {
                // Restrained, Q=1.41-overlap-aware target deltas FROM Harman Neutral (0 dB).
                let delta: [f32; EQ_BAND_COUNT] = match other {
                    // Studio / Audiophile Reference (B&K 5128 JM-1 / Olive 2024 studio cluster):
                    // tighter low end than Harman's shelf, linear mids, calmer 4 kHz, open 8-16 kHz air.
                    Self::AudiophileReference => {
                        if resolved.is_over_ear() {
                            [-1.0, -1.0, -0.5, 0.5, 0.5, 0.0, 0.5, -0.5, 0.5, 1.0]
                        } else {
                            [-1.5, -1.0, -0.5, 1.0, 0.5, 0.0, 0.0, -1.0, 0.5, 1.0]
                        }
                    }
                    // FPS Game: cut upward-masking 31-250 Hz rumble; lift 1-4 kHz footsteps/reloads
                    // without stacking harsh 8 kHz sibilance.
                    Self::FpsFootsteps => [-3.0, -2.5, -1.5, -1.0, 0.5, 1.5, 2.5, 3.0, 1.0, 0.0],
                    // Vocal & Podcast: trim proximity boom, focus 500 Hz-4 kHz speech intelligibility,
                    // soften 8 kHz sibilance.
                    Self::VocalClarity => [-2.5, -2.0, -1.5, -0.5, 1.5, 2.5, 2.5, 1.5, -1.0, -0.5],
                    // Late Night: ISO 226 low-SPL equal-loudness bass/air support + soft-knee compressor.
                    Self::LateNight => [2.5, 1.5, 0.5, 0.0, 0.0, 0.0, -0.5, -0.5, 0.5, 1.0],
                    // Pop: controlled U-contour, clean 250 Hz, crisp 2-4 kHz vocal presence.
                    Self::Pop => [1.0, 1.5, 0.5, -0.5, 0.0, 0.5, 1.5, 1.5, 1.0, 1.0],
                    // Rock: mid-bass kick/bass drive, scoop 250-500 Hz mud, lift 2-8 kHz guitar crunch & cymbals.
                    Self::Rock => [1.0, 2.5, 1.0, -1.0, -0.5, 0.5, 1.5, 2.0, 1.5, 1.0],
                    // Hip-Hop & Bass: smooth +3.5 dB sub/mid-bass shelf without vocal mud or treble glare.
                    Self::WarmBass => [3.5, 3.0, 1.5, 0.5, -0.5, -0.5, 0.0, 0.0, -0.5, 0.0],
                    // Electronic / EDM: deep sub-bass slam, tight scooped lower mids, crisp synth sparkle.
                    Self::Electronic => [3.5, 2.5, 0.5, -1.0, -1.0, 0.0, 1.0, 1.5, 2.0, 1.5],
                    // Acoustic & Classical: tight bass, natural 250-500 Hz string/wood body, open hall air.
                    Self::Acoustic => [-0.5, -0.5, 0.0, 0.5, 0.5, 0.0, 0.5, 1.0, 1.5, 1.5],
                    // Jazz: warm upright bass, un-fatiguing 4 kHz brass, gentle 8-16 kHz ride shimmer.
                    Self::Jazz => [0.5, 1.0, 1.0, 0.5, 0.5, 0.0, 0.5, 0.0, 1.0, 1.0],
                    Self::Flat | Self::Neutral | Self::ApplePersonalized | Self::Custom => {
                        [0.0; EQ_BAND_COUNT]
                    }
                };
                combine_model_gains(neutral, delta, 1.0, resolved.is_open_ear(), 8.0)
            }
        };

        bands_from_gains(gains)
    }

    /// Returns `true` when this preset enables the gentle Late-Night dynamic range compressor.
    #[must_use]
    pub const fn default_late_night_compressor(self) -> bool {
        matches!(self, Self::LateNight)
    }

    /// Builds the full descriptor for this preset using the default `AirPods Pro 2` curves.
    #[must_use]
    pub fn descriptor(self) -> SoundProfileDescriptor {
        self.descriptor_for_model(AcousticModelProfile::AirPodsPro2)
    }

    /// Builds the full descriptor for this preset calibrated for `model`.
    #[must_use]
    pub fn descriptor_for_model(self, model: AcousticModelProfile) -> SoundProfileDescriptor {
        let cat = self.category();
        SoundProfileDescriptor {
            id: self,
            name: self.display_name(),
            short_name: self.short_name(),
            category: cat,
            category_name: cat.display_name(),
            summary: self.summary(),
            reference_basis: self.reference_basis(),
            late_night_compressor: self.default_late_night_compressor(),
            bands: self.bands_for_model(model),
        }
    }

    /// Full ordered catalog of selectable sound profiles using the default `AirPods Pro 2` curves.
    #[must_use]
    pub fn catalog() -> Vec<SoundProfileDescriptor> {
        Self::catalog_for_model(AcousticModelProfile::AirPodsPro2)
    }

    /// Full ordered catalog of selectable sound profiles calibrated for `model`.
    #[must_use]
    pub fn catalog_for_model(model: AcousticModelProfile) -> Vec<SoundProfileDescriptor> {
        SELECTABLE_EQ_PRESETS
            .iter()
            .copied()
            .map(|preset| preset.descriptor_for_model(model))
            .collect()
    }
}

fn combine_model_gains(
    base: [f32; EQ_BAND_COUNT],
    delta: [f32; EQ_BAND_COUNT],
    delta_weight: f32,
    is_open_ear: bool,
    max_abs_db: f32,
) -> [f32; EQ_BAND_COUNT] {
    let mut out = [0.0f32; EQ_BAND_COUNT];
    for i in 0..EQ_BAND_COUNT {
        let mut v = (base[i] + delta[i] * delta_weight).clamp(-max_abs_db, max_abs_db);
        // Protect unsealed open-ear transducers (AirPods 3/4/5) from sub-bass excursion clipping.
        if is_open_ear && i <= 1 {
            v = v.min(4.5);
        }
        // Round to 0.5 dB steps for deterministic, human-readable calibration curves.
        out[i] = (v * 2.0).round() * 0.5;
    }
    out
}

/// Builds a 10-band [`EqBand`] array from gains in dB using standard ISO center frequencies.
#[must_use]
pub fn bands_from_gains(gains: [f32; EQ_BAND_COUNT]) -> [EqBand; EQ_BAND_COUNT] {
    let mut bands = [EqBand {
        freq_hz: 1_000.0,
        gain_db: 0.0,
        q: EQ_DEFAULT_Q,
    }; EQ_BAND_COUNT];
    for i in 0..EQ_BAND_COUNT {
        bands[i] = EqBand::new(EQ_DEFAULT_FREQS_HZ[i], gains[i], EQ_DEFAULT_Q);
    }
    bands
}

/// Single hearing sensitivity measurement point from an Apple Health Audiogram or PersonalAudio curve.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AudiogramPoint {
    pub freq_hz: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_db_hl: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_db_hl: Option<f32>,
}

/// Origin of a synced Apple Personalized Audio profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplePersonalizedSource {
    #[default]
    None,
    /// Official public iOS HealthKit `HKAudiogramSample` (Hearing Test / clinical audiogram).
    HealthkitAudiogram,
    /// Best-effort local macOS read of `~/Library/Preferences/com.apple.PersonalAudio.plist`.
    MacosPersonalAudio,
    /// Manually imported/entered audiogram or Headphone Accommodations tuning.
    ManualAudiogram,
}

/// Synced or locally detected Apple Personalized Audio profile status.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApplePersonalizedAudioStatus {
    #[serde(default)]
    pub available: bool,
    #[serde(default)]
    pub source: ApplePersonalizedSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tuning_shape: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tuning_level: Option<String>,
    #[serde(default)]
    pub enabled_on_apple_host: bool,
    #[serde(default)]
    pub point_count: usize,
    #[serde(default = "default_flat_bands")]
    pub bands: [EqBand; EQ_BAND_COUNT],
    /// Suggested L/R balance offset (`-0.35..=0.35`) when left/right audiogram thresholds diverge.
    #[serde(default)]
    pub suggested_balance: f32,
    #[serde(default)]
    pub note: String,
}

impl Default for ApplePersonalizedAudioStatus {
    fn default() -> Self {
        Self::unavailable_default()
    }
}

impl ApplePersonalizedAudioStatus {
    /// Default unavailable status with honest platform explanation.
    #[must_use]
    pub fn unavailable_default() -> Self {
        Self {
            available: false,
            source: ApplePersonalizedSource::None,
            label: None,
            tuning_shape: None,
            tuning_level: None,
            enabled_on_apple_host: false,
            point_count: 0,
            bands: default_flat_bands(),
            suggested_balance: 0.0,
            note: "Import your Apple Health audiogram from the iPhone app, or sync Headphone Accommodations on macOS.".to_owned(),
        }
    }

    /// Clamps derived bands and balance to safe DSP limits.
    #[must_use]
    pub fn sanitized(&self) -> Self {
        let mut out = self.clone();
        for band in &mut out.bands {
            *band = band.clamped();
        }
        out.suggested_balance = if out.suggested_balance.is_finite() {
            out.suggested_balance.clamp(-0.35, 0.35)
        } else {
            0.0
        };
        if let Some(ref mut label) = out.label {
            let trimmed: String = label.trim().chars().take(64).collect();
            *label = trimmed;
        }
        out
    }
}

/// Converts clinical/Apple audiogram sensitivity points (`Hz` + left/right `dB HL`)
/// into a headroom-safe 10-band EQ curve and optional L/R balance suggestion.
///
/// Uses a conservative `0.35×` slope compensation above the listener's baseline threshold
/// (`max(min_measured_hl, 15 dB HL)`), interpolated in log-frequency space across the 10 ISO
/// center frequencies, tapered at extreme ends (`31 Hz`, `16 kHz`), and capped at `+9.0 dB`.
#[must_use]
pub fn bands_from_audiogram(points: &[AudiogramPoint]) -> Option<([EqBand; EQ_BAND_COUNT], f32)> {
    // Collect valid sorted (freq_hz, avg_db_hl, lr_diff_db) samples.
    let mut samples: Vec<(f32, f32, Option<f32>)> = points
        .iter()
        .filter_map(|pt| {
            if !pt.freq_hz.is_finite() || !(20.0..=20_000.0).contains(&pt.freq_hz) {
                return None;
            }
            let l = pt
                .left_db_hl
                .filter(|v| v.is_finite())
                .map(|v| v.clamp(-10.0, 110.0));
            let r = pt
                .right_db_hl
                .filter(|v| v.is_finite())
                .map(|v| v.clamp(-10.0, 110.0));
            let (avg, diff) = match (l, r) {
                (Some(lv), Some(rv)) => (0.5 * (lv + rv), Some(rv - lv)),
                (Some(lv), None) => (lv, None),
                (None, Some(rv)) => (rv, None),
                (None, None) => return None,
            };
            Some((pt.freq_hz, avg, diff))
        })
        .collect();

    if samples.is_empty() {
        return None;
    }

    samples.sort_by(|a, b| a.0.total_cmp(&b.0));

    // Collapse duplicate frequencies by averaging.
    let mut merged: Vec<(f32, f32)> = Vec::with_capacity(samples.len());
    for &(freq, avg, _) in &samples {
        if let Some(last) = merged.last_mut() {
            if (last.0 - freq).abs() < 1.0 {
                last.1 = 0.5 * (last.1 + avg);
                continue;
            }
        }
        merged.push((freq, avg));
    }

    let min_hl = merged
        .iter()
        .map(|&(_, hl)| hl)
        .fold(f32::INFINITY, f32::min);
    let baseline_hl = min_hl.max(15.0);

    let mut gains = [0.0f32; EQ_BAND_COUNT];
    for (idx, &target_freq) in EQ_DEFAULT_FREQS_HZ.iter().enumerate() {
        let log_f = target_freq.log2();
        let interp_hl = if merged.len() == 1 || target_freq <= merged[0].0 {
            merged[0].1
        } else if target_freq >= merged[merged.len() - 1].0 {
            merged[merged.len() - 1].1
        } else {
            let pos = merged
                .partition_point(|&(f, _)| f < target_freq)
                .clamp(1, merged.len() - 1);
            let (f0, h0) = merged[pos - 1];
            let (f1, h1) = merged[pos];
            let t = ((log_f - f0.log2()) / (f1.log2() - f0.log2()).max(1e-6)).clamp(0.0, 1.0);
            h0 + t * (h1 - h0)
        };

        let delta = (interp_hl - baseline_hl).max(0.0);
        // Gently taper extreme sub-bass and ultra-high bands outside standard 125-8000 Hz tests.
        let edge_scale = if !(100.0..=10_000.0).contains(&target_freq) {
            0.5
        } else {
            1.0
        };
        let raw_gain = (delta * 0.35 * edge_scale).clamp(0.0, AUDIOGRAM_MAX_BOOST_DB);
        // Round to nearest 0.1 dB for clean UI presentation and deterministic JSON.
        gains[idx] = (raw_gain * 10.0).round() / 10.0;
    }

    let mut diff_sum = 0.0f32;
    let mut diff_count = 0usize;
    for &(_, _, diff) in &samples {
        if let Some(d) = diff {
            diff_sum += d;
            diff_count += 1;
        }
    }
    let suggested_balance = if diff_count > 0 {
        let mean_diff = diff_sum / diff_count as f32;
        if mean_diff.abs() < 3.0 {
            0.0
        } else {
            ((mean_diff / 80.0).clamp(-0.35, 0.35) * 100.0).round() / 100.0
        }
    } else {
        0.0
    };

    Some((bands_from_gains(gains), suggested_balance))
}

/// Derives a complete [`ApplePersonalizedAudioStatus`] from validated audiogram points.
#[must_use]
pub fn derive_apple_personalized_profile(
    source: ApplePersonalizedSource,
    label: Option<String>,
    tuning_shape: Option<String>,
    tuning_level: Option<String>,
    enabled_on_apple_host: bool,
    points: &[AudiogramPoint],
    note: String,
) -> Option<ApplePersonalizedAudioStatus> {
    let (bands, suggested_balance) = bands_from_audiogram(points)?;
    Some(
        ApplePersonalizedAudioStatus {
            available: true,
            source,
            label,
            tuning_shape,
            tuning_level,
            enabled_on_apple_host,
            point_count: points.len(),
            bands,
            suggested_balance,
            note,
        }
        .sanitized(),
    )
}

/// Single parametric EQ biquad band.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct EqBand {
    pub freq_hz: f32,
    pub gain_db: f32,
    #[serde(default = "default_q")]
    pub q: f32,
}

const fn default_q() -> f32 {
    EQ_DEFAULT_Q
}

impl EqBand {
    /// Constructs a validated/clamped [`EqBand`].
    #[must_use]
    pub fn new(freq_hz: f32, gain_db: f32, q: f32) -> Self {
        Self {
            freq_hz,
            gain_db,
            q,
        }
        .clamped()
    }

    /// Clamps frequency, gain (`-12.0..=12.0 dB`), and Q to safe DSP bounds.
    #[must_use]
    pub fn clamped(self) -> Self {
        let freq_hz = if self.freq_hz.is_finite() {
            self.freq_hz.clamp(EQ_MIN_FREQ_HZ, EQ_MAX_FREQ_HZ)
        } else {
            1_000.0
        };
        let gain_db = if self.gain_db.is_finite() {
            self.gain_db.clamp(EQ_MIN_GAIN_DB, EQ_MAX_GAIN_DB)
        } else {
            0.0
        };
        let q = if self.q.is_finite() {
            self.q.clamp(EQ_MIN_Q, EQ_MAX_Q)
        } else {
            EQ_DEFAULT_Q
        };
        Self {
            freq_hz,
            gain_db,
            q,
        }
    }
}

fn default_flat_bands() -> [EqBand; EQ_BAND_COUNT] {
    EqPreset::Flat.bands()
}

const fn default_resolved_model() -> AcousticModelProfile {
    AcousticModelProfile::AirPodsPro2
}

/// Complete 10-band Parametric EQ & Late-Night soft-compressor configuration.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct EqConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub preset: EqPreset,
    /// Selected headphone calibration target (`auto` follows the connected AirPods model).
    #[serde(default)]
    pub model_profile: AcousticModelProfile,
    /// Concrete AirPods model whose acoustic curve is currently active.
    #[serde(default = "default_resolved_model")]
    pub resolved_model: AcousticModelProfile,
    #[serde(default = "default_flat_bands")]
    pub bands: [EqBand; EQ_BAND_COUNT],
    #[serde(default)]
    pub late_night_compressor: bool,
}

impl Default for EqConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            preset: EqPreset::Flat,
            model_profile: AcousticModelProfile::Auto,
            resolved_model: AcousticModelProfile::AirPodsPro2,
            bands: default_flat_bands(),
            late_night_compressor: false,
        }
    }
}

impl EqConfig {
    /// Builds an [`EqConfig`] initialized from a built-in [`EqPreset`] using `AirPods Pro 2`.
    #[must_use]
    pub fn from_preset(preset: EqPreset) -> Self {
        Self::from_preset_for_model(preset, AcousticModelProfile::AirPodsPro2)
    }

    /// Builds an [`EqConfig`] initialized from a built-in [`EqPreset`] calibrated for `model`.
    #[must_use]
    pub fn from_preset_for_model(preset: EqPreset, model: AcousticModelProfile) -> Self {
        let resolved = model.resolve(None);
        Self {
            enabled: preset != EqPreset::Flat,
            preset,
            model_profile: model,
            resolved_model: resolved,
            bands: preset.bands_for_model(resolved),
            late_night_compressor: preset.default_late_night_compressor(),
        }
    }

    /// Builds an [`EqConfig`] for [`EqPreset::ApplePersonalized`] using synced audiogram bands.
    #[must_use]
    pub fn from_apple_personalized(bands: [EqBand; EQ_BAND_COUNT]) -> Self {
        Self {
            enabled: true,
            preset: EqPreset::ApplePersonalized,
            model_profile: AcousticModelProfile::Auto,
            resolved_model: AcousticModelProfile::AirPodsPro2,
            bands,
            late_night_compressor: false,
        }
        .sanitized()
    }

    /// Applies a named preset using this config's current `resolved_model`.
    pub fn apply_preset(&mut self, preset: EqPreset) {
        self.apply_preset_for_model(preset, self.resolved_model, None);
    }

    /// Applies a preset using `apple_bands` whenever `preset == EqPreset::ApplePersonalized`.
    pub fn apply_preset_with_apple(
        &mut self,
        preset: EqPreset,
        apple_bands: Option<[EqBand; EQ_BAND_COUNT]>,
    ) {
        self.apply_preset_for_model(preset, self.resolved_model, apple_bands);
    }

    /// Applies a preset calibrated for `resolved_model` (or `apple_bands` for `ApplePersonalized`).
    pub fn apply_preset_for_model(
        &mut self,
        preset: EqPreset,
        resolved_model: AcousticModelProfile,
        apple_bands: Option<[EqBand; EQ_BAND_COUNT]>,
    ) {
        let concrete = resolved_model.resolve(None);
        self.resolved_model = concrete;
        self.preset = preset;
        match preset {
            EqPreset::Flat => {
                self.enabled = false;
                self.bands = EqPreset::Flat.bands();
                self.late_night_compressor = false;
            }
            EqPreset::Custom => {
                self.enabled = true;
            }
            EqPreset::ApplePersonalized => {
                self.enabled = true;
                self.late_night_compressor = false;
                if let Some(bands) = apple_bands {
                    self.bands = bands;
                    *self = self.sanitized();
                }
            }
            other => {
                self.enabled = true;
                self.bands = other.bands_for_model(concrete);
                self.late_night_compressor = other.default_late_night_compressor();
            }
        }
    }

    /// Updates `model_profile` and recomputes `resolved_model` + `bands` when a model-calibrated
    /// preset is active. Returns `true` if `resolved_model` or `bands` changed.
    pub fn set_model_profile(
        &mut self,
        requested: AcousticModelProfile,
        detected: Option<AcousticModelProfile>,
    ) -> bool {
        let prev_req = self.model_profile;
        let prev_res = self.resolved_model;
        let prev_bands = self.bands;
        self.model_profile = requested;
        let concrete = requested.resolve(detected);
        self.resolved_model = concrete;
        if !matches!(
            self.preset,
            EqPreset::Flat | EqPreset::Custom | EqPreset::ApplePersonalized
        ) {
            self.bands = self.preset.bands_for_model(concrete);
        }
        prev_req != self.model_profile
            || prev_res != self.resolved_model
            || prev_bands != self.bands
    }

    /// Updates a single band (`0..10`), clamping gain to `-12.0..=12.0 dB` and switching
    /// preset to [`EqPreset::Custom`]. Returns `false` if `index >= 10`.
    pub fn set_band(&mut self, index: usize, gain_db: f32, q: Option<f32>) -> bool {
        let Some(band) = self.bands.get_mut(index) else {
            return false;
        };
        let next_q = q.unwrap_or(band.q);
        *band = EqBand::new(band.freq_hz, gain_db, next_q);
        self.preset = EqPreset::Custom;
        self.enabled = true;
        true
    }

    /// Returns a copy with all 10 bands clamped to validated DSP bounds.
    #[must_use]
    pub fn sanitized(&self) -> Self {
        let mut out = *self;
        for band in &mut out.bands {
            *band = band.clamped();
        }
        out
    }

    /// Returns `true` when the DSP stage can take a zero-cost bit-exact bypass path.
    #[must_use]
    pub fn is_effectively_flat(&self) -> bool {
        if !self.enabled {
            return true;
        }
        !self.late_night_compressor && self.bands.iter().all(|b| b.gain_db.abs() < 0.05)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eq_presets_and_clamping() {
        let flat = EqConfig::from_preset(EqPreset::Flat);
        assert!(flat.is_effectively_flat());
        assert!(!flat.enabled);
        assert!(!flat.late_night_compressor);

        let neutral = EqConfig::from_preset(EqPreset::Neutral);
        assert!(neutral.enabled);
        assert!(!neutral.is_effectively_flat());
        assert!(neutral.bands[2].gain_db < 0.0); // 125 Hz warmth trim
        assert!(neutral.bands[7].gain_db > 0.0); // 4 kHz clarity

        let audiophile = EqConfig::from_preset(EqPreset::AudiophileReference);
        assert!(audiophile.enabled);
        assert!(audiophile.bands[9].gain_db >= 1.5); // 16 kHz air

        let fps = EqConfig::from_preset(EqPreset::FpsFootsteps);
        assert!(fps.enabled);
        assert!(!fps.is_effectively_flat());
        assert!(fps.bands[7].gain_db > 3.0);

        let night = EqConfig::from_preset(EqPreset::LateNight);
        assert!(night.enabled);
        assert!(night.late_night_compressor);

        for preset in [
            EqPreset::Pop,
            EqPreset::Rock,
            EqPreset::Electronic,
            EqPreset::Acoustic,
            EqPreset::Jazz,
        ] {
            let cfg = EqConfig::from_preset(preset);
            assert!(cfg.enabled, "preset {preset:?} should be enabled");
            assert!(
                !cfg.is_effectively_flat(),
                "preset {preset:?} should shape audio"
            );
        }

        let mut custom = EqConfig::default();
        assert!(custom.set_band(3, 25.0, Some(0.05)));
        assert_eq!(custom.preset, EqPreset::Custom);
        assert_eq!(custom.bands[3].gain_db, EQ_MAX_GAIN_DB);
        assert_eq!(custom.bands[3].q, EQ_MIN_Q);
        assert!(!custom.set_band(10, 1.0, None));

        let nan_band = EqBand::new(f32::NAN, f32::INFINITY, f32::NEG_INFINITY);
        assert_eq!(nan_band.freq_hz, 1_000.0);
        assert_eq!(nan_band.gain_db, 0.0);
        assert_eq!(nan_band.q, EQ_DEFAULT_Q);
    }

    #[test]
    fn sound_profile_catalog_and_aliases_cover_all_presets() {
        let catalog = EqPreset::catalog();
        assert_eq!(catalog.len(), SELECTABLE_EQ_PRESETS.len());
        for desc in &catalog {
            assert_eq!(EqPreset::parse(desc.id.as_str()), Some(desc.id));
            assert!(!desc.name.is_empty());
            assert!(!desc.summary.is_empty());
        }
        assert_eq!(EqPreset::parse("harman"), Some(EqPreset::Neutral));
        assert_eq!(
            EqPreset::parse("reference"),
            Some(EqPreset::AudiophileReference)
        );
        assert_eq!(EqPreset::parse("fps game"), Some(EqPreset::FpsFootsteps));
        assert_eq!(EqPreset::parse("edm"), Some(EqPreset::Electronic));
        assert_eq!(EqPreset::parse("classical"), Some(EqPreset::Acoustic));
        assert_eq!(EqPreset::parse("apple"), Some(EqPreset::ApplePersonalized));
        assert_eq!(EqPreset::parse("unknown_curve"), None);
    }

    #[test]
    fn audiogram_derivation_maps_apple_personal_audio_and_clinical_loss_safely() {
        // Real Balanced Tone · Slight threshold contour observed in macOS PersonalAudio.
        let apple_values = [
            17.834, 17.976, 17.898, 19.536, 21.036, 26.119, 30.808, 30.808,
        ];
        let pts: Vec<AudiogramPoint> = AUDIOGRAM_STANDARD_FREQS_HZ
            .iter()
            .zip(apple_values)
            .map(|(&freq_hz, hl)| AudiogramPoint {
                freq_hz,
                left_db_hl: Some(hl),
                right_db_hl: Some(hl),
            })
            .collect();
        let (bands, balance) = bands_from_audiogram(&pts).unwrap();
        assert_eq!(balance, 0.0);
        assert!((bands[2].gain_db - 0.0).abs() < 0.05); // 125 Hz baseline
        assert!(bands[7].gain_db > 2.0 && bands[7].gain_db < 4.0); // 4 kHz gentle lift
        assert!(bands[8].gain_db > 4.0 && bands[8].gain_db <= 5.0); // 8 kHz peak lift
        assert!(bands[9].gain_db < bands[8].gain_db); // 16 kHz tapered

        // Asymmetric high-frequency clinical hearing loss caps safely at +9.0 dB.
        let clinical = [
            AudiogramPoint {
                freq_hz: 250.0,
                left_db_hl: Some(10.0),
                right_db_hl: Some(25.0),
            },
            AudiogramPoint {
                freq_hz: 1000.0,
                left_db_hl: Some(15.0),
                right_db_hl: Some(30.0),
            },
            AudiogramPoint {
                freq_hz: 4000.0,
                left_db_hl: Some(55.0),
                right_db_hl: Some(70.0),
            },
            AudiogramPoint {
                freq_hz: 8000.0,
                left_db_hl: Some(65.0),
                right_db_hl: Some(80.0),
            },
        ];
        let (c_bands, c_balance) = bands_from_audiogram(&clinical).unwrap();
        assert!(c_bands.iter().all(|b| b.gain_db <= AUDIOGRAM_MAX_BOOST_DB));
        assert!(c_bands[7].gain_db >= 8.5);
        assert!(c_balance > 0.10 && c_balance <= 0.35);

        // Empty or NaN-only input returns None.
        assert!(bands_from_audiogram(&[]).is_none());
        assert!(bands_from_audiogram(&[AudiogramPoint {
            freq_hz: f32::NAN,
            left_db_hl: Some(20.0),
            right_db_hl: None,
        }])
        .is_none());
    }

    #[test]
    fn eq_config_serde_round_trip() {
        for preset in [
            EqPreset::VocalClarity,
            EqPreset::Neutral,
            EqPreset::AudiophileReference,
            EqPreset::Pop,
            EqPreset::Rock,
            EqPreset::ApplePersonalized,
        ] {
            let cfg = EqConfig::from_preset(preset);
            let raw = serde_json::to_string(&cfg).unwrap();
            let back: EqConfig = serde_json::from_str(&raw).unwrap();
            assert_eq!(back, cfg);
        }

        // Empty JSON object deserializes safely to flat default.
        let def: EqConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(def, EqConfig::default());
    }

    #[test]
    fn per_model_acoustic_curves_cover_all_9_airpods_generations() {
        assert_eq!(CALIBRATED_AIRPODS_MODELS.len(), 9);
        assert_eq!(CALIBRATED_BEATS_MODELS.len(), 17);
        assert_eq!(AcousticModelProfile::catalog().len(), 1 + 9 + 17); // Auto + 9 AirPods + 17 Beats

        // Every calibrated AirPods + Beats model round-trips via parse(), has a distinct stock
        // default curve, and Neutral compensation pulls its resulting curve close to 0 dB Harman Neutral.
        let mut unique_neutral_curves = std::collections::HashSet::new();
        let mut unique_default_curves = std::collections::HashSet::new();
        for &model in CALIBRATED_AIRPODS_MODELS
            .iter()
            .chain(CALIBRATED_BEATS_MODELS.iter())
        {
            assert_eq!(AcousticModelProfile::parse(model.as_str()), Some(model));
            assert_eq!(
                serde_json::to_string(&model).unwrap(),
                format!("\"{}\"", model.as_str())
            );
            let default_fr = model.default_response_db();
            let def_key: Vec<i32> = default_fr
                .iter()
                .map(|&g| (g * 10.0).round() as i32)
                .collect();
            assert!(
                unique_default_curves.insert(def_key),
                "Expected unique stock default curve for {model:?}"
            );
            let neutral = EqPreset::Neutral.bands_for_model(model);
            let key: Vec<i32> = neutral
                .iter()
                .map(|b| (b.gain_db * 10.0).round() as i32)
                .collect();
            assert!(
                unique_neutral_curves.insert(key),
                "Expected unique Neutral curve for {model:?}"
            );

            // Applying Neutral must reduce overall RMS error vs 0 dB Harman Neutral by at least 45%
            // (accounting for open-ear 31 Hz excursion limits) and bring 62 Hz–16 kHz within 0.5 dB RMS.
            let stock_rms =
                (default_fr.iter().map(|g| g * g).sum::<f32>() / EQ_BAND_COUNT as f32).sqrt();
            let corr_rms = (default_fr
                .iter()
                .zip(neutral.iter())
                .map(|(d, b)| {
                    let net = d + b.gain_db;
                    net * net
                })
                .sum::<f32>()
                / EQ_BAND_COUNT as f32)
                .sqrt();
            let upper_rms = (default_fr[1..]
                .iter()
                .zip(neutral[1..].iter())
                .map(|(d, b)| {
                    let net = d + b.gain_db;
                    net * net
                })
                .sum::<f32>()
                / (EQ_BAND_COUNT - 1) as f32)
                .sqrt();
            assert!(
                corr_rms < stock_rms * 0.55,
                "{model:?} Neutral did not flatten stock curve sufficiently: stock_rms={stock_rms:.2}, corr_rms={corr_rms:.2}"
            );
            assert!(
                upper_rms <= 0.5,
                "{model:?} Neutral 62 Hz–16 kHz RMS too high: {upper_rms:.2} dB"
            );

            // Genre presets start from the model's Neutral baseline: FPS cuts 62 Hz and lifts 4 kHz vs Neutral.
            let fps = EqPreset::FpsFootsteps.bands_for_model(model);
            assert!(
                fps[1].gain_db < neutral[1].gain_db,
                "{model:?} FPS should trim 62 Hz relative to Neutral"
            );
            assert!(
                fps[7].gain_db > neutral[7].gain_db,
                "{model:?} FPS should boost 4 kHz relative to Neutral"
            );

            // Excursion safety: open-ear AirPods 3/4/5 never exceed +4.5 dB at 31/62 Hz even on Electronic/Bass.
            if model.is_open_ear() {
                for preset in [EqPreset::WarmBass, EqPreset::Electronic, EqPreset::Neutral] {
                    let b = preset.bands_for_model(model);
                    assert!(
                        b[0].gain_db <= 4.5,
                        "{model:?} {preset:?} 31 Hz too hot: {}",
                        b[0].gain_db
                    );
                    assert!(
                        b[1].gain_db <= 4.5,
                        "{model:?} {preset:?} 62 Hz too hot: {}",
                        b[1].gain_db
                    );
                }
            }
        }

        // Key acoustic characteristics verified against lab sweeps:
        // - AirPods Pro 3 stock is V-shaped (+2.5 dB at 8 kHz); Neutral trims the 8 kHz sparkle peak.
        assert!(AcousticModelProfile::AirPodsPro3.default_response_db()[8] >= 2.0);
        assert!(
            EqPreset::Neutral.bands_for_model(AcousticModelProfile::AirPodsPro3)[8].gain_db < 0.0
        );
        // - AirPods Max 1 stock carries warm bass (+3 dB 31 Hz) and -4 dB 4 kHz dip; Neutral reverses both.
        assert!(AcousticModelProfile::AirPodsMax1.default_response_db()[0] >= 2.5);
        assert!(
            EqPreset::Neutral.bands_for_model(AcousticModelProfile::AirPodsMax1)[0].gain_db < 0.0
        );
        assert!(
            EqPreset::Neutral.bands_for_model(AcousticModelProfile::AirPodsMax1)[7].gain_db >= 3.0
        );
        // - AirPods Max 2 Neutral trims warm bass and opens relaxed 4-8 kHz treble.
        let max2 = EqPreset::Neutral.bands_for_model(AcousticModelProfile::AirPodsMax2);
        assert!(max2[1].gain_db < 0.0);
        assert!(max2[8].gain_db >= 2.0);
        // - AirPods Max 3 is flagged forward-compatible.
        assert!(AcousticModelProfile::AirPodsMax3.is_forward_compatible());
        assert!(!AcousticModelProfile::AirPodsMax2.is_forward_compatible());

        // Auto detection resolves A-numbers cleanly across all 9 generations.
        assert_eq!(
            AcousticModelProfile::detect(None, Some("A2084"), None),
            AcousticModelProfile::AirPodsPro1
        );
        assert_eq!(
            AcousticModelProfile::detect(None, Some("A3048"), None),
            AcousticModelProfile::AirPodsPro2
        );
        assert_eq!(
            AcousticModelProfile::detect(None, Some("A3063"), None),
            AcousticModelProfile::AirPodsPro3
        );
        assert_eq!(
            AcousticModelProfile::detect(None, Some("A2564"), None),
            AcousticModelProfile::AirPods3
        );
        assert_eq!(
            AcousticModelProfile::detect(None, Some("A3056"), None),
            AcousticModelProfile::AirPods4
        );
        assert_eq!(
            AcousticModelProfile::detect(None, Some("A3200"), None),
            AcousticModelProfile::AirPods5
        );
        assert_eq!(
            AcousticModelProfile::detect(None, Some("A2096"), None),
            AcousticModelProfile::AirPodsMax1
        );
        assert_eq!(
            AcousticModelProfile::detect(None, Some("A3184"), None),
            AcousticModelProfile::AirPodsMax1
        );
        assert_eq!(
            AcousticModelProfile::detect(None, Some("A3284"), None),
            AcousticModelProfile::AirPodsMax2
        );
        assert_eq!(
            AcousticModelProfile::detect(None, Some("A3384"), None),
            AcousticModelProfile::AirPodsMax3
        );

        // Beats auto-detection resolves both PID-matched and name-matched models cleanly.
        assert_eq!(
            AcousticModelProfile::detect(None, None, Some("Luke's Beats 360")),
            AcousticModelProfile::Beats360
        );
        assert_eq!(
            AcousticModelProfile::detect(None, Some("A2924"), None),
            AcousticModelProfile::BeatsStudioPro
        );
        assert_eq!(
            AcousticModelProfile::detect(None, Some("A3140"), None),
            AcousticModelProfile::BeatsSolo4
        );
        assert_eq!(
            AcousticModelProfile::detect(None, Some("A3157"), None),
            AcousticModelProfile::PowerbeatsPro2
        );
        assert_eq!(
            AcousticModelProfile::detect(None, None, Some("Powerbeats Fit")),
            AcousticModelProfile::PowerbeatsFit
        );
        assert_eq!(
            AcousticModelProfile::detect(None, Some("A2576"), None),
            AcousticModelProfile::BeatsFitPro
        );
        assert_eq!(
            AcousticModelProfile::detect(None, None, Some("Beats Solo Buds")),
            AcousticModelProfile::BeatsSoloBuds
        );
        // Beats Studio Pro neutral boosts scooped 250 Hz (+3.5 dB) while AirPods Max 2 trims it (-1.5 dB).
        assert!(
            EqPreset::Neutral.bands_for_model(AcousticModelProfile::BeatsStudioPro)[3].gain_db
                >= 3.0
        );
        assert!(
            EqPreset::Neutral.bands_for_model(AcousticModelProfile::AirPodsMax2)[3].gain_db < 0.0
        );
        // Beats 360 neutral trims 31 Hz bass and lifts the 4 kHz dip.
        let b360 = EqPreset::Neutral.bands_for_model(AcousticModelProfile::Beats360);
        assert!(b360[0].gain_db <= -2.5);
        assert!(b360[7].gain_db >= 3.0);

        // Switching models live recomputes active Neutral curve without losing preset selection.
        let mut cfg =
            EqConfig::from_preset_for_model(EqPreset::Neutral, AcousticModelProfile::AirPodsPro2);
        let pro2_bands = cfg.bands;
        assert!(cfg.set_model_profile(AcousticModelProfile::AirPodsMax2, None));
        assert_eq!(cfg.preset, EqPreset::Neutral);
        assert_eq!(cfg.resolved_model, AcousticModelProfile::AirPodsMax2);
        assert_ne!(cfg.bands, pro2_bands);
    }
}
