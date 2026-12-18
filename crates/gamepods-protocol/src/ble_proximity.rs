//! Apple Continuity (`0x004C`) Type `0x07` BLE Proximity Pairing parser and
//! smoothed-RSSI proximity tracker with hysteresis, cooldown, and dismiss rules.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::error::ProtocolError;
use crate::models::{detect_model, AirPodsModelInfo, AIRPODS_MODELS};

/// Bluetooth SIG Company Identifier for Apple Inc. (little-endian `4C 00` on wire).
pub const APPLE_COMPANY_ID: u16 = 0x004C;

/// Continuity TLV type byte for Proximity Pairing advertisements.
pub const CONTINUITY_TYPE_PROXIMITY_PAIRING: u8 = 0x07;

/// Minimum payload length inside a Type `0x07` Continuity TLV value.
pub const MIN_PROXIMITY_PAYLOAD_LEN: usize = 9;

/// Standard full payload length inside a Type `0x07` Continuity TLV value (including 16-byte encrypted tail).
pub const FULL_PROXIMITY_PAYLOAD_LEN: usize = 25;

/// Default RSSI threshold (dBm) to enter near-field desk-proximity range.
///
/// `-50 dBm` fired for a case opened about 2 m from an external USB adapter on a gaming PC,
/// so the window is 12 dB tighter: in free space that is roughly a quarter of the distance,
/// about half a metre, which is a case opened on the desk beside the adapter.
pub const DEFAULT_TRIGGER_RSSI_DBM: f32 = -38.0;

/// Default RSSI threshold (dBm) to exit desk-proximity range (release hysteresis).
pub const DEFAULT_RELEASE_RSSI_DBM: f32 = -46.0;

/// Default timeout (ms) after which unseen advertisements are evicted from active UI display.
pub const DEFAULT_STALE_TIMEOUT_MS: u64 = 8_000;

/// Default retention duration (ms) for per-model lid-counter and dismiss suppression memory
/// across quiet intervals and BLE random-address rotations (10 minutes).
pub const DEFAULT_MEMORY_TIMEOUT_MS: u64 = 600_000;

/// Default minimum interval (ms) between automatic popups for the same device.
pub const DEFAULT_POPUP_COOLDOWN_MS: u64 = 18_000;

/// Default suppression duration (ms) after a user dismisses the proximity popup.
pub const DEFAULT_DISMISS_TIMEOUT_MS: u64 = 45_000;

/// Default exponential moving average smoothing factor for RSSI readings.
pub const DEFAULT_RSSI_EMA_ALPHA: f32 = 0.35;

/// Default consecutive in-range advertisement samples required before confirming proximity.
pub const DEFAULT_MIN_CONFIRM_SAMPLES: u8 = 2;

/// Default maximum gap (ms) between consecutive in-range confirmation samples in a burst.
pub const DEFAULT_CONFIRM_WINDOW_MS: u64 = 2_500;

/// Maximum number of distinct BLE addresses retained simultaneously in [`ProximityTracker`].
///
/// Caps memory usage against randomized BLE address floods while preserving near-field devices.
pub const MAX_TRACKED_DEVICES: usize = 64;

/// Decoded Apple Continuity Type `0x07` Proximity Pairing packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProximityPairingPacket {
    /// Pairing prefix byte (`0x00` = explicit pairing mode, `0x01` = normal paired advertisement).
    pub prefix: u8,
    /// Apple Bluetooth Continuity Product ID (e.g., `0x2027` for AirPods Pro 3).
    pub model_pid: u16,
    /// Raw status bitfield byte.
    pub status_raw: u8,
    /// Whether primary/secondary pod assignment is flipped (Right = primary when `true`).
    pub is_flipped: bool,
    /// Whether the left pod reports in-ear state.
    pub left_in_ear: bool,
    /// Whether the right pod reports in-ear state.
    pub right_in_ear: bool,
    /// Whether the left pod is seated in the charging case.
    pub left_in_case: bool,
    /// Whether the right pod is seated in the charging case.
    pub right_in_case: bool,
    /// Left bud battery percentage (`0..=100` in 10% increments), or `None` if unavailable.
    pub left_battery: Option<u8>,
    /// Right bud battery percentage (`0..=100` in 10% increments), or `None` if unavailable.
    pub right_battery: Option<u8>,
    /// Case battery percentage (`0..=100` in 10% increments), or `None` if unavailable.
    pub case_battery: Option<u8>,
    /// Left bud charging indicator.
    pub left_charging: bool,
    /// Right bud charging indicator.
    pub right_charging: bool,
    /// Charging case charging indicator.
    pub case_charging: bool,
    /// Raw lid byte (bit 3 = closed flag, bits 0..2 = lid open counter).
    pub lid_byte: u8,
    /// `true` when the charging case lid is open (or device is in pairing mode).
    pub lid_open: bool,
    /// 3-bit counter incremented each time the case lid is opened/flipped.
    pub lid_open_counter: u8,
    /// Device color identifier byte.
    pub color: u8,
    /// Additional broadcast flags byte.
    pub flags: u8,
    /// Optional 16-byte Apple encrypted payload tail when full 25-byte TLV is present.
    pub encrypted_payload: Option<[u8; 16]>,
}

impl ProximityPairingPacket {
    /// Returns `true` when the advertisement indicates explicit pairing mode (`prefix == 0x00`).
    #[must_use]
    pub fn is_pairing_mode(&self) -> bool {
        self.prefix == 0x00
    }

    /// Resolves static model metadata from the packet's `model_pid`.
    #[must_use]
    pub fn model_info(&self) -> &'static AirPodsModelInfo {
        detect_model(Some(self.model_pid), None, None)
    }

    /// Returns `true` when this advertisement carries real charging-case telemetry
    /// (an in-ear AirPods model with a valid `0..=100%` case battery nibble and not
    /// both buds worn in ears). Out-of-case/loose/worn buds broadcast `case_battery = None`
    /// (`0x0F`) and `lid_byte = 0x00` and therefore do NOT report case lid state.
    #[must_use]
    pub fn has_case_telemetry(&self) -> bool {
        !self.model_info().is_over_ear
            && self.case_battery.is_some()
            && !(self.left_in_ear && self.right_in_ear)
    }

    /// Returns `true` when this advertisement represents a genuine open charging case
    /// or explicit pairing mode (`prefix == 0x00`), never a closed case, worn/loose bud,
    /// or idle over-ear headset.
    #[must_use]
    pub fn is_case_open(&self) -> bool {
        if self.is_pairing_mode() {
            return true;
        }
        self.has_case_telemetry() && self.lid_open && (self.lid_byte & 0x08) == 0
    }
}

fn is_apple_audio_pid(model_pid: u16) -> bool {
    AIRPODS_MODELS.iter().any(|m| m.matches_pid(model_pid)) || (model_pid & 0xFF00) == 0x2000
}

fn decode_battery_nibble(nibble: u8) -> Option<u8> {
    if nibble <= 10 {
        Some(nibble * 10)
    } else {
        None
    }
}

fn encode_battery_nibble(pct: Option<u8>) -> u8 {
    match pct {
        Some(v) => (v.min(100) / 10).min(10),
        None => 0x0F,
    }
}

/// Parses raw BLE Advertising Data (sequence of `[len, ad_type, data...]`) and
/// extracts an Apple `0x004C` Continuity Type `0x07` Proximity Pairing packet if present.
#[must_use]
pub fn parse_ad_structures(ad_data: &[u8]) -> Option<ProximityPairingPacket> {
    let mut offset = 0;
    while offset < ad_data.len() {
        let field_len = ad_data[offset] as usize;
        if field_len == 0 {
            break;
        }
        let field_end = offset.checked_add(1)?.checked_add(field_len)?;
        if field_end > ad_data.len() {
            break;
        }
        let ad_type = ad_data[offset + 1];
        let body = &ad_data[offset + 2..field_end];
        if ad_type == 0xFF {
            if let Ok(pkt) = parse_manufacturer_data(body) {
                return Some(pkt);
            }
        }
        offset = field_end;
    }
    None
}

/// Parses Bluetooth Manufacturer Specific Data starting with the 2-byte little-endian
/// Company ID (`0x4C, 0x00` for Apple Inc.).
pub fn parse_manufacturer_data(data: &[u8]) -> Result<ProximityPairingPacket, ProtocolError> {
    if data.len() < 2 {
        return Err(ProtocolError::FrameTooShort {
            expected: 2,
            actual: data.len(),
        });
    }
    let company_id = u16::from_le_bytes([data[0], data[1]]);
    if company_id != APPLE_COMPANY_ID {
        return Err(ProtocolError::InvalidHeader {
            expected: "Apple Company ID 0x004C",
        });
    }
    parse_continuity_payload(&data[2..])
}

/// Parses one or more concatenated Apple Continuity TLV entries (after `0x4C, 0x00`)
/// and decodes the first Type `0x07` Proximity Pairing TLV found.
pub fn parse_continuity_payload(payload: &[u8]) -> Result<ProximityPairingPacket, ProtocolError> {
    let mut offset = 0;
    while offset + 2 <= payload.len() {
        let tlv_type = payload[offset];
        let tlv_len = payload[offset + 1] as usize;
        let value_start = offset + 2;
        let value_end = value_start
            .checked_add(tlv_len)
            .ok_or(ProtocolError::InvalidPayload("TLV length overflow"))?;
        if value_end > payload.len() {
            return Err(ProtocolError::FrameTooShort {
                expected: value_end,
                actual: payload.len(),
            });
        }
        if tlv_type == CONTINUITY_TYPE_PROXIMITY_PAIRING {
            return decode_proximity_value(&payload[value_start..value_end]);
        }
        offset = value_end;
    }
    Err(ProtocolError::InvalidPayload(
        "Continuity Type 0x07 Proximity Pairing TLV not found",
    ))
}

/// Decodes the value bytes of a Continuity Type `0x07` Proximity Pairing TLV.
pub fn decode_proximity_value(value: &[u8]) -> Result<ProximityPairingPacket, ProtocolError> {
    if value.len() < MIN_PROXIMITY_PAYLOAD_LEN {
        return Err(ProtocolError::FrameTooShort {
            expected: MIN_PROXIMITY_PAYLOAD_LEN,
            actual: value.len(),
        });
    }

    let prefix = value[0];
    if prefix != 0x00 && prefix != 0x01 {
        return Err(ProtocolError::InvalidPayload(
            "unsupported Continuity Type 0x07 prefix",
        ));
    }

    // Apple Continuity Type 0x07 encodes the 16-bit audio model PID in little-endian
    // wire order (e.g. `27 20` -> `0x2027` AirPods Pro 3, `0E 20` -> `0x200E` AirPods Pro).
    let model_pid = u16::from_le_bytes([value[1], value[2]]);
    if !is_apple_audio_pid(model_pid) {
        return Err(ProtocolError::InvalidPayload(
            "non-audio Apple Continuity Type 0x07 product ID",
        ));
    }

    let encrypted_payload = if value.len() >= FULL_PROXIMITY_PAYLOAD_LEN {
        let mut tail = [0u8; 16];
        tail.copy_from_slice(&value[9..25]);
        Some(tail)
    } else {
        None
    };

    // In explicit pairing mode (`prefix == 0x00`), bytes 3..9 carry the device Bluetooth
    // address rather than paired-mode status/battery/lid bitfields.
    if prefix == 0x00 {
        return Ok(ProximityPairingPacket {
            prefix,
            model_pid,
            status_raw: 0,
            is_flipped: false,
            left_in_ear: false,
            right_in_ear: false,
            left_in_case: false,
            right_in_case: false,
            left_battery: None,
            right_battery: None,
            case_battery: None,
            left_charging: false,
            right_charging: false,
            case_charging: false,
            lid_byte: 0,
            lid_open: true,
            lid_open_counter: 0,
            color: 0,
            flags: 0,
            encrypted_payload,
        });
    }

    let status_raw = value[3];
    let battery_buds = value[4];
    let battery_case_charge = value[5];
    let lid_byte = value[6];
    let color = value[7];
    let flags = value[8];

    // Bit 5 (`0x20`) = 1 when the Left bud is primary advertiser; 0 when Right is primary (flipped).
    let primary_is_left = (status_raw & 0x20) != 0;
    let is_flipped = !primary_is_left;
    let primary_in_ear = (status_raw & 0x02) != 0;
    let both_in_case = (status_raw & 0x04) != 0;
    let secondary_in_ear = (status_raw & 0x08) != 0;
    let any_in_case_bit = (status_raw & 0x10) != 0;

    let primary_battery = decode_battery_nibble(battery_buds & 0x0F);
    let secondary_battery = decode_battery_nibble((battery_buds >> 4) & 0x0F);
    let case_battery = decode_battery_nibble(battery_case_charge & 0x0F);

    let charge_bits = (battery_case_charge >> 4) & 0x0F;
    let primary_charging = (charge_bits & 0x01) != 0;
    let secondary_charging = (charge_bits & 0x02) != 0;
    let case_charging = (charge_bits & 0x04) != 0;

    let primary_in_case = both_in_case
        || (!primary_in_ear && (primary_charging || (any_in_case_bit && secondary_in_ear)));
    let secondary_in_case = both_in_case
        || (!secondary_in_ear
            && (secondary_charging || (any_in_case_bit && !primary_charging && !primary_in_case)));

    let (left_in_ear, right_in_ear) = if is_flipped {
        (secondary_in_ear, primary_in_ear)
    } else {
        (primary_in_ear, secondary_in_ear)
    };
    let (left_in_case, right_in_case) = if is_flipped {
        (secondary_in_case, primary_in_case)
    } else {
        (primary_in_case, secondary_in_case)
    };
    let (left_battery, right_battery) = if is_flipped {
        (secondary_battery, primary_battery)
    } else {
        (primary_battery, secondary_battery)
    };
    let (left_charging, right_charging) = if is_flipped {
        (secondary_charging, primary_charging)
    } else {
        (primary_charging, secondary_charging)
    };

    let lid_open_counter = lid_byte & 0x07;
    let model = detect_model(Some(model_pid), None, None);
    // Out-of-case / loose / worn buds omit case telemetry (`case_battery = 0x0F -> None`)
    // and broadcast `lid_byte = 0x00`; never interpret missing case telemetry as an open lid!
    let case_telemetry_present =
        !model.is_over_ear && case_battery.is_some() && !(left_in_ear && right_in_ear);
    let lid_open = case_telemetry_present && (lid_byte & 0x08) == 0;

    Ok(ProximityPairingPacket {
        prefix,
        model_pid,
        status_raw,
        is_flipped,
        left_in_ear,
        right_in_ear,
        left_in_case,
        right_in_case,
        left_battery,
        right_battery,
        case_battery,
        left_charging,
        right_charging,
        case_charging,
        lid_byte,
        lid_open,
        lid_open_counter,
        color,
        flags,
        encrypted_payload,
    })
}

/// Encodes a [`ProximityPairingPacket`] as Apple Manufacturer Specific Data
/// (`[0x4C, 0x00, 0x07, len, value...]`), primarily for deterministic tests and mock responders.
#[must_use]
pub fn encode_manufacturer_data(pkt: &ProximityPairingPacket) -> Vec<u8> {
    let value_len = if pkt.encrypted_payload.is_some() {
        FULL_PROXIMITY_PAYLOAD_LEN
    } else {
        MIN_PROXIMITY_PAYLOAD_LEN
    };
    let mut out = Vec::with_capacity(4 + value_len);
    out.extend_from_slice(&APPLE_COMPANY_ID.to_le_bytes());
    out.push(CONTINUITY_TYPE_PROXIMITY_PAIRING);
    out.push(value_len as u8);

    out.push(pkt.prefix);
    out.extend_from_slice(&pkt.model_pid.to_le_bytes());

    let (primary_in_ear, secondary_in_ear) = if pkt.is_flipped {
        (pkt.right_in_ear, pkt.left_in_ear)
    } else {
        (pkt.left_in_ear, pkt.right_in_ear)
    };
    let mut status = pkt.status_raw & !0x3E;
    if primary_in_ear {
        status |= 0x02;
    }
    if pkt.left_in_case && pkt.right_in_case {
        status |= 0x04 | 0x10;
    } else if pkt.left_in_case || pkt.right_in_case {
        status |= 0x10;
    }
    if secondary_in_ear {
        status |= 0x08;
    }
    if !pkt.is_flipped {
        status |= 0x20;
    }
    out.push(status);

    let (primary_bat, secondary_bat) = if pkt.is_flipped {
        (pkt.right_battery, pkt.left_battery)
    } else {
        (pkt.left_battery, pkt.right_battery)
    };
    let bat_byte = (encode_battery_nibble(secondary_bat) << 4) | encode_battery_nibble(primary_bat);
    out.push(bat_byte);

    let (primary_chg, secondary_chg) = if pkt.is_flipped {
        (pkt.right_charging, pkt.left_charging)
    } else {
        (pkt.left_charging, pkt.right_charging)
    };
    let mut charge_bits = 0u8;
    if primary_chg {
        charge_bits |= 0x01;
    }
    if secondary_chg {
        charge_bits |= 0x02;
    }
    if pkt.case_charging {
        charge_bits |= 0x04;
    }
    let case_byte = (charge_bits << 4) | encode_battery_nibble(pkt.case_battery);
    out.push(case_byte);

    let lid_byte = (pkt.lid_open_counter & 0x07) | if pkt.lid_open { 0x00 } else { 0x08 };
    out.push(lid_byte);
    out.push(pkt.color);
    out.push(pkt.flags);

    if let Some(tail) = pkt.encrypted_payload {
        out.extend_from_slice(&tail);
    }

    out
}

fn default_memory_timeout_ms() -> u64 {
    DEFAULT_MEMORY_TIMEOUT_MS
}

fn default_min_confirm_samples() -> u8 {
    DEFAULT_MIN_CONFIRM_SAMPLES
}

fn default_confirm_window_ms() -> u64 {
    DEFAULT_CONFIRM_WINDOW_MS
}

/// Configuration thresholds for [`ProximityTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ProximityConfig {
    /// Smoothed RSSI threshold (dBm) to enter near-field desk proximity (default `-38.0`).
    pub trigger_rssi_dbm: f32,
    /// Smoothed RSSI threshold (dBm) to release desk proximity hysteresis (default `-46.0`).
    pub release_rssi_dbm: f32,
    /// Duration (ms) before an unseen BLE device is considered stale for UI display (default `8_000`).
    pub stale_timeout_ms: u64,
    /// Duration (ms) to retain per-model lid-counter and dismiss suppression memory
    /// across quiet intervals and BLE random-address rotations (default `600_000`).
    #[serde(default = "default_memory_timeout_ms")]
    pub memory_timeout_ms: u64,
    /// Cooldown (ms) between repeated popup triggers for the same device (default `18_000`).
    pub popup_cooldown_ms: u64,
    /// Suppression duration (ms) after explicit user dismiss (default `45_000`).
    pub dismiss_timeout_ms: u64,
    /// Exponential moving average weight for new RSSI samples (`0.05..=1.0`, default `0.35`).
    pub rssi_ema_alpha: f32,
    /// Minimum consecutive/burst in-range samples before confirming proximity (default `2`).
    #[serde(default = "default_min_confirm_samples")]
    pub min_confirm_samples: u8,
    /// Maximum gap (ms) between consecutive in-range confirmation samples (default `2_500`).
    #[serde(default = "default_confirm_window_ms")]
    pub confirm_window_ms: u64,
}

impl Default for ProximityConfig {
    fn default() -> Self {
        Self {
            trigger_rssi_dbm: DEFAULT_TRIGGER_RSSI_DBM,
            release_rssi_dbm: DEFAULT_RELEASE_RSSI_DBM,
            stale_timeout_ms: DEFAULT_STALE_TIMEOUT_MS,
            memory_timeout_ms: DEFAULT_MEMORY_TIMEOUT_MS,
            popup_cooldown_ms: DEFAULT_POPUP_COOLDOWN_MS,
            dismiss_timeout_ms: DEFAULT_DISMISS_TIMEOUT_MS,
            rssi_ema_alpha: DEFAULT_RSSI_EMA_ALPHA,
            min_confirm_samples: DEFAULT_MIN_CONFIRM_SAMPLES,
            confirm_window_ms: DEFAULT_CONFIRM_WINDOW_MS,
        }
    }
}

/// State maintained per observed nearby AirPods BLE advertiser.
#[derive(Debug, Clone, PartialEq)]
pub struct TrackedProximityDevice {
    pub address: String,
    pub smoothed_rssi_dbm: f32,
    pub last_raw_rssi_dbm: i8,
    pub in_range: bool,
    pub confirm_samples: u8,
    pub last_confirm_ms: u64,
    pub last_seen_ms: u64,
    pub last_popup_ms: Option<u64>,
    pub dismissed_until_ms: Option<u64>,
    pub last_packet: ProximityPairingPacket,
}

/// Long-lived per-model gesture & suppression memory that survives 8 s UI staleness
/// pruning and Apple BLE Resolvable Private Address (RPA) MAC rotations.
#[derive(Debug, Clone, Default)]
struct ModelProximityMemory {
    last_seen_ms: u64,
    last_case_seen_ms: Option<u64>,
    last_lid_open: bool,
    last_lid_counter: Option<u8>,
    last_pairing_mode: bool,
    popup_shown_for_lid_counter: Option<u8>,
    popup_shown_for_pairing: bool,
    pending_retrigger: bool,
    last_popup_ms: Option<u64>,
    dismissed_until_ms: Option<u64>,
}

/// Event emitted by [`ProximityTracker::observe`].
#[derive(Debug, Clone, PartialEq)]
pub enum ProximityEvent {
    /// Device meets proximity, open-lid/pairing, confirmation, cooldown, and dismiss rules -> display popup.
    ShowPopup {
        address: String,
        smoothed_rssi_dbm: f32,
        packet: ProximityPairingPacket,
        retriggered_by_lid_or_pairing: bool,
    },
    /// Device state updated without opening a new popup.
    Updated {
        address: String,
        smoothed_rssi_dbm: f32,
        in_range: bool,
    },
    /// Device previously in range dropped below `release_rssi_dbm` (or its case closed).
    OutOfRange {
        address: String,
        smoothed_rssi_dbm: f32,
    },
}

/// Smoothed-RSSI proximity state machine for Apple Continuity Type `0x07` devices.
///
/// Guarantees:
/// - Loose/worn earbuds without case telemetry (`case_battery = None`) and idle over-ear
///   headsets never trigger popups or register as open cases.
/// - Closed charging cases clear active open-case state and re-arm the next genuine open.
/// - Popups are strictly edge-triggered (once per open-lid counter or pairing-mode entry),
///   never repeated periodically on a timer or re-triggered after an 8 s gap or MAC rotation.
/// - Entering desk proximity requires sustained near-field signal (`>= -38 dBm` across
///   `min_confirm_samples` burst advertisements within `confirm_window_ms`).
#[derive(Debug, Clone)]
pub struct ProximityTracker {
    config: ProximityConfig,
    devices: HashMap<String, TrackedProximityDevice>,
    model_memory: HashMap<u16, ModelProximityMemory>,
}

impl Default for ProximityTracker {
    fn default() -> Self {
        Self::new(ProximityConfig::default())
    }
}

impl ProximityTracker {
    /// Creates a new tracker with the supplied configuration.
    #[must_use]
    pub fn new(config: ProximityConfig) -> Self {
        Self {
            config,
            devices: HashMap::new(),
            model_memory: HashMap::new(),
        }
    }

    /// Returns the active tracker configuration.
    #[must_use]
    pub fn config(&self) -> ProximityConfig {
        self.config
    }

    /// Returns the number of currently tracked BLE device addresses.
    #[must_use]
    pub fn devices_len(&self) -> usize {
        self.devices.len()
    }

    fn expire_model_memory(&mut self, now_ms: u64) {
        let mem_timeout = self.config.memory_timeout_ms;
        self.model_memory
            .retain(|_, mem| now_ms.saturating_sub(mem.last_seen_ms) <= mem_timeout);
        for mem in self.model_memory.values_mut() {
            if let Some(case_seen) = mem.last_case_seen_ms {
                if now_ms.saturating_sub(case_seen) > mem_timeout {
                    mem.last_case_seen_ms = None;
                    mem.last_lid_open = false;
                    mem.last_lid_counter = None;
                    mem.popup_shown_for_lid_counter = None;
                }
            }
        }
    }

    /// Feeds a freshly received Continuity Type `0x07` advertisement and returns
    /// the resulting proximity decision.
    pub fn observe(
        &mut self,
        address: &str,
        rssi_dbm: i8,
        packet: ProximityPairingPacket,
        now_ms: u64,
    ) -> ProximityEvent {
        self.expire_model_memory(now_ms);

        let alpha = if self.config.rssi_ema_alpha.is_finite() {
            self.config.rssi_ema_alpha.clamp(0.05, 1.0)
        } else {
            DEFAULT_RSSI_EMA_ALPHA
        };
        let rssi_f = f32::from(rssi_dbm);
        let model_pid = packet.model_pid;
        let pairing_mode = packet.is_pairing_mode();
        let case_telemetry = packet.has_case_telemetry();
        let case_open = packet.is_case_open();

        // 1. Loose/worn earbuds without case telemetry (`case_battery == None`) or idle
        //    over-ear headsets (`is_over_ear && !pairing_mode`) never convey an open case.
        if !pairing_mode && !case_telemetry {
            if let Some(mem) = self.model_memory.get_mut(&model_pid) {
                mem.last_seen_ms = now_ms;
                mem.last_pairing_mode = false;
            }
            if let Some(existing) = self.devices.get_mut(address) {
                let was_in_range = existing.in_range;
                existing.last_raw_rssi_dbm = rssi_dbm;
                existing.last_seen_ms = now_ms;
                existing.in_range = false;
                existing.confirm_samples = 0;
                existing.last_packet = packet;
                if was_in_range {
                    return ProximityEvent::OutOfRange {
                        address: address.to_owned(),
                        smoothed_rssi_dbm: existing.smoothed_rssi_dbm,
                    };
                }
            }
            return ProximityEvent::Updated {
                address: address.to_owned(),
                smoothed_rssi_dbm: rssi_f,
                in_range: false,
            };
        }

        // 2. Genuine closed charging case: record closed state so the next physical open
        //    re-arms a single fresh popup, and immediately drop any active open-case display.
        if !pairing_mode && !case_open {
            let mem = self.model_memory.entry(model_pid).or_default();
            mem.last_seen_ms = now_ms;
            mem.last_case_seen_ms = Some(now_ms);
            mem.last_lid_open = false;
            mem.last_lid_counter = Some(packet.lid_open_counter);
            mem.last_pairing_mode = false;
            mem.popup_shown_for_lid_counter = None;
            mem.popup_shown_for_pairing = false;
            mem.pending_retrigger = false;

            if let Some(existing) = self.devices.get_mut(address) {
                let was_in_range = existing.in_range;
                existing.smoothed_rssi_dbm = if now_ms.saturating_sub(existing.last_seen_ms)
                    > self.config.stale_timeout_ms
                {
                    rssi_f
                } else {
                    alpha * rssi_f + (1.0 - alpha) * existing.smoothed_rssi_dbm
                };
                existing.last_raw_rssi_dbm = rssi_dbm;
                existing.last_seen_ms = now_ms;
                existing.in_range = false;
                existing.confirm_samples = 0;
                existing.last_packet = packet;
                if was_in_range {
                    return ProximityEvent::OutOfRange {
                        address: address.to_owned(),
                        smoothed_rssi_dbm: existing.smoothed_rssi_dbm,
                    };
                }
                return ProximityEvent::Updated {
                    address: address.to_owned(),
                    smoothed_rssi_dbm: existing.smoothed_rssi_dbm,
                    in_range: false,
                };
            }
            return ProximityEvent::Updated {
                address: address.to_owned(),
                smoothed_rssi_dbm: rssi_f,
                in_range: false,
            };
        }

        // 3. Genuine open charging case (`case_open == true`) or explicit pairing mode (`0x00`).
        //    Before admitting an unseen BLE address, cap `self.devices` to `MAX_TRACKED_DEVICES`:
        //    first prune stale entries, then evict the oldest out-of-range entry (or drop far-field
        //    unseen devices if every tracked slot is currently near-field; otherwise evict oldest).
        if !self.devices.contains_key(address) && self.devices.len() >= MAX_TRACKED_DEVICES {
            self.prune_stale(now_ms);
            if self.devices.len() >= MAX_TRACKED_DEVICES {
                let trigger = self.config.trigger_rssi_dbm;
                let evict_key = self
                    .devices
                    .iter()
                    .filter(|(_, dev)| dev.smoothed_rssi_dbm < trigger)
                    .min_by(|(a_addr, a), (b_addr, b)| {
                        a.last_seen_ms
                            .cmp(&b.last_seen_ms)
                            .then_with(|| a.smoothed_rssi_dbm.total_cmp(&b.smoothed_rssi_dbm))
                            .then_with(|| a_addr.cmp(b_addr))
                    })
                    .map(|(addr, _)| addr.clone())
                    .or_else(|| {
                        if rssi_f < trigger {
                            None
                        } else {
                            self.devices
                                .iter()
                                .min_by(|(a_addr, a), (b_addr, b)| {
                                    a.last_seen_ms
                                        .cmp(&b.last_seen_ms)
                                        .then_with(|| {
                                            a.smoothed_rssi_dbm.total_cmp(&b.smoothed_rssi_dbm)
                                        })
                                        .then_with(|| a_addr.cmp(b_addr))
                                })
                                .map(|(addr, _)| addr.clone())
                        }
                    });
                if let Some(key) = evict_key {
                    self.devices.remove(&key);
                } else {
                    return ProximityEvent::Updated {
                        address: address.to_owned(),
                        smoothed_rssi_dbm: rssi_f,
                        in_range: false,
                    };
                }
            }
        }

        let mem = self.model_memory.entry(model_pid).or_default();
        let lid_flipped = !pairing_mode
            && mem
                .last_lid_counter
                .is_some_and(|prev_c| prev_c != packet.lid_open_counter);
        let reopened_from_closed =
            !pairing_mode && mem.last_case_seen_ms.is_some() && !mem.last_lid_open;
        let entered_pairing = pairing_mode && !mem.last_pairing_mode;
        let physical_retrigger = lid_flipped || reopened_from_closed || entered_pairing;

        if physical_retrigger {
            // An explicit physical gesture (closing & re-opening the lid or entering pairing mode)
            // clears prior dismiss / session suppression and arms one fresh popup.
            mem.dismissed_until_ms = None;
            mem.last_popup_ms = None;
            if pairing_mode {
                mem.popup_shown_for_pairing = false;
            } else {
                mem.popup_shown_for_lid_counter = None;
            }
            mem.pending_retrigger = true;
        }

        mem.last_seen_ms = now_ms;
        mem.last_pairing_mode = pairing_mode;
        if !pairing_mode {
            mem.last_case_seen_ms = Some(now_ms);
            mem.last_lid_open = true;
            mem.last_lid_counter = Some(packet.lid_open_counter);
        }

        let entry = if let Some(existing) = self.devices.get_mut(address) {
            let was_stale =
                now_ms.saturating_sub(existing.last_seen_ms) > self.config.stale_timeout_ms;
            if was_stale {
                existing.smoothed_rssi_dbm = rssi_f;
                existing.in_range = false;
                existing.confirm_samples = 0;
            } else {
                existing.smoothed_rssi_dbm =
                    alpha * rssi_f + (1.0 - alpha) * existing.smoothed_rssi_dbm;
            }
            existing.last_raw_rssi_dbm = rssi_dbm;
            existing.last_seen_ms = now_ms;
            existing.last_packet = packet.clone();
            existing
        } else {
            let device = TrackedProximityDevice {
                address: address.to_owned(),
                smoothed_rssi_dbm: rssi_f,
                last_raw_rssi_dbm: rssi_dbm,
                in_range: false,
                confirm_samples: 0,
                last_confirm_ms: 0,
                last_seen_ms: now_ms,
                last_popup_ms: mem.last_popup_ms,
                dismissed_until_ms: mem.dismissed_until_ms,
                last_packet: packet.clone(),
            };
            self.devices.insert(address.to_owned(), device);
            self.devices.get_mut(address).expect("just inserted")
        };

        // Multi-sample burst confirmation prevents a single multipath RF spike from triggering.
        if entry.smoothed_rssi_dbm >= self.config.trigger_rssi_dbm {
            if entry.confirm_samples > 0
                && now_ms.saturating_sub(entry.last_confirm_ms) <= self.config.confirm_window_ms
            {
                entry.confirm_samples = entry.confirm_samples.saturating_add(1);
            } else {
                entry.confirm_samples = 1;
            }
            entry.last_confirm_ms = now_ms;
        } else {
            entry.confirm_samples = 0;
        }

        // Hysteresis transition: enter at >= -38 dBm (confirmed), leave at <= -46 dBm.
        let min_samples = self.config.min_confirm_samples.max(1);
        let was_in_range = entry.in_range;
        if !entry.in_range
            && entry.smoothed_rssi_dbm >= self.config.trigger_rssi_dbm
            && entry.confirm_samples >= min_samples
        {
            entry.in_range = true;
        } else if entry.in_range && entry.smoothed_rssi_dbm <= self.config.release_rssi_dbm {
            entry.in_range = false;
            entry.confirm_samples = 0;
        }

        entry.dismissed_until_ms = mem.dismissed_until_ms;
        entry.last_popup_ms = mem.last_popup_ms;

        let smoothed = entry.smoothed_rssi_dbm;
        if was_in_range && !entry.in_range {
            return ProximityEvent::OutOfRange {
                address: address.to_owned(),
                smoothed_rssi_dbm: smoothed,
            };
        }

        if !entry.in_range {
            return ProximityEvent::Updated {
                address: address.to_owned(),
                smoothed_rssi_dbm: smoothed,
                in_range: false,
            };
        }

        if let Some(until) = mem.dismissed_until_ms {
            if now_ms < until {
                return ProximityEvent::Updated {
                    address: address.to_owned(),
                    smoothed_rssi_dbm: smoothed,
                    in_range: true,
                };
            }
            mem.dismissed_until_ms = None;
            entry.dismissed_until_ms = None;
        }

        // Edge-trigger gate: fire at most ONCE per open-lid counter (or once per pairing-mode entry).
        if pairing_mode && mem.popup_shown_for_pairing {
            return ProximityEvent::Updated {
                address: address.to_owned(),
                smoothed_rssi_dbm: smoothed,
                in_range: true,
            };
        }
        if !pairing_mode && mem.popup_shown_for_lid_counter == Some(packet.lid_open_counter) {
            return ProximityEvent::Updated {
                address: address.to_owned(),
                smoothed_rssi_dbm: smoothed,
                in_range: true,
            };
        }

        if let Some(last_popup) = mem.last_popup_ms {
            if now_ms.saturating_sub(last_popup) < self.config.popup_cooldown_ms {
                return ProximityEvent::Updated {
                    address: address.to_owned(),
                    smoothed_rssi_dbm: smoothed,
                    in_range: true,
                };
            }
        }

        let retriggered = mem.pending_retrigger;
        mem.pending_retrigger = false;
        mem.last_popup_ms = Some(now_ms);
        if pairing_mode {
            mem.popup_shown_for_pairing = true;
        } else {
            mem.popup_shown_for_lid_counter = Some(packet.lid_open_counter);
        }
        entry.last_popup_ms = mem.last_popup_ms;

        ProximityEvent::ShowPopup {
            address: address.to_owned(),
            smoothed_rssi_dbm: smoothed,
            packet,
            retriggered_by_lid_or_pairing: retriggered,
        }
    }

    /// Suppresses popups for a specific device (and its model memory) for `dismiss_timeout_ms`.
    pub fn dismiss(&mut self, address: &str, now_ms: u64) {
        let until = now_ms.saturating_add(self.config.dismiss_timeout_ms);
        if let Some(dev) = self.devices.get_mut(address) {
            dev.dismissed_until_ms = Some(until);
            let mem = self
                .model_memory
                .entry(dev.last_packet.model_pid)
                .or_default();
            mem.dismissed_until_ms = Some(until);
            if dev.last_packet.is_pairing_mode() {
                mem.popup_shown_for_pairing = true;
            } else if dev.last_packet.is_case_open() {
                mem.popup_shown_for_lid_counter = Some(dev.last_packet.lid_open_counter);
            }
        }
    }

    /// Suppresses popups for all currently tracked devices and remembered models for `dismiss_timeout_ms`.
    pub fn dismiss_all(&mut self, now_ms: u64) {
        let until = now_ms.saturating_add(self.config.dismiss_timeout_ms);
        for dev in self.devices.values_mut() {
            dev.dismissed_until_ms = Some(until);
        }
        for mem in self.model_memory.values_mut() {
            mem.dismissed_until_ms = Some(until);
            if mem.last_pairing_mode {
                mem.popup_shown_for_pairing = true;
            } else if mem.last_lid_open {
                mem.popup_shown_for_lid_counter = mem.last_lid_counter;
            }
        }
    }

    /// Removes active display entries not seen within `stale_timeout_ms` (default 8 s),
    /// while preserving per-model suppression / lid-counter memory up to `memory_timeout_ms`.
    pub fn prune_stale(&mut self, now_ms: u64) -> Vec<String> {
        let timeout = self.config.stale_timeout_ms;
        let stale: Vec<String> = self
            .devices
            .iter()
            .filter(|(_, dev)| now_ms.saturating_sub(dev.last_seen_ms) > timeout)
            .map(|(addr, _)| addr.clone())
            .collect();
        for addr in &stale {
            self.devices.remove(addr);
        }
        self.expire_model_memory(now_ms);
        stale
    }

    /// Returns a tracked device by address if present.
    #[must_use]
    pub fn get(&self, address: &str) -> Option<&TrackedProximityDevice> {
        self.devices.get(address)
    }

    /// Lists all non-stale tracked devices at `now_ms`.
    #[must_use]
    pub fn active_devices(&self, now_ms: u64) -> Vec<&TrackedProximityDevice> {
        let timeout = self.config.stale_timeout_ms;
        self.devices
            .values()
            .filter(|dev| now_ms.saturating_sub(dev.last_seen_ms) <= timeout)
            .collect()
    }

    /// Returns the strongest currently in-range, non-stale, genuinely open-case or
    /// pairing-mode candidate device.
    #[must_use]
    pub fn strongest_candidate(&self, now_ms: u64) -> Option<&TrackedProximityDevice> {
        self.active_devices(now_ms)
            .into_iter()
            .filter(|dev| dev.in_range && dev.last_packet.is_case_open())
            .max_by(|a, b| a.smoothed_rssi_dbm.total_cmp(&b.smoothed_rssi_dbm))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pro3_packet(prefix: u8, lid_open: bool, lid_counter: u8) -> ProximityPairingPacket {
        ProximityPairingPacket {
            prefix,
            model_pid: 0x2027,
            status_raw: 0x34,
            is_flipped: false,
            left_in_ear: false,
            right_in_ear: false,
            left_in_case: true,
            right_in_case: true,
            left_battery: Some(80),
            right_battery: Some(90),
            case_battery: Some(70),
            left_charging: true,
            right_charging: false,
            case_charging: true,
            lid_byte: (lid_counter & 0x07) | if lid_open { 0x00 } else { 0x08 },
            lid_open,
            lid_open_counter: lid_counter & 0x07,
            color: 0x00,
            flags: 0x01,
            encrypted_payload: Some([0xAB; 16]),
        }
    }

    #[test]
    fn round_trip_manufacturer_and_ad_structures() {
        let pkt = sample_pro3_packet(0x01, true, 3);
        let mfg = encode_manufacturer_data(&pkt);
        assert_eq!(mfg[0..2], [0x4C, 0x00]);
        assert_eq!(mfg[2], 0x07);
        assert_eq!(mfg[3], 25);
        // Model PID 0x2027 must be little-endian on the wire (`27 20`), matching real Apple BLE frames.
        assert_eq!(mfg[5..7], [0x27, 0x20]);

        let decoded = parse_manufacturer_data(&mfg).expect("valid proximity packet");
        assert_eq!(decoded.model_pid, 0x2027);
        assert_eq!(decoded.model_info().name, "AirPods Pro 3");
        assert_eq!(decoded.left_battery, Some(80));
        assert_eq!(decoded.right_battery, Some(90));
        assert_eq!(decoded.case_battery, Some(70));
        assert!(decoded.left_charging);
        assert!(!decoded.right_charging);
        assert!(decoded.case_charging);
        assert!(decoded.lid_open);
        assert!(decoded.is_case_open());
        assert_eq!(decoded.lid_open_counter, 3);
        assert_eq!(decoded.encrypted_payload, Some([0xAB; 16]));

        // Wrap inside standard BLE AD structures (Flags + Manufacturer Specific Data).
        let mut ad = vec![2, 0x01, 0x1A, (mfg.len() + 1) as u8, 0xFF];
        ad.extend_from_slice(&mfg);
        let from_ad = parse_ad_structures(&ad).expect("found in AD");
        assert_eq!(from_ad.model_pid, 0x2027);
    }

    #[test]
    fn flipped_pod_assignment_maps_left_and_right_correctly() {
        let mut pkt = sample_pro3_packet(0x01, true, 1);
        pkt.is_flipped = true;
        pkt.left_battery = Some(40);
        pkt.right_battery = Some(100);
        pkt.left_in_ear = true;
        pkt.right_in_ear = false;
        pkt.left_charging = false;
        pkt.right_charging = true;

        let encoded = encode_manufacturer_data(&pkt);
        let decoded = parse_manufacturer_data(&encoded).unwrap();
        assert!(decoded.is_flipped);
        assert_eq!(decoded.left_battery, Some(40));
        assert_eq!(decoded.right_battery, Some(100));
        assert!(decoded.left_in_ear);
        assert!(!decoded.right_in_ear);
        assert!(!decoded.left_charging);
        assert!(decoded.right_charging);
    }

    #[test]
    fn out_of_case_loose_or_worn_buds_never_decode_as_lid_open_or_pop_up() {
        // Reproduces the exact real-world Windows bug: a single out-of-case AirPods Pro 3 bud
        // (`batt={'L': '10%'}`, `case_battery = 0x0F`, `lid_byte = 0x00`) broadcasting at -39 dBm
        // every 15-30 seconds for hours while the charging case is closed.
        let loose_bud_mfg: Vec<u8> = vec![
            0x4C, 0x00, // Apple Inc.
            0x07, 0x19, // Continuity Proximity Pairing, 25 bytes
            0x01, // paired mode
            0x27, 0x20, // AirPods Pro 3 (0x2027 LE)
            0x20, // Left primary, neither in case
            0xF1, // primary=10%, secondary=0xF (absent)
            0x0F, // charging=0, case=0xF (absent!)
            0x00, // lid_byte=0x00 (bit 3 == 0 even though no case is present!)
            0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let decoded = parse_manufacturer_data(&loose_bud_mfg).expect("valid AirPods Pro 3 packet");
        assert_eq!(decoded.model_pid, 0x2027);
        assert_eq!(decoded.left_battery, Some(10));
        assert_eq!(decoded.right_battery, None);
        assert_eq!(decoded.case_battery, None);
        assert!(!decoded.has_case_telemetry());
        assert!(
            !decoded.lid_open,
            "loose bud without case telemetry must NOT report lid_open"
        );
        assert!(!decoded.is_case_open());

        let mut tracker = ProximityTracker::default();
        for i in 0..20u64 {
            let ev = tracker.observe(
                "AA:BB:CC:DD:EE:01",
                -27,
                decoded.clone(),
                1_000 + i * 15_000,
            );
            assert!(
                matches!(
                    ev,
                    ProximityEvent::Updated {
                        in_range: false,
                        ..
                    }
                ),
                "loose bud must never trigger a popup or appear in range (step {i})"
            );
            tracker.prune_stale(1_000 + i * 15_000 + 9_000);
        }
        assert!(tracker.strongest_candidate(300_000).is_none());
    }

    #[test]
    fn closed_case_and_idle_airpods_max_and_distant_open_case_never_pop_up() {
        let mut tracker = ProximityTracker::default();

        // 1. Closed charging case right next to sensor (-24 dBm) -> 0 popups.
        let closed_pkt = sample_pro3_packet(0x01, false, 2);
        assert!(closed_pkt.has_case_telemetry());
        assert!(!closed_pkt.is_case_open());
        for step in 0..5u64 {
            let ev = tracker.observe(
                "AA:BB:CC:DD:EE:01",
                -24,
                closed_pkt.clone(),
                1_000 + step * 200,
            );
            assert!(matches!(
                ev,
                ProximityEvent::Updated {
                    in_range: false,
                    ..
                }
            ));
        }

        // 2. Open charging case across the desk/room (-43 dBm, below the -38 dBm near-field trigger) -> 0 popups.
        let open_pkt = sample_pro3_packet(0x01, true, 3);
        for step in 0..5u64 {
            let ev = tracker.observe(
                "AA:BB:CC:DD:EE:02",
                -43,
                open_pkt.clone(),
                5_000 + step * 200,
            );
            assert!(matches!(
                ev,
                ProximityEvent::Updated {
                    in_range: false,
                    ..
                }
            ));
        }

        // 3. Single stray multipath spike at -32 dBm (only 1 sample) -> 0 popups!
        let ev = tracker.observe("AA:BB:CC:DD:EE:03", -32, open_pkt.clone(), 10_000);
        assert!(matches!(
            ev,
            ProximityEvent::Updated {
                in_range: false,
                ..
            }
        ));
        // Next stray spike arrives 12 s later (outside 2.5 s burst window) -> still 0 popups!
        let ev = tracker.observe("AA:BB:CC:DD:EE:03", -32, open_pkt.clone(), 22_000);
        assert!(matches!(
            ev,
            ProximityEvent::Updated {
                in_range: false,
                ..
            }
        ));

        // 4. AirPods Max sitting on desk in normal mode (0x01) at -26 dBm -> 0 popups!
        let mut max_idle = sample_pro3_packet(0x01, false, 0);
        max_idle.model_pid = 0x201F;
        max_idle.case_battery = None;
        for step in 0..5u64 {
            let ev = tracker.observe(
                "AA:BB:CC:DD:EE:04",
                -26,
                max_idle.clone(),
                30_000 + step * 200,
            );
            assert!(matches!(
                ev,
                ProximityEvent::Updated {
                    in_range: false,
                    ..
                }
            ));
        }
    }

    #[test]
    fn edge_triggered_open_case_does_not_repeat_across_cooldown_stale_gaps_or_mac_rotation() {
        let mut tracker = ProximityTracker::default();
        let addr_a = "AA:BB:CC:DD:EE:01";
        let addr_b = "11:22:33:44:55:66"; // Simulated BLE RPA MAC rotation for same AirPods Pro 3
        let open_pkt = sample_pro3_packet(0x01, true, 1);

        // Two rapid near-field samples (-34 dBm, 200 ms apart) confirm proximity -> exactly ONE ShowPopup.
        let ev1 = tracker.observe(addr_a, -34, open_pkt.clone(), 1_000);
        assert!(matches!(
            ev1,
            ProximityEvent::Updated {
                in_range: false,
                ..
            }
        ));
        let ev2 = tracker.observe(addr_a, -34, open_pkt.clone(), 1_200);
        assert!(matches!(ev2, ProximityEvent::ShowPopup { .. }));

        // Even after the 18 s cooldown passes, leaving the same lid open NEVER repeats the popup!
        let ev = tracker.observe(addr_a, -34, open_pkt.clone(), 25_000);
        assert!(!matches!(ev, ProximityEvent::ShowPopup { .. }));

        // Stale eviction after 8 s removes active display entry, but model memory survives!
        let pruned = tracker.prune_stale(40_000);
        assert_eq!(pruned, vec![addr_a.to_owned()]);
        assert!(tracker.strongest_candidate(40_000).is_none());

        // Same lid_open_counter (1) arrives after stale gap AND on a rotated BLE MAC -> STILL 0 repeat popups!
        let ev = tracker.observe(addr_b, -32, open_pkt.clone(), 45_000);
        assert!(!matches!(ev, ProximityEvent::ShowPopup { .. }));
        let ev = tracker.observe(addr_b, -32, open_pkt.clone(), 45_200);
        assert!(matches!(ev, ProximityEvent::Updated { in_range: true, .. }));

        // Closing and re-opening the lid (counter 1 -> 2) triggers ONE fresh popup!
        let closed_pkt = sample_pro3_packet(0x01, false, 1);
        let _ = tracker.observe(addr_b, -34, closed_pkt, 50_000);
        let reopened_pkt = sample_pro3_packet(0x01, true, 2);
        let ev = tracker.observe(addr_b, -33, reopened_pkt.clone(), 52_000);
        assert!(matches!(
            ev,
            ProximityEvent::Updated {
                in_range: false,
                ..
            }
        ));
        let ev = tracker.observe(addr_b, -33, reopened_pkt, 52_200);
        assert!(matches!(
            ev,
            ProximityEvent::ShowPopup {
                retriggered_by_lid_or_pairing: true,
                ..
            }
        ));
    }

    #[test]
    fn hysteresis_cooldown_stale_and_dismiss_rules() {
        let mut tracker = ProximityTracker::default();
        let addr = "AA:BB:CC:DD:EE:01";
        let open_pkt = sample_pro3_packet(0x01, true, 1);

        // Below -38 dBm trigger -> Updated, not in range (EMA = -42.0).
        let ev = tracker.observe(addr, -42, open_pkt.clone(), 1_000);
        assert!(matches!(
            ev,
            ProximityEvent::Updated {
                in_range: false,
                ..
            }
        ));

        // Sustained near-field desk signal (-32 dBm): EMA crosses -38 dBm at sample 3
        // (-38.5 -> -36.2 -> -34.7) and confirms on the 2nd consecutive in-range sample -> ShowPopup!
        let ev = tracker.observe(addr, -32, open_pkt.clone(), 1_200);
        assert!(matches!(
            ev,
            ProximityEvent::Updated {
                in_range: false,
                ..
            }
        ));
        let ev = tracker.observe(addr, -32, open_pkt.clone(), 1_400);
        assert!(matches!(
            ev,
            ProximityEvent::Updated {
                in_range: false,
                ..
            }
        ));
        let ev = tracker.observe(addr, -32, open_pkt.clone(), 1_600);
        assert!(matches!(ev, ProximityEvent::ShowPopup { .. }));

        // Within range, subsequent samples for the same open lid do not re-trigger.
        let ev = tracker.observe(addr, -33, open_pkt.clone(), 2_000);
        assert!(matches!(ev, ProximityEvent::Updated { in_range: true, .. }));
        let ev = tracker.observe(addr, -33, open_pkt.clone(), 5_000);
        assert!(matches!(ev, ProximityEvent::Updated { in_range: true, .. }));

        // Between -38 and -46 dBm stays in range due to hysteresis!
        let ev = tracker.observe(addr, -43, open_pkt.clone(), 6_000);
        assert!(matches!(ev, ProximityEvent::Updated { in_range: true, .. }));

        // Dismiss for 45 s.
        tracker.dismiss(addr, 6_500);
        let ev = tracker.observe(addr, -33, open_pkt.clone(), 12_000);
        assert!(matches!(ev, ProximityEvent::Updated { in_range: true, .. }));
        let ev = tracker.observe(addr, -33, open_pkt.clone(), 19_000);
        assert!(matches!(ev, ProximityEvent::Updated { in_range: true, .. }));
        let ev = tracker.observe(addr, -33, open_pkt.clone(), 25_000);
        assert!(matches!(ev, ProximityEvent::Updated { in_range: true, .. }));

        // Lid-flip (counter increments 1 -> 2) clears 45 s dismiss immediately while already in range!
        let flipped_lid = sample_pro3_packet(0x01, true, 2);
        let ev = tracker.observe(addr, -33, flipped_lid.clone(), 26_000);
        assert!(matches!(
            ev,
            ProximityEvent::ShowPopup {
                retriggered_by_lid_or_pairing: true,
                ..
            }
        ));

        // Dismiss again, then pairing mode (prefix 0x00) also clears dismiss immediately!
        tracker.dismiss(addr, 26_500);
        let pairing_pkt = sample_pro3_packet(0x00, true, 2);
        let ev = tracker.observe(addr, -33, pairing_pkt.clone(), 28_000);
        assert!(matches!(
            ev,
            ProximityEvent::ShowPopup {
                retriggered_by_lid_or_pairing: true,
                ..
            }
        ));
        // Repeated pairing-mode packets (even after a >8 s stale gap) do not spam popups.
        let ev = tracker.observe(addr, -33, pairing_pkt.clone(), 50_000);
        assert!(matches!(
            ev,
            ProximityEvent::Updated {
                in_range: false,
                ..
            }
        ));
        let ev = tracker.observe(addr, -33, pairing_pkt, 50_200);
        assert!(matches!(ev, ProximityEvent::Updated { in_range: true, .. }));

        // Drop RSSI well below -46 dBm -> OutOfRange.
        let mut released = false;
        for step in 1..=8 {
            let ev = tracker.observe(addr, -64, flipped_lid.clone(), 50_200 + step * 500);
            if matches!(ev, ProximityEvent::OutOfRange { .. }) {
                released = true;
                break;
            }
        }
        assert!(released, "expected OutOfRange release hysteresis");

        // Stale eviction after 8 s.
        assert!(tracker.prune_stale(58_200).is_empty());
        let pruned = tracker.prune_stale(66_200);
        assert_eq!(pruned, vec![addr.to_owned()]);
    }

    #[test]
    fn open_case_two_metres_away_never_pops_up_but_one_beside_the_adapter_does() {
        let mut tracker = ProximityTracker::default();
        let open_pkt = sample_pro3_packet(0x01, true, 1);
        // A steady -48 dBm read is about where the old -50 dBm window fired for a case 2 m away.
        for step in 0..10u64 {
            let ev = tracker.observe(
                "AA:BB:CC:DD:EE:01",
                -48,
                open_pkt.clone(),
                1_000 + step * 200,
            );
            assert!(matches!(
                ev,
                ProximityEvent::Updated {
                    in_range: false,
                    ..
                }
            ));
        }
        // The same case opened next to the adapter still pops up once.
        let mut tracker = ProximityTracker::default();
        let first = tracker.observe("AA:BB:CC:DD:EE:01", -34, open_pkt.clone(), 1_000);
        assert!(matches!(
            first,
            ProximityEvent::Updated {
                in_range: false,
                ..
            }
        ));
        let second = tracker.observe("AA:BB:CC:DD:EE:01", -34, open_pkt, 1_200);
        assert!(matches!(second, ProximityEvent::ShowPopup { .. }));
    }

    #[test]
    fn pairing_mode_zeroes_color_flags_and_nan_ema_alpha_falls_back() {
        // Pairing mode (`prefix == 0x00`): bytes 3..9 are BD_ADDR, NOT color/flags.
        let pairing_value = [
            0x00, // pairing mode
            0x27, 0x20, // AirPods Pro 3 (0x2027 LE)
            0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, // 6-byte device address
        ];
        let decoded = decode_proximity_value(&pairing_value).expect("valid pairing packet");
        assert!(decoded.is_pairing_mode());
        assert_eq!(decoded.color, 0);
        assert_eq!(decoded.flags, 0);

        let mut tracker = ProximityTracker::new(ProximityConfig {
            rssi_ema_alpha: f32::NAN,
            ..ProximityConfig::default()
        });
        let open_pkt = sample_pro3_packet(0x01, true, 1);
        let ev1 = tracker.observe("AA:BB:CC:DD:EE:01", -33, open_pkt.clone(), 1_000);
        assert!(
            matches!(ev1, ProximityEvent::Updated { smoothed_rssi_dbm, .. } if smoothed_rssi_dbm.is_finite())
        );
        let ev2 = tracker.observe("AA:BB:CC:DD:EE:01", -33, open_pkt, 1_200);
        assert!(
            matches!(ev2, ProximityEvent::ShowPopup { smoothed_rssi_dbm, .. } if smoothed_rssi_dbm.is_finite())
        );
    }

    #[test]
    fn randomized_ble_address_flood_is_capped_and_preserves_near_field_devices() {
        let mut tracker = ProximityTracker::default();
        let open_pkt = sample_pro3_packet(0x01, true, 1);

        // Track one legitimate near-field device on the desk.
        let desk_addr = "AA:BB:CC:DD:EE:01";
        let _ = tracker.observe(desk_addr, -32, open_pkt.clone(), 1_000);
        let ev = tracker.observe(desk_addr, -32, open_pkt.clone(), 1_200);
        assert!(matches!(ev, ProximityEvent::ShowPopup { .. }));

        // Flood with 500 distinct randomized BLE addresses broadcasting open-case Continuity 0x07
        // frames from far-field (-60 dBm) within the stale window.
        for i in 0..500u32 {
            let addr = format!(
                "02:00:00:{:02X}:{:02X}:{:02X}",
                (i >> 16) & 0xFF,
                (i >> 8) & 0xFF,
                i & 0xFF
            );
            let _ = tracker.observe(&addr, -60, open_pkt.clone(), 1_500 + u64::from(i));
            assert!(
                tracker.devices_len() <= MAX_TRACKED_DEVICES,
                "tracked device table exceeded cap at far-field iteration {i}"
            );
        }
        assert_eq!(tracker.devices_len(), MAX_TRACKED_DEVICES);
        assert!(
            tracker.get(desk_addr).is_some(),
            "far-field flood must evict out-of-range entries before a near-field device"
        );

        // Flood with 500 distinct randomized near-field addresses (-34 dBm): table must remain capped.
        for i in 0..500u32 {
            let addr = format!(
                "06:00:00:{:02X}:{:02X}:{:02X}",
                (i >> 16) & 0xFF,
                (i >> 8) & 0xFF,
                i & 0xFF
            );
            let _ = tracker.observe(&addr, -34, open_pkt.clone(), 2_500 + u64::from(i));
            assert!(
                tracker.devices_len() <= MAX_TRACKED_DEVICES,
                "tracked device table exceeded cap at near-field iteration {i}"
            );
        }
        assert_eq!(tracker.devices_len(), MAX_TRACKED_DEVICES);

        // When all 64 slots are near-field, an unseen far-field device is dropped without evicting any slot.
        let far_addr = "0A:00:00:00:00:01";
        let ev = tracker.observe(far_addr, -65, open_pkt.clone(), 3_500);
        assert!(matches!(
            ev,
            ProximityEvent::Updated {
                in_range: false,
                ..
            }
        ));
        assert!(tracker.get(far_addr).is_none());
        assert_eq!(tracker.devices_len(), MAX_TRACKED_DEVICES);

        // Advancing past stale_timeout_ms causes observe() to prune all stale entries before inserting.
        let fresh_addr = "0E:00:00:00:00:01";
        let _ = tracker.observe(fresh_addr, -34, open_pkt, 20_000);
        assert_eq!(tracker.devices_len(), 1);
        assert!(tracker.get(fresh_addr).is_some());
    }
}
