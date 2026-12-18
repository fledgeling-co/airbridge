//! Core Bluetooth primitive types (`BdAddr`, `LinkKey`).

use crate::error::{BtError, BtResult};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

/// 48-bit Bluetooth Device Address stored in canonical human/MSB order (`AA:BB:CC:DD:EE:FF`).
///
/// Bluetooth HCI commands and events transmit BD_ADDR in little-endian byte order
/// (`[0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA]`); use [`BdAddr::to_le_bytes`] and
/// [`BdAddr::from_le_bytes`] when serializing to or from HCI wire payloads.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct BdAddr(pub [u8; 6]);

impl BdAddr {
    /// Zero/unspecified Bluetooth address (`00:00:00:00:00:00`).
    pub const ZERO: Self = Self([0; 6]);

    /// Construct from big-endian (canonical display order) bytes.
    pub const fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    /// Construct from little-endian (HCI wire order) bytes.
    pub const fn from_le_bytes(le: [u8; 6]) -> Self {
        Self([le[5], le[4], le[3], le[2], le[1], le[0]])
    }

    /// Convert to little-endian (HCI wire order) bytes.
    pub const fn to_le_bytes(self) -> [u8; 6] {
        [
            self.0[5], self.0[4], self.0[3], self.0[2], self.0[1], self.0[0],
        ]
    }

    /// Return the underlying big-endian bytes.
    pub const fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }

    /// Parse from a 6-byte little-endian slice.
    pub fn from_le_slice(slice: &[u8]) -> BtResult<Self> {
        let arr: [u8; 6] = slice.try_into().map_err(|_| {
            BtError::Protocol(format!(
                "expected 6-byte BD_ADDR, got {} bytes",
                slice.len()
            ))
        })?;
        Ok(Self::from_le_bytes(arr))
    }

    /// Check if this address is all zeroes.
    pub const fn is_zero(self) -> bool {
        self.0[0] == 0
            && self.0[1] == 0
            && self.0[2] == 0
            && self.0[3] == 0
            && self.0[4] == 0
            && self.0[5] == 0
    }
}

impl fmt::Display for BdAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl fmt::Debug for BdAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BdAddr({self})")
    }
}

impl FromStr for BdAddr {
    type Err = BtError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        let parts: Vec<&str> = if trimmed.contains(':') {
            trimmed.split(':').collect()
        } else if trimmed.contains('-') {
            trimmed.split('-').collect()
        } else if trimmed.len() == 12 && trimmed.is_ascii() {
            (0..6).map(|i| &trimmed[i * 2..i * 2 + 2]).collect()
        } else {
            return Err(BtError::InvalidAddress(trimmed.to_string()));
        };

        if parts.len() != 6 {
            return Err(BtError::InvalidAddress(trimmed.to_string()));
        }

        let mut bytes = [0u8; 6];
        for (i, part) in parts.iter().enumerate() {
            if part.len() != 2 {
                return Err(BtError::InvalidAddress(trimmed.to_string()));
            }
            bytes[i] = u8::from_str_radix(part, 16)
                .map_err(|_| BtError::InvalidAddress(trimmed.to_string()))?;
        }
        Ok(Self(bytes))
    }
}

impl Serialize for BdAddr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for BdAddr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        BdAddr::from_str(&s).map_err(serde::de::Error::custom)
    }
}

/// 128-bit BR/EDR Link Key exchanged during Secure Simple Pairing (SSP).
///
/// `Debug` output is redacted so raw link-key material is never written into logs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LinkKey(pub [u8; 16]);

impl LinkKey {
    /// Construct from raw 16 bytes.
    pub const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Borrow the 16-byte key slice.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Format as uppercase 32-character hex string.
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(32);
        for b in self.0 {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02X}");
        }
        out
    }

    /// Parse from a 32-character hex string.
    pub fn from_hex(hex: &str) -> BtResult<Self> {
        let s = hex.trim();
        if s.len() != 32 {
            return Err(BtError::Keystore(format!(
                "invalid link key hex length: expected 32, got {}",
                s.len()
            )));
        }
        if !s.is_ascii() {
            return Err(BtError::Keystore("invalid hex byte in link key".into()));
        }
        let mut out = [0u8; 16];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
                .map_err(|_| BtError::Keystore("invalid hex byte in link key".into()))?;
        }
        Ok(Self(out))
    }
}

impl fmt::Debug for LinkKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "LinkKey({:02X}{:02X}..REDACTED..{:02X}{:02X})",
            self.0[0], self.0[1], self.0[14], self.0[15]
        )
    }
}

impl Serialize for LinkKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for LinkKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        LinkKey::from_hex(&s).map_err(serde::de::Error::custom)
    }
}
