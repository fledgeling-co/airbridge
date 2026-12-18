//! Minimal SDP Server (`PSM 0x0001`) serving the 3 static records AirPods query:
//! - A2DP Audio Source (`0x110A`)
//! - AVRCP Controller (`0x110E`)
//! - AVRCP Target (`0x110C`)

use crate::error::{BtError, BtResult};
use crate::l2cap::L2capChannel;
use std::collections::BTreeMap;
use tracing::trace;

/// SDP PDU identifiers (Bluetooth Core Spec Vol 3 Part B §4.2).
pub mod pdu_id {
    pub const ERROR_RESPONSE: u8 = 0x01;
    pub const SERVICE_SEARCH_REQUEST: u8 = 0x02;
    pub const SERVICE_SEARCH_RESPONSE: u8 = 0x03;
    pub const SERVICE_ATTRIBUTE_REQUEST: u8 = 0x04;
    pub const SERVICE_ATTRIBUTE_RESPONSE: u8 = 0x05;
    pub const SERVICE_SEARCH_ATTRIBUTE_REQUEST: u8 = 0x06;
    pub const SERVICE_SEARCH_ATTRIBUTE_RESPONSE: u8 = 0x07;
}

/// Standard 16-bit Bluetooth Service Class / Protocol UUIDs used in SDP records.
pub mod uuids {
    pub const L2CAP: u16 = 0x0100;
    pub const AVCTP: u16 = 0x0017;
    pub const AVDTP: u16 = 0x0019;
    pub const PUBLIC_BROWSE_ROOT: u16 = 0x1002;
    /// A2DP Audio Source (`0x110A`).
    pub const AUDIO_SOURCE: u16 = 0x110A;
    /// A2DP Profile (`0x110D`).
    pub const ADVANCED_AUDIO_DISTRIBUTION: u16 = 0x110D;
    /// AVRCP Target (`0x110C`).
    pub const AV_REMOTE_CONTROL_TARGET: u16 = 0x110C;
    /// AVRCP Remote Control (`0x110E`).
    pub const AV_REMOTE_CONTROL: u16 = 0x110E;
    /// AVRCP Controller (`0x110F`).
    pub const AV_REMOTE_CONTROL_CONTROLLER: u16 = 0x110F;
}

/// Standard SDP Attribute IDs.
pub mod attrs {
    pub const SERVICE_RECORD_HANDLE: u16 = 0x0000;
    pub const SERVICE_CLASS_ID_LIST: u16 = 0x0001;
    pub const PROTOCOL_DESCRIPTOR_LIST: u16 = 0x0004;
    pub const BROWSE_GROUP_LIST: u16 = 0x0005;
    pub const BLUETOOTH_PROFILE_DESCRIPTOR_LIST: u16 = 0x0009;
    pub const SUPPORTED_FEATURES: u16 = 0x0311;
}

/// Static Service Record Handles for the 3 GamePods SDP records.
pub const HANDLE_A2DP_SOURCE: u32 = 0x0001_0001;
pub const HANDLE_AVRCP_CONTROLLER: u32 = 0x0001_0002;
pub const HANDLE_AVRCP_TARGET: u32 = 0x0001_0003;

/// Maximum nested Sequence/Alternative recursion depth allowed when decoding SDP Data Elements.
pub const MAX_SDP_DEPTH: usize = 16;

/// SDP Data Element (`Bluetooth Core Spec Vol 3 Part B §3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataElement {
    Nil,
    Uint8(u8),
    Uint16(u16),
    Uint32(u32),
    Uuid16(u16),
    Uuid32(u32),
    Uuid128([u8; 16]),
    Text(String),
    Bool(bool),
    Sequence(Vec<DataElement>),
    Alternative(Vec<DataElement>),
}

impl DataElement {
    /// Bluetooth Base UUID suffix (`0000xxxx-0000-1000-8000-00805F9B34FB`).
    const BT_BASE_SUFFIX: [u8; 12] = [
        0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB,
    ];

    /// Convert any UUID variant into its canonical 128-bit representation for matching.
    pub fn as_uuid128(&self) -> Option<[u8; 16]> {
        match *self {
            Self::Uuid16(u) => Some(uuid16_to_128(u)),
            Self::Uuid32(u) => {
                let mut out = [0u8; 16];
                out[0..4].copy_from_slice(&u.to_be_bytes());
                out[4..16].copy_from_slice(&Self::BT_BASE_SUFFIX);
                Some(out)
            }
            Self::Uuid128(u) => Some(u),
            _ => None,
        }
    }

    /// Encode this Data Element into big-endian SDP wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    /// Append this Data Element's SDP wire encoding into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Nil => out.push(0x00),
            Self::Uint8(v) => {
                out.push(0x08);
                out.push(*v);
            }
            Self::Uint16(v) => {
                out.push(0x09);
                out.extend_from_slice(&v.to_be_bytes());
            }
            Self::Uint32(v) => {
                out.push(0x0A);
                out.extend_from_slice(&v.to_be_bytes());
            }
            Self::Uuid16(u) => {
                out.push(0x19);
                out.extend_from_slice(&u.to_be_bytes());
            }
            Self::Uuid32(u) => {
                out.push(0x1A);
                out.extend_from_slice(&u.to_be_bytes());
            }
            Self::Uuid128(u) => {
                out.push(0x1C);
                out.extend_from_slice(u);
            }
            Self::Text(s) => {
                let bytes = s.as_bytes();
                if bytes.len() <= u8::MAX as usize {
                    out.push(0x25);
                    out.push(bytes.len() as u8);
                } else {
                    out.push(0x26);
                    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                }
                out.extend_from_slice(bytes);
            }
            Self::Bool(b) => {
                out.push(0x28);
                out.push(u8::from(*b));
            }
            Self::Sequence(items) => {
                let mut inner = Vec::new();
                for item in items {
                    item.encode_into(&mut inner);
                }
                if inner.len() <= u8::MAX as usize {
                    out.push(0x35);
                    out.push(inner.len() as u8);
                } else {
                    out.push(0x36);
                    out.extend_from_slice(&(inner.len() as u16).to_be_bytes());
                }
                out.extend_from_slice(&inner);
            }
            Self::Alternative(items) => {
                let mut inner = Vec::new();
                for item in items {
                    item.encode_into(&mut inner);
                }
                if inner.len() <= u8::MAX as usize {
                    out.push(0x3D);
                    out.push(inner.len() as u8);
                } else {
                    out.push(0x3E);
                    out.extend_from_slice(&(inner.len() as u16).to_be_bytes());
                }
                out.extend_from_slice(&inner);
            }
        }
    }

    /// Decode a single SDP Data Element from `raw`, returning `(element, bytes_consumed)`.
    pub fn decode(raw: &[u8]) -> BtResult<(Self, usize)> {
        Self::decode_with_depth(raw, 0)
    }

    fn decode_with_depth(raw: &[u8], depth: usize) -> BtResult<(Self, usize)> {
        if depth > MAX_SDP_DEPTH {
            return Err(BtError::Protocol(format!(
                "SDP data element nesting depth exceeds maximum ({MAX_SDP_DEPTH})"
            )));
        }
        if raw.is_empty() {
            return Err(BtError::Protocol("empty SDP data element".into()));
        }
        let header = raw[0];
        let elem_type = header >> 3;
        let size_idx = header & 0x07;

        let (payload_start, payload_len) = if elem_type == 0 {
            (1usize, 0usize)
        } else {
            match size_idx {
                0 => (1, 1),
                1 => (1, 2),
                2 => (1, 4),
                3 => (1, 8),
                4 => (1, 16),
                5 => {
                    if raw.len() < 2 {
                        return Err(BtError::Protocol("truncated SDP 1-byte length".into()));
                    }
                    (2, raw[1] as usize)
                }
                6 => {
                    if raw.len() < 3 {
                        return Err(BtError::Protocol("truncated SDP 2-byte length".into()));
                    }
                    (3, u16::from_be_bytes([raw[1], raw[2]]) as usize)
                }
                7 => {
                    if raw.len() < 5 {
                        return Err(BtError::Protocol("truncated SDP 4-byte length".into()));
                    }
                    (
                        5,
                        u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize,
                    )
                }
                _ => unreachable!(),
            }
        };

        let end = payload_start
            .checked_add(payload_len)
            .ok_or_else(|| BtError::Protocol("SDP data element length overflow".into()))?;
        if end > raw.len() {
            return Err(BtError::Protocol(format!(
                "truncated SDP data element: need {end} bytes, got {}",
                raw.len()
            )));
        }
        let payload = &raw[payload_start..end];

        let elem = match elem_type {
            0 => Self::Nil,
            1 => match payload.len() {
                1 => Self::Uint8(payload[0]),
                2 => Self::Uint16(u16::from_be_bytes([payload[0], payload[1]])),
                4 => Self::Uint32(u32::from_be_bytes([
                    payload[0], payload[1], payload[2], payload[3],
                ])),
                n => return Err(BtError::Protocol(format!("unsupported SDP uint size {n}"))),
            },
            3 => match payload.len() {
                2 => Self::Uuid16(u16::from_be_bytes([payload[0], payload[1]])),
                4 => Self::Uuid32(u32::from_be_bytes([
                    payload[0], payload[1], payload[2], payload[3],
                ])),
                16 => {
                    let mut u = [0u8; 16];
                    u.copy_from_slice(payload);
                    Self::Uuid128(u)
                }
                n => return Err(BtError::Protocol(format!("invalid SDP UUID size {n}"))),
            },
            4 => Self::Text(String::from_utf8_lossy(payload).into_owned()),
            5 if payload.len() == 1 => Self::Bool(payload[0] != 0),
            6 | 7 => {
                let mut items = Vec::new();
                let mut pos = 0usize;
                while pos < payload.len() {
                    let (item, consumed) = Self::decode_with_depth(&payload[pos..], depth + 1)?;
                    items.push(item);
                    pos += consumed;
                }
                if elem_type == 6 {
                    Self::Sequence(items)
                } else {
                    Self::Alternative(items)
                }
            }
            other => {
                return Err(BtError::Protocol(format!(
                    "unsupported SDP element type {other}"
                )))
            }
        };

        Ok((elem, end))
    }

    fn collect_uuids(&self, out: &mut Vec<[u8; 16]>) {
        if let Some(u) = self.as_uuid128() {
            out.push(u);
        } else if let Self::Sequence(items) | Self::Alternative(items) = self {
            for item in items {
                item.collect_uuids(out);
            }
        }
    }
}

/// Expand a 16-bit Bluetooth SIG UUID into its canonical 128-bit UUID.
pub fn uuid16_to_128(uuid16: u16) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[2..4].copy_from_slice(&uuid16.to_be_bytes());
    out[4..16].copy_from_slice(&DataElement::BT_BASE_SUFFIX);
    out
}

/// Static SDP service record consisting of sorted attribute ID -> DataElement entries.
#[derive(Debug, Clone)]
pub struct ServiceRecord {
    pub handle: u32,
    pub attributes: BTreeMap<u16, DataElement>,
}

impl ServiceRecord {
    /// Returns `true` if every UUID in `pattern` appears anywhere in this record's attributes.
    pub fn matches_uuids(&self, pattern: &[[u8; 16]]) -> bool {
        if pattern.is_empty() {
            return false;
        }
        let mut present = Vec::new();
        for val in self.attributes.values() {
            val.collect_uuids(&mut present);
        }
        pattern.iter().all(|wanted| present.contains(wanted))
    }

    /// Encode attributes matching any `(start..=end)` range in `ranges` as an SDP attribute list sequence.
    pub fn encode_matching_attributes(&self, ranges: &[(u16, u16)]) -> DataElement {
        let mut items = Vec::new();
        for (&attr_id, val) in &self.attributes {
            if ranges
                .iter()
                .any(|&(lo, hi)| attr_id >= lo && attr_id <= hi)
            {
                items.push(DataElement::Uint16(attr_id));
                items.push(val.clone());
            }
        }
        DataElement::Sequence(items)
    }
}

/// Minimal SDP server preloaded with the 3 static records queried by AirPods:
/// A2DP Audio Source (`0x110A`), AVRCP Controller (`0x110E`), and AVRCP Target (`0x110C`).
#[derive(Debug, Clone)]
pub struct SdpServer {
    records: Vec<ServiceRecord>,
}

impl Default for SdpServer {
    fn default() -> Self {
        Self::new()
    }
}

impl SdpServer {
    /// Create an SDP server populated with the 3 standard AirPods host records.
    pub fn new() -> Self {
        Self {
            records: vec![
                build_a2dp_source_record(),
                build_avrcp_controller_record(),
                build_avrcp_target_record(),
            ],
        }
    }

    /// Inspect the registered SDP service records.
    pub fn records(&self) -> &[ServiceRecord] {
        &self.records
    }

    /// Process a single raw SDP request PDU and return the encoded SDP response PDU.
    pub fn handle_pdu(&self, pdu: &[u8]) -> Vec<u8> {
        self.handle_pdu_with_mtu(pdu, usize::MAX)
    }

    /// Process a single raw SDP request PDU, capping the encoded response PDU length to `max_pdu_len`
    /// (typically the peer's negotiated L2CAP `remote_mtu`).
    pub fn handle_pdu_with_mtu(&self, pdu: &[u8], max_pdu_len: usize) -> Vec<u8> {
        if pdu.len() < 5 {
            return encode_error_response(0, 0x0004); // Invalid PDU Size
        }
        let id = pdu[0];
        let tx_id = u16::from_be_bytes([pdu[1], pdu[2]]);
        let param_len = u16::from_be_bytes([pdu[3], pdu[4]]) as usize;
        if pdu.len() < 5 + param_len {
            return encode_error_response(tx_id, 0x0004);
        }
        let params = &pdu[5..5 + param_len];

        match id {
            pdu_id::SERVICE_SEARCH_REQUEST => {
                self.handle_service_search(tx_id, params, max_pdu_len)
            }
            pdu_id::SERVICE_ATTRIBUTE_REQUEST => {
                self.handle_service_attribute(tx_id, params, max_pdu_len)
            }
            pdu_id::SERVICE_SEARCH_ATTRIBUTE_REQUEST => {
                self.handle_service_search_attribute(tx_id, params, max_pdu_len)
            }
            _ => encode_error_response(tx_id, 0x0003), // Invalid request syntax
        }
    }

    /// Serve an open L2CAP SDP channel (`PSM 0x0001`) until the peer disconnects or idles past 30 s.
    pub async fn serve_channel(&self, channel: L2capChannel) {
        const SDP_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
        let remote_mtu = usize::from(channel.remote_mtu()).max(48);
        loop {
            let Ok(Some(req)) = tokio::time::timeout(SDP_IDLE_TIMEOUT, channel.recv()).await else {
                break;
            };
            let rsp = self.handle_pdu_with_mtu(&req, remote_mtu);
            trace!(
                req_len = req.len(),
                rsp_len = rsp.len(),
                remote_mtu,
                "SDP response transmitted"
            );
            if channel.send(&rsp).await.is_err() {
                break;
            }
        }
        let _ = channel.close().await;
    }

    fn handle_service_search(&self, tx_id: u16, params: &[u8], max_pdu_len: usize) -> Vec<u8> {
        let Ok((pattern_elem, consumed)) = DataElement::decode(params) else {
            return encode_error_response(tx_id, 0x0003);
        };
        let rest = &params[consumed..];
        if rest.len() < 3 {
            return encode_error_response(tx_id, 0x0004);
        }
        let max_count = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        let cont_len = rest[2] as usize;
        if rest.len() < 3 + cont_len {
            return encode_error_response(tx_id, 0x0005); // Invalid Continuation State
        }
        let offset = if cont_len == 2 {
            u16::from_be_bytes([rest[3], rest[4]]) as usize
        } else if cont_len == 0 {
            0
        } else {
            return encode_error_response(tx_id, 0x0005);
        };

        let pattern = extract_uuid_pattern(&pattern_elem);
        let handles: Vec<u32> = self
            .records
            .iter()
            .filter(|r| r.matches_uuids(&pattern))
            .map(|r| r.handle)
            .collect();

        let total = handles.len();
        let mtu_handle_cap = (max_pdu_len.saturating_sub(12) / 4).max(1);
        let page_limit = max_count.max(1).min(mtu_handle_cap);
        let slice_end = (offset + page_limit).min(total);
        let page = if offset < total {
            &handles[offset..slice_end]
        } else {
            &[]
        };

        let mut payload = Vec::new();
        payload.extend_from_slice(&(total as u16).to_be_bytes());
        payload.extend_from_slice(&(page.len() as u16).to_be_bytes());
        for &h in page {
            payload.extend_from_slice(&h.to_be_bytes());
        }
        if slice_end < total {
            payload.push(2);
            payload.extend_from_slice(&(slice_end as u16).to_be_bytes());
        } else {
            payload.push(0);
        }

        wrap_sdp_pdu(pdu_id::SERVICE_SEARCH_RESPONSE, tx_id, &payload)
    }

    fn handle_service_attribute(&self, tx_id: u16, params: &[u8], max_pdu_len: usize) -> Vec<u8> {
        if params.len() < 6 {
            return encode_error_response(tx_id, 0x0004);
        }
        let handle = u32::from_be_bytes([params[0], params[1], params[2], params[3]]);
        let max_bytes = u16::from_be_bytes([params[4], params[5]]) as usize;
        let Ok((ranges_elem, consumed)) = DataElement::decode(&params[6..]) else {
            return encode_error_response(tx_id, 0x0003);
        };
        let rest = &params[6 + consumed..];
        let Ok(offset) = parse_continuation_offset(rest) else {
            return encode_error_response(tx_id, 0x0005);
        };

        let Some(record) = self.records.iter().find(|r| r.handle == handle) else {
            return encode_error_response(tx_id, 0x0002); // Invalid Service Record Handle
        };

        let ranges = extract_attr_ranges(&ranges_elem);
        let full = record.encode_matching_attributes(&ranges).encode();
        encode_paginated_attr_response(
            pdu_id::SERVICE_ATTRIBUTE_RESPONSE,
            tx_id,
            &full,
            offset,
            max_bytes,
            max_pdu_len,
        )
    }

    fn handle_service_search_attribute(
        &self,
        tx_id: u16,
        params: &[u8],
        max_pdu_len: usize,
    ) -> Vec<u8> {
        let Ok((pattern_elem, consumed1)) = DataElement::decode(params) else {
            return encode_error_response(tx_id, 0x0003);
        };
        let rest1 = &params[consumed1..];
        if rest1.len() < 2 {
            return encode_error_response(tx_id, 0x0004);
        }
        let max_bytes = u16::from_be_bytes([rest1[0], rest1[1]]) as usize;
        let Ok((ranges_elem, consumed2)) = DataElement::decode(&rest1[2..]) else {
            return encode_error_response(tx_id, 0x0003);
        };
        let rest2 = &rest1[2 + consumed2..];
        let Ok(offset) = parse_continuation_offset(rest2) else {
            return encode_error_response(tx_id, 0x0005);
        };

        let pattern = extract_uuid_pattern(&pattern_elem);
        let ranges = extract_attr_ranges(&ranges_elem);

        let mut matched_lists = Vec::new();
        for rec in self.records.iter().filter(|r| r.matches_uuids(&pattern)) {
            let list = rec.encode_matching_attributes(&ranges);
            if let DataElement::Sequence(ref items) = list {
                if !items.is_empty() {
                    matched_lists.push(list);
                }
            }
        }

        let full = DataElement::Sequence(matched_lists).encode();
        encode_paginated_attr_response(
            pdu_id::SERVICE_SEARCH_ATTRIBUTE_RESPONSE,
            tx_id,
            &full,
            offset,
            max_bytes,
            max_pdu_len,
        )
    }
}

fn build_a2dp_source_record() -> ServiceRecord {
    let mut attributes = BTreeMap::new();
    attributes.insert(
        attrs::SERVICE_RECORD_HANDLE,
        DataElement::Uint32(HANDLE_A2DP_SOURCE),
    );
    attributes.insert(
        attrs::SERVICE_CLASS_ID_LIST,
        DataElement::Sequence(vec![DataElement::Uuid16(uuids::AUDIO_SOURCE)]),
    );
    attributes.insert(
        attrs::PROTOCOL_DESCRIPTOR_LIST,
        DataElement::Sequence(vec![
            DataElement::Sequence(vec![
                DataElement::Uuid16(uuids::L2CAP),
                DataElement::Uint16(0x0019), // AVDTP PSM
            ]),
            DataElement::Sequence(vec![
                DataElement::Uuid16(uuids::AVDTP),
                DataElement::Uint16(0x0103), // AVDTP v1.3 (supports Delay Reporting)
            ]),
        ]),
    );
    attributes.insert(
        attrs::BROWSE_GROUP_LIST,
        DataElement::Sequence(vec![DataElement::Uuid16(uuids::PUBLIC_BROWSE_ROOT)]),
    );
    attributes.insert(
        attrs::BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
        DataElement::Sequence(vec![DataElement::Sequence(vec![
            DataElement::Uuid16(uuids::ADVANCED_AUDIO_DISTRIBUTION),
            DataElement::Uint16(0x0103), // A2DP v1.3
        ])]),
    );
    attributes.insert(attrs::SUPPORTED_FEATURES, DataElement::Uint16(0x0001)); // Player
    ServiceRecord {
        handle: HANDLE_A2DP_SOURCE,
        attributes,
    }
}

fn build_avrcp_controller_record() -> ServiceRecord {
    let mut attributes = BTreeMap::new();
    attributes.insert(
        attrs::SERVICE_RECORD_HANDLE,
        DataElement::Uint32(HANDLE_AVRCP_CONTROLLER),
    );
    attributes.insert(
        attrs::SERVICE_CLASS_ID_LIST,
        DataElement::Sequence(vec![
            DataElement::Uuid16(uuids::AV_REMOTE_CONTROL),
            DataElement::Uuid16(uuids::AV_REMOTE_CONTROL_CONTROLLER),
        ]),
    );
    attributes.insert(
        attrs::PROTOCOL_DESCRIPTOR_LIST,
        DataElement::Sequence(vec![
            DataElement::Sequence(vec![
                DataElement::Uuid16(uuids::L2CAP),
                DataElement::Uint16(0x0017), // AVCTP PSM
            ]),
            DataElement::Sequence(vec![
                DataElement::Uuid16(uuids::AVCTP),
                DataElement::Uint16(0x0104), // AVCTP v1.4
            ]),
        ]),
    );
    attributes.insert(
        attrs::BROWSE_GROUP_LIST,
        DataElement::Sequence(vec![DataElement::Uuid16(uuids::PUBLIC_BROWSE_ROOT)]),
    );
    attributes.insert(
        attrs::BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
        DataElement::Sequence(vec![DataElement::Sequence(vec![
            DataElement::Uuid16(uuids::AV_REMOTE_CONTROL),
            DataElement::Uint16(0x0106), // AVRCP v1.6
        ])]),
    );
    attributes.insert(attrs::SUPPORTED_FEATURES, DataElement::Uint16(0x0001)); // Category 1
    ServiceRecord {
        handle: HANDLE_AVRCP_CONTROLLER,
        attributes,
    }
}

fn build_avrcp_target_record() -> ServiceRecord {
    let mut attributes = BTreeMap::new();
    attributes.insert(
        attrs::SERVICE_RECORD_HANDLE,
        DataElement::Uint32(HANDLE_AVRCP_TARGET),
    );
    attributes.insert(
        attrs::SERVICE_CLASS_ID_LIST,
        DataElement::Sequence(vec![DataElement::Uuid16(uuids::AV_REMOTE_CONTROL_TARGET)]),
    );
    attributes.insert(
        attrs::PROTOCOL_DESCRIPTOR_LIST,
        DataElement::Sequence(vec![
            DataElement::Sequence(vec![
                DataElement::Uuid16(uuids::L2CAP),
                DataElement::Uint16(0x0017), // AVCTP PSM
            ]),
            DataElement::Sequence(vec![
                DataElement::Uuid16(uuids::AVCTP),
                DataElement::Uint16(0x0104), // AVCTP v1.4
            ]),
        ]),
    );
    attributes.insert(
        attrs::BROWSE_GROUP_LIST,
        DataElement::Sequence(vec![DataElement::Uuid16(uuids::PUBLIC_BROWSE_ROOT)]),
    );
    attributes.insert(
        attrs::BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
        DataElement::Sequence(vec![DataElement::Sequence(vec![
            DataElement::Uuid16(uuids::AV_REMOTE_CONTROL),
            DataElement::Uint16(0x0106), // AVRCP v1.6
        ])]),
    );
    // Category 2 (Monitor/Amplifier — Absolute Volume support)
    attributes.insert(attrs::SUPPORTED_FEATURES, DataElement::Uint16(0x0002));
    ServiceRecord {
        handle: HANDLE_AVRCP_TARGET,
        attributes,
    }
}

fn extract_uuid_pattern(elem: &DataElement) -> Vec<[u8; 16]> {
    let mut uuids = Vec::new();
    if let DataElement::Sequence(items) = elem {
        for item in items {
            if let Some(u) = item.as_uuid128() {
                uuids.push(u);
            }
        }
    } else if let Some(u) = elem.as_uuid128() {
        uuids.push(u);
    }
    uuids
}

fn extract_attr_ranges(elem: &DataElement) -> Vec<(u16, u16)> {
    let mut ranges = Vec::new();
    if let DataElement::Sequence(items) = elem {
        for item in items {
            match *item {
                DataElement::Uint16(id) => ranges.push((id, id)),
                DataElement::Uint32(range) => {
                    let lo = (range >> 16) as u16;
                    let hi = (range & 0xFFFF) as u16;
                    ranges.push((lo, hi));
                }
                _ => {}
            }
        }
    }
    ranges
}

fn parse_continuation_offset(rest: &[u8]) -> Result<usize, ()> {
    if rest.is_empty() {
        return Err(());
    }
    let cont_len = rest[0] as usize;
    if rest.len() < 1 + cont_len {
        return Err(());
    }
    match cont_len {
        0 => Ok(0),
        2 => Ok(u16::from_be_bytes([rest[1], rest[2]]) as usize),
        _ => Err(()),
    }
}

fn encode_paginated_attr_response(
    pdu_code: u8,
    tx_id: u16,
    full: &[u8],
    offset: usize,
    max_bytes: usize,
    max_pdu_len: usize,
) -> Vec<u8> {
    if max_bytes < 7 {
        return encode_error_response(tx_id, 0x0003); // Invalid request syntax
    }
    if offset > full.len() {
        return encode_error_response(tx_id, 0x0005);
    }
    // SDP PDU header (5 B) + AttributeListsByteCount (2 B) + up to 3 B continuation state = 10 B.
    let mtu_budget = max_pdu_len.saturating_sub(10).max(7);
    let limit = max_bytes.min(mtu_budget);
    let end = (offset + limit).min(full.len());
    let chunk = &full[offset..end];

    let mut payload = Vec::with_capacity(2 + chunk.len() + 3);
    payload.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
    payload.extend_from_slice(chunk);
    if end < full.len() {
        payload.push(2);
        payload.extend_from_slice(&(end as u16).to_be_bytes());
    } else {
        payload.push(0);
    }
    wrap_sdp_pdu(pdu_code, tx_id, &payload)
}

fn encode_error_response(tx_id: u16, error_code: u16) -> Vec<u8> {
    wrap_sdp_pdu(pdu_id::ERROR_RESPONSE, tx_id, &error_code.to_be_bytes())
}

fn wrap_sdp_pdu(pdu_code: u8, tx_id: u16, params: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + params.len());
    out.push(pdu_code);
    out.extend_from_slice(&tx_id.to_be_bytes());
    out.extend_from_slice(&(params.len() as u16).to_be_bytes());
    out.extend_from_slice(params);
    out
}
