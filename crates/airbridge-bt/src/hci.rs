//! Bluetooth HCI packet codec, async command/event dispatcher, SSP Just Works,
//! incoming connection adoption, and strict idle-only BLE passive scan gating.

use crate::error::{BtError, BtResult};
use crate::keystore::KeyStore;
use crate::link_monitor::LinkMonitor;
use crate::transport::{
    HciAclPacket, HciCommand, HciEvent, HciRxPacket, HciTransport, PacketBoundaryFlag,
};
use crate::types::{BdAddr, LinkKey};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, oneshot, watch, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

/// Default timeout for waiting on HCI `CommandComplete` / `CommandStatus`.
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

/// Default timeout for waiting on a controller HCI ACL TX buffer credit when ACL flow control
/// is enabled. Bound prevents indefinite audio hangs if a controller stops returning
/// `Number_Of_Completed_Packets` (e.g. wedged baseband queue).
pub const DEFAULT_ACL_CREDIT_TIMEOUT: Duration = Duration::from_millis(1_500);

/// Standard General/Unlimited Inquiry Access Code (GIAC LAP `0x9E8B33`).
pub const GIAC_LAP: [u8; 3] = [0x33, 0x8B, 0x9E];

/// Passive BLE scan interval: 100 ms (`160 * 0.625 ms = 100.0 ms`).
pub const BLE_SCAN_INTERVAL_100MS: u16 = 0x00A0;
/// Passive BLE scan window: 30 ms (`48 * 0.625 ms = 30.0 ms`).
pub const BLE_SCAN_WINDOW_30MS: u16 = 0x0030;

/// Bluetooth HCI command opcodes (`(OGF << 10) | OCF`).
pub mod opcodes {
    // Link Control (OGF 0x01)
    pub const INQUIRY: u16 = 0x0401;
    pub const INQUIRY_CANCEL: u16 = 0x0402;
    pub const CREATE_CONNECTION: u16 = 0x0405;
    pub const DISCONNECT: u16 = 0x0406;
    pub const CREATE_CONNECTION_CANCEL: u16 = 0x0408;
    pub const ACCEPT_CONNECTION_REQUEST: u16 = 0x0409;
    pub const REJECT_CONNECTION_REQUEST: u16 = 0x040A;
    pub const LINK_KEY_REQUEST_REPLY: u16 = 0x040B;
    pub const LINK_KEY_REQUEST_NEGATIVE_REPLY: u16 = 0x040C;
    pub const AUTHENTICATION_REQUESTED: u16 = 0x0411;
    pub const SET_CONNECTION_ENCRYPTION: u16 = 0x0413;
    pub const REMOTE_NAME_REQUEST: u16 = 0x0419;
    pub const REMOTE_NAME_REQUEST_CANCEL: u16 = 0x041A;
    pub const IO_CAPABILITY_REQUEST_REPLY: u16 = 0x042B;
    pub const USER_CONFIRMATION_REQUEST_REPLY: u16 = 0x042C;
    pub const USER_CONFIRMATION_REQUEST_NEGATIVE_REPLY: u16 = 0x042D;
    pub const IO_CAPABILITY_REQUEST_NEGATIVE_REPLY: u16 = 0x0434;

    // Link Policy (OGF 0x02)
    pub const SNIFF_MODE: u16 = 0x0803;
    pub const EXIT_SNIFF_MODE: u16 = 0x0804;
    pub const ROLE_DISCOVERY: u16 = 0x0809;
    pub const WRITE_LINK_POLICY_SETTINGS: u16 = 0x080D;
    pub const WRITE_DEFAULT_LINK_POLICY_SETTINGS: u16 = 0x080F;

    // Controller & Baseband (OGF 0x03)
    pub const SET_EVENT_MASK: u16 = 0x0C01;
    pub const RESET: u16 = 0x0C03;
    pub const WRITE_LOCAL_NAME: u16 = 0x0C13;
    pub const WRITE_PAGE_TIMEOUT: u16 = 0x0C18;
    pub const WRITE_SCAN_ENABLE: u16 = 0x0C1A;
    pub const WRITE_CLASS_OF_DEVICE: u16 = 0x0C24;
    pub const WRITE_AUTOMATIC_FLUSH_TIMEOUT: u16 = 0x0C28;
    pub const WRITE_INQUIRY_MODE: u16 = 0x0C45;
    pub const WRITE_SIMPLE_PAIRING_MODE: u16 = 0x0C56;
    pub const WRITE_LE_HOST_SUPPORT: u16 = 0x0C6D;
    pub const WRITE_SECURE_CONNECTIONS_HOST_SUPPORT: u16 = 0x0C7A;
    pub const SET_MIN_ENCRYPTION_KEY_SIZE: u16 = 0x0C84;

    // Informational Parameters (OGF 0x04)
    pub const READ_LOCAL_VERSION_INFO: u16 = 0x1001;
    pub const READ_LOCAL_SUPPORTED_FEATURES: u16 = 0x1003;
    pub const READ_BUFFER_SIZE: u16 = 0x1005;
    pub const READ_BD_ADDR: u16 = 0x1009;

    // Status Parameters (OGF 0x05)
    pub const READ_LINK_QUALITY: u16 = 0x1403;
    pub const READ_RSSI: u16 = 0x1405;
    pub const READ_AFH_CHANNEL_MAP: u16 = 0x1406;
    pub const READ_ENCRYPTION_KEY_SIZE: u16 = 0x1408;

    // LE Controller (OGF 0x08)
    pub const LE_SET_EVENT_MASK: u16 = 0x2001;
    pub const LE_SET_SCAN_PARAMETERS: u16 = 0x200B;
    pub const LE_SET_SCAN_ENABLE: u16 = 0x200C;
    pub const LE_SET_EXTENDED_SCAN_PARAMETERS: u16 = 0x2041;
    pub const LE_SET_EXTENDED_SCAN_ENABLE: u16 = 0x2042;
}

/// Bluetooth HCI event codes.
pub mod events {
    pub const INQUIRY_COMPLETE: u8 = 0x01;
    pub const INQUIRY_RESULT: u8 = 0x02;
    pub const CONNECTION_COMPLETE: u8 = 0x03;
    pub const CONNECTION_REQUEST: u8 = 0x04;
    pub const DISCONNECTION_COMPLETE: u8 = 0x05;
    pub const AUTHENTICATION_COMPLETE: u8 = 0x06;
    pub const REMOTE_NAME_REQUEST_COMPLETE: u8 = 0x07;
    pub const ENCRYPTION_CHANGE: u8 = 0x08;
    pub const COMMAND_COMPLETE: u8 = 0x0E;
    pub const COMMAND_STATUS: u8 = 0x0F;
    pub const HARDWARE_ERROR: u8 = 0x10;
    pub const FLUSH_OCCURRED: u8 = 0x11;
    pub const ROLE_CHANGE: u8 = 0x12;
    pub const NUMBER_OF_COMPLETED_PACKETS: u8 = 0x13;
    pub const MODE_CHANGE: u8 = 0x14;
    pub const LINK_KEY_REQUEST: u8 = 0x17;
    pub const LINK_KEY_NOTIFICATION: u8 = 0x18;
    pub const DATA_BUFFER_OVERFLOW: u8 = 0x1A;
    pub const MAX_SLOTS_CHANGE: u8 = 0x1B;
    pub const INQUIRY_RESULT_WITH_RSSI: u8 = 0x22;
    pub const EXTENDED_INQUIRY_RESULT: u8 = 0x2F;
    pub const ENCRYPTION_KEY_REFRESH_COMPLETE: u8 = 0x30;
    pub const IO_CAPABILITY_REQUEST: u8 = 0x31;
    pub const IO_CAPABILITY_RESPONSE: u8 = 0x32;
    pub const USER_CONFIRMATION_REQUEST: u8 = 0x33;
    pub const SIMPLE_PAIRING_COMPLETE: u8 = 0x36;
    pub const LE_META: u8 = 0x3E;

    pub const LE_SUBEVENT_ADV_REPORT: u8 = 0x02;
    pub const LE_SUBEVENT_EXT_ADV_REPORT: u8 = 0x0D;
}

/// Scan enable modes for `HCI_Write_Scan_Enable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ScanEnable {
    /// Neither Inquiry Scan nor Page Scan enabled.
    None = 0x00,
    /// Discoverable only (Inquiry Scan).
    InquiryOnly = 0x01,
    /// Connectable only (Page Scan — allows AirPods to initiate reconnection!).
    PageOnly = 0x02,
    /// Discoverable and connectable.
    InquiryAndPage = 0x03,
}

/// Link Policy settings bitmask for `HCI_Write_Link_Policy_Settings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkPolicy(pub u16);

impl LinkPolicy {
    /// Disable Sniff/Hold/Park — allow Role Switch only (`0x0001`), keeping ACL actively awake for low-latency audio.
    pub const ACTIVE_AUDIO: Self = Self(0x0001);
    /// Allow Role Switch + Sniff Mode (`0x0005`), enabling low-power Sniff sleep while suspended/unworn.
    pub const SNIFF_SLEEP: Self = Self(0x0005);
    /// Disable all link policy modes (`0x0000`).
    pub const NONE: Self = Self(0x0000);
}

/// Local controller buffer capacity returned by `HCI_Read_Buffer_Size`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControllerBufferSize {
    /// Maximum ACL data packet length (excluding 4-byte HCI ACL header).
    pub acl_data_packet_length: u16,
    /// Maximum SCO packet length.
    pub sco_data_packet_length: u8,
    /// Total number of ACL data packet buffers in the controller.
    pub total_acl_packets: u16,
    /// Total number of SCO packet buffers in the controller.
    pub total_sco_packets: u16,
}

/// Local controller version details returned by `HCI_Read_Local_Version_Information`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalVersionInfo {
    pub hci_version: u8,
    pub hci_subversion: u16,
    pub lmp_version: u8,
    pub manufacturer: u16,
    pub lmp_subversion: u16,
}

/// Active Classic ACL connection info from `ConnectionComplete`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionInfo {
    pub handle: u16,
    pub addr: BdAddr,
    pub link_type: u8,
    pub encryption_enabled: bool,
}

/// Device discovered via Inquiry / Extended Inquiry Result (`0x2F`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InquiryDevice {
    pub addr: BdAddr,
    pub page_scan_rep_mode: u8,
    pub class_of_device: u32,
    pub clock_offset: u16,
    pub rssi: Option<i8>,
    pub name: Option<String>,
    pub eir_raw: Vec<u8>,
}

/// Single parsed BLE Advertising Report (legacy or extended).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BleAdvReport {
    pub event_type: u16,
    pub address_type: u8,
    pub addr: BdAddr,
    pub rssi: i8,
    pub data: Vec<u8>,
    pub extended: bool,
}

impl BleAdvReport {
    /// Extract all Manufacturer Specific Data AD entries (`type = 0xFF`) as `(company_id, payload)`.
    pub fn manufacturer_data(&self) -> Vec<(u16, Vec<u8>)> {
        parse_manufacturer_data_from_ad(&self.data)
    }
}

/// Policy controlling automatic adoption of incoming BR/EDR `ConnectionRequest` events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncomingAdoptionPolicy {
    /// Reject all unsolicited incoming Classic connections.
    RejectAll,
    /// Accept incoming connections from peers in this allow-list (or currently being paged).
    AllowList(HashSet<BdAddr>),
    /// Accept any incoming BR/EDR ACL connection request.
    AcceptAll,
}

impl Default for IncomingAdoptionPolicy {
    fn default() -> Self {
        Self::AllowList(HashSet::new())
    }
}

/// Current Bluetooth Classic RF activity state used to enforce strict idle-only BLE scan gating.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassicActivityState {
    /// No active inquiry, paging, ACL connection, or streaming — BLE passive scan is allowed.
    Idle,
    /// BR/EDR inquiry in progress — BLE scan forbidden.
    Inquiring,
    /// Outbound paging or incoming connection adoption in progress — BLE scan forbidden.
    Paging,
    /// Classic ACL connection established — BLE scan forbidden.
    Connected,
    /// Active A2DP media streaming — BLE scan strictly forbidden.
    Streaming,
}

/// Active BLE passive scan mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BleScanMode {
    Stopped,
    Extended,
    Legacy,
}

/// Parsed HCI events broadcast to upper layers and tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedHciEvent {
    InquiryComplete {
        status: u8,
    },
    InquiryDevice(InquiryDevice),
    InquiryDevices(Vec<InquiryDevice>),
    ConnectionComplete {
        status: u8,
        handle: u16,
        addr: BdAddr,
        link_type: u8,
        encryption_enabled: bool,
    },
    ConnectionRequest {
        addr: BdAddr,
        class_of_device: u32,
        link_type: u8,
    },
    DisconnectionComplete {
        status: u8,
        handle: u16,
        reason: u8,
    },
    AuthenticationComplete {
        status: u8,
        handle: u16,
    },
    RemoteNameRequestComplete {
        status: u8,
        addr: BdAddr,
        name: Option<String>,
    },
    EncryptionChange {
        status: u8,
        handle: u16,
        enabled: u8,
    },
    EncryptionKeyRefreshComplete {
        status: u8,
        handle: u16,
    },
    CommandComplete {
        num_hci_cmd_packets: u8,
        opcode: u16,
        return_params: Vec<u8>,
    },
    CommandStatus {
        status: u8,
        num_hci_cmd_packets: u8,
        opcode: u16,
    },
    HardwareError {
        code: u8,
    },
    RoleChange {
        status: u8,
        addr: BdAddr,
        new_role: u8,
    },
    NumberOfCompletedPackets(Vec<(u16, u16)>),
    ModeChange {
        status: u8,
        handle: u16,
        current_mode: u8,
        interval: u16,
    },
    LinkKeyRequest {
        addr: BdAddr,
    },
    LinkKeyNotification {
        addr: BdAddr,
        key: LinkKey,
        key_type: u8,
    },
    IoCapabilityRequest {
        addr: BdAddr,
    },
    IoCapabilityResponse {
        addr: BdAddr,
        io_capability: u8,
        oob_data_present: u8,
        auth_requirements: u8,
    },
    UserConfirmationRequest {
        addr: BdAddr,
        numeric_value: u32,
    },
    SimplePairingComplete {
        status: u8,
        addr: BdAddr,
    },
    BleAdvertisingReports(Vec<BleAdvReport>),
    Unknown(HciEvent),
}

/// Parse an Extended Inquiry Response (EIR) payload to extract Complete (`0x09`) or Shortened (`0x08`) Local Name.
pub fn parse_eir_name(eir: &[u8]) -> Option<String> {
    let mut i = 0usize;
    let mut shortened: Option<String> = None;
    while i < eir.len() {
        let len = eir[i] as usize;
        if len == 0 {
            break;
        }
        if i + 1 + len > eir.len() {
            break;
        }
        let ad_type = eir[i + 1];
        let value = &eir[i + 2..i + 1 + len];
        match ad_type {
            0x09 => {
                return Some(
                    String::from_utf8_lossy(value)
                        .trim_end_matches('\0')
                        .to_owned(),
                );
            }
            0x08 if shortened.is_none() => {
                shortened = Some(
                    String::from_utf8_lossy(value)
                        .trim_end_matches('\0')
                        .to_owned(),
                );
            }
            _ => {}
        }
        i += 1 + len;
    }
    shortened
}

/// Parse Manufacturer Specific Data AD structures (`0xFF`) from BLE advertising or EIR bytes.
pub fn parse_manufacturer_data_from_ad(ad: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < ad.len() {
        let len = ad[i] as usize;
        if len == 0 || i + 1 + len > ad.len() {
            break;
        }
        let ad_type = ad[i + 1];
        let value = &ad[i + 2..i + 1 + len];
        if ad_type == 0xFF && value.len() >= 2 {
            let company_id = u16::from_le_bytes([value[0], value[1]]);
            out.push((company_id, value[2..].to_vec()));
        }
        i += 1 + len;
    }
    out
}

/// Decode a raw [`HciEvent`] into a typed [`ParsedHciEvent`].
pub fn parse_hci_event(ev: &HciEvent) -> ParsedHciEvent {
    let p = ev.params.as_slice();
    match ev.event_code {
        events::INQUIRY_COMPLETE if !p.is_empty() => {
            ParsedHciEvent::InquiryComplete { status: p[0] }
        }
        events::INQUIRY_RESULT if !p.is_empty() => {
            let num = p[0] as usize;
            // Bluetooth Core Spec Vol 4 Part E §7.7.2: parallel column arrays (1 + 14 * N bytes).
            if num >= 1 && p.len() > num * 14 {
                let rep_base = 1 + num * 6;
                let cod_base = 1 + num * 9;
                let clk_base = 1 + num * 12;
                let mut devices = Vec::with_capacity(num);
                for i in 0..num {
                    let addr_off = 1 + i * 6;
                    let cod_off = cod_base + i * 3;
                    let clk_off = clk_base + i * 2;
                    let addr =
                        BdAddr::from_le_slice(&p[addr_off..addr_off + 6]).unwrap_or(BdAddr::ZERO);
                    let page_scan_rep_mode = p[rep_base + i];
                    let cod = u32::from(p[cod_off])
                        | (u32::from(p[cod_off + 1]) << 8)
                        | (u32::from(p[cod_off + 2]) << 16);
                    let clock_offset = u16::from_le_bytes([p[clk_off], p[clk_off + 1]]);
                    devices.push(InquiryDevice {
                        addr,
                        page_scan_rep_mode,
                        class_of_device: cod,
                        clock_offset,
                        rssi: None,
                        name: None,
                        eir_raw: Vec::new(),
                    });
                }
                return ParsedHciEvent::InquiryDevices(devices);
            }
            ParsedHciEvent::Unknown(ev.clone())
        }
        events::INQUIRY_RESULT_WITH_RSSI if !p.is_empty() => {
            let num = p[0] as usize;
            // Bluetooth Core Spec Vol 4 Part E §7.7.33: parallel column arrays (1 + 14 * N bytes).
            if num >= 1 && p.len() > num * 14 {
                let rep_base = 1 + num * 6;
                let cod_base = 1 + num * 8;
                let clk_base = 1 + num * 11;
                let rssi_base = 1 + num * 13;
                let mut devices = Vec::with_capacity(num);
                for i in 0..num {
                    let addr_off = 1 + i * 6;
                    let cod_off = cod_base + i * 3;
                    let clk_off = clk_base + i * 2;
                    let addr =
                        BdAddr::from_le_slice(&p[addr_off..addr_off + 6]).unwrap_or(BdAddr::ZERO);
                    let page_scan_rep_mode = p[rep_base + i];
                    let cod = u32::from(p[cod_off])
                        | (u32::from(p[cod_off + 1]) << 8)
                        | (u32::from(p[cod_off + 2]) << 16);
                    let clock_offset = u16::from_le_bytes([p[clk_off], p[clk_off + 1]]);
                    let rssi = p[rssi_base + i] as i8;
                    devices.push(InquiryDevice {
                        addr,
                        page_scan_rep_mode,
                        class_of_device: cod,
                        clock_offset,
                        rssi: Some(rssi),
                        name: None,
                        eir_raw: Vec::new(),
                    });
                }
                return ParsedHciEvent::InquiryDevices(devices);
            }
            ParsedHciEvent::Unknown(ev.clone())
        }
        events::EXTENDED_INQUIRY_RESULT if p.len() >= 15 => {
            // Byte 0: num_responses (always 1)
            let addr = BdAddr::from_le_slice(&p[1..7]).unwrap_or(BdAddr::ZERO);
            let page_scan_rep_mode = p[7];
            // p[8] reserved
            let cod = (p[9] as u32) | ((p[10] as u32) << 8) | ((p[11] as u32) << 16);
            let clock_offset = u16::from_le_bytes([p[12], p[13]]);
            let rssi = p[14] as i8;
            let eir_raw = p[15..].to_vec();
            let name = parse_eir_name(&eir_raw);
            ParsedHciEvent::InquiryDevice(InquiryDevice {
                addr,
                page_scan_rep_mode,
                class_of_device: cod,
                clock_offset,
                rssi: Some(rssi),
                name,
                eir_raw,
            })
        }
        events::CONNECTION_COMPLETE if p.len() >= 11 => ParsedHciEvent::ConnectionComplete {
            status: p[0],
            handle: u16::from_le_bytes([p[1], p[2]]) & 0x0FFF,
            addr: BdAddr::from_le_slice(&p[3..9]).unwrap_or(BdAddr::ZERO),
            link_type: p[9],
            encryption_enabled: p[10] != 0,
        },
        events::CONNECTION_REQUEST if p.len() >= 10 => ParsedHciEvent::ConnectionRequest {
            addr: BdAddr::from_le_slice(&p[0..6]).unwrap_or(BdAddr::ZERO),
            class_of_device: (p[6] as u32) | ((p[7] as u32) << 8) | ((p[8] as u32) << 16),
            link_type: p[9],
        },
        events::DISCONNECTION_COMPLETE if p.len() >= 4 => ParsedHciEvent::DisconnectionComplete {
            status: p[0],
            handle: u16::from_le_bytes([p[1], p[2]]) & 0x0FFF,
            reason: p[3],
        },
        events::AUTHENTICATION_COMPLETE if p.len() >= 3 => ParsedHciEvent::AuthenticationComplete {
            status: p[0],
            handle: u16::from_le_bytes([p[1], p[2]]) & 0x0FFF,
        },
        events::REMOTE_NAME_REQUEST_COMPLETE if p.len() >= 7 => {
            let status = p[0];
            let addr = BdAddr::from_le_slice(&p[1..7]).unwrap_or(BdAddr::ZERO);
            let name = if status == 0x00 && p.len() > 7 {
                let raw = &p[7..];
                let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                let s = String::from_utf8_lossy(&raw[..end]).trim().to_string();
                (!s.is_empty()).then_some(s)
            } else {
                None
            };
            ParsedHciEvent::RemoteNameRequestComplete { status, addr, name }
        }
        events::ENCRYPTION_CHANGE if p.len() >= 4 => ParsedHciEvent::EncryptionChange {
            status: p[0],
            handle: u16::from_le_bytes([p[1], p[2]]) & 0x0FFF,
            enabled: p[3],
        },
        events::ENCRYPTION_KEY_REFRESH_COMPLETE if p.len() >= 3 => {
            ParsedHciEvent::EncryptionKeyRefreshComplete {
                status: p[0],
                handle: u16::from_le_bytes([p[1], p[2]]) & 0x0FFF,
            }
        }
        events::COMMAND_COMPLETE if p.len() >= 3 => ParsedHciEvent::CommandComplete {
            num_hci_cmd_packets: p[0],
            opcode: u16::from_le_bytes([p[1], p[2]]),
            return_params: p[3..].to_vec(),
        },
        events::COMMAND_STATUS if p.len() >= 4 => ParsedHciEvent::CommandStatus {
            status: p[0],
            num_hci_cmd_packets: p[1],
            opcode: u16::from_le_bytes([p[2], p[3]]),
        },
        events::HARDWARE_ERROR if !p.is_empty() => ParsedHciEvent::HardwareError { code: p[0] },
        events::ROLE_CHANGE if p.len() >= 8 => ParsedHciEvent::RoleChange {
            status: p[0],
            addr: BdAddr::from_le_slice(&p[1..7]).unwrap_or(BdAddr::ZERO),
            new_role: p[7],
        },
        events::NUMBER_OF_COMPLETED_PACKETS if !p.is_empty() => {
            let num_handles = p[0] as usize;
            let mut entries = Vec::with_capacity(num_handles);
            // Bluetooth Core Spec Vol 4 Part E §7.7.19:
            // All Connection_Handle[i] come first (2*N bytes), followed by Num_Completed_Packets[i] (2*N bytes).
            if p.len() > num_handles * 4 {
                for i in 0..num_handles {
                    let h_off = 1 + i * 2;
                    let c_off = 1 + num_handles * 2 + i * 2;
                    let handle = u16::from_le_bytes([p[h_off], p[h_off + 1]]) & 0x0FFF;
                    let count = u16::from_le_bytes([p[c_off], p[c_off + 1]]);
                    entries.push((handle, count));
                }
            }
            ParsedHciEvent::NumberOfCompletedPackets(entries)
        }
        events::MODE_CHANGE if p.len() >= 6 => ParsedHciEvent::ModeChange {
            status: p[0],
            handle: u16::from_le_bytes([p[1], p[2]]) & 0x0FFF,
            current_mode: p[3],
            interval: u16::from_le_bytes([p[4], p[5]]),
        },
        events::LINK_KEY_REQUEST if p.len() >= 6 => ParsedHciEvent::LinkKeyRequest {
            addr: BdAddr::from_le_slice(&p[0..6]).unwrap_or(BdAddr::ZERO),
        },
        events::LINK_KEY_NOTIFICATION if p.len() >= 23 => {
            let mut key = [0u8; 16];
            key.copy_from_slice(&p[6..22]);
            ParsedHciEvent::LinkKeyNotification {
                addr: BdAddr::from_le_slice(&p[0..6]).unwrap_or(BdAddr::ZERO),
                key: LinkKey::new(key),
                key_type: p[22],
            }
        }
        events::IO_CAPABILITY_REQUEST if p.len() >= 6 => ParsedHciEvent::IoCapabilityRequest {
            addr: BdAddr::from_le_slice(&p[0..6]).unwrap_or(BdAddr::ZERO),
        },
        events::IO_CAPABILITY_RESPONSE if p.len() >= 9 => ParsedHciEvent::IoCapabilityResponse {
            addr: BdAddr::from_le_slice(&p[0..6]).unwrap_or(BdAddr::ZERO),
            io_capability: p[6],
            oob_data_present: p[7],
            auth_requirements: p[8],
        },
        events::USER_CONFIRMATION_REQUEST if p.len() >= 10 => {
            ParsedHciEvent::UserConfirmationRequest {
                addr: BdAddr::from_le_slice(&p[0..6]).unwrap_or(BdAddr::ZERO),
                numeric_value: u32::from_le_bytes([p[6], p[7], p[8], p[9]]),
            }
        }
        events::SIMPLE_PAIRING_COMPLETE if p.len() >= 7 => ParsedHciEvent::SimplePairingComplete {
            status: p[0],
            addr: BdAddr::from_le_slice(&p[1..7]).unwrap_or(BdAddr::ZERO),
        },
        events::LE_META if !p.is_empty() => parse_le_meta_event(p[0], &p[1..], ev),
        _ => ParsedHciEvent::Unknown(ev.clone()),
    }
}

fn parse_le_meta_event(subevent: u8, payload: &[u8], raw: &HciEvent) -> ParsedHciEvent {
    match subevent {
        events::LE_SUBEVENT_ADV_REPORT if !payload.is_empty() => {
            let num_reports = payload[0] as usize;
            let mut reports = Vec::with_capacity(num_reports);
            let mut pos = 1usize;
            for _ in 0..num_reports {
                // event_type(1) + addr_type(1) + addr(6) + data_len(1) + data(len) + rssi(1)
                if pos + 9 > payload.len() {
                    break;
                }
                let event_type = u16::from(payload[pos]);
                let address_type = payload[pos + 1];
                let addr =
                    BdAddr::from_le_slice(&payload[pos + 2..pos + 8]).unwrap_or(BdAddr::ZERO);
                let data_len = payload[pos + 8] as usize;
                pos += 9;
                if pos + data_len + 1 > payload.len() {
                    break;
                }
                let data = payload[pos..pos + data_len].to_vec();
                let rssi = payload[pos + data_len] as i8;
                pos += data_len + 1;
                reports.push(BleAdvReport {
                    event_type,
                    address_type,
                    addr,
                    rssi,
                    data,
                    extended: false,
                });
            }
            ParsedHciEvent::BleAdvertisingReports(reports)
        }
        events::LE_SUBEVENT_EXT_ADV_REPORT if !payload.is_empty() => {
            let num_reports = payload[0] as usize;
            let mut reports = Vec::with_capacity(num_reports);
            let mut pos = 1usize;
            for _ in 0..num_reports {
                // event_type(2) + addr_type(1) + addr(6) + prim_phy(1) + sec_phy(1) + sid(1)
                // + tx_power(1) + rssi(1) + periodic_interval(2) + direct_addr_type(1)
                // + direct_addr(6) + data_len(1) = 24 bytes fixed header
                if pos + 24 > payload.len() {
                    break;
                }
                let event_type = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
                let address_type = payload[pos + 2];
                let addr =
                    BdAddr::from_le_slice(&payload[pos + 3..pos + 9]).unwrap_or(BdAddr::ZERO);
                let rssi = payload[pos + 13] as i8;
                let data_len = payload[pos + 23] as usize;
                pos += 24;
                if pos + data_len > payload.len() {
                    break;
                }
                let data = payload[pos..pos + data_len].to_vec();
                pos += data_len;
                reports.push(BleAdvReport {
                    event_type,
                    address_type,
                    addr,
                    rssi,
                    data,
                    extended: true,
                });
            }
            ParsedHciEvent::BleAdvertisingReports(reports)
        }
        _ => ParsedHciEvent::Unknown(raw.clone()),
    }
}

#[derive(Debug)]
enum CommandReply {
    Complete(Vec<u8>),
    Status(u8),
}

/// Minimum required BR/EDR encryption key size in octets (128-bit strength, KNOB CVE-2019-9506 defense).
pub const MIN_ENCRYPTION_KEY_SIZE_OCTETS: u8 = 16;

/// Bluetooth HCI link-key type `0x03` (SSP Debug Combination Key — never persisted per Core Spec Vol 3 Part C §5.2.2.6).
pub const LINK_KEY_TYPE_DEBUG_COMBINATION: u8 = 0x03;

struct SharedState {
    local_addr: BdAddr,
    local_features: u64,
    buffer_size: ControllerBufferSize,
    classic_state: ClassicActivityState,
    active_handles: HashSet<u16>,
    /// Peer address -> (handle, link type) for every live ACL, including links the peer opened
    /// on its own while no `create_connection` was waiting.
    active_peers: HashMap<BdAddr, (u16, u8)>,
    encrypted_handles: HashSet<u16>,
    /// Subset of `encrypted_handles` whose key size has been verified `>= MIN_ENCRYPTION_KEY_SIZE_OCTETS`
    /// via `HCI_Read_Encryption_Key_Size` (gates Bluetooth Security Mode 4 L2CAP channels).
    verified_encrypted_handles: HashSet<u16>,
    host_encrypting_handles: HashSet<u16>,
    enc_verify_cancels: HashMap<u16, oneshot::Sender<()>>,
    ble_scan_mode: BleScanMode,
    adoption_policy: IncomingAdoptionPolicy,
    paging_target: Option<BdAddr>,
    /// Set when an incoming `ConnectionRequest` for the currently paged peer triggers
    /// `CREATE_CONNECTION_CANCEL` + `ACCEPT_CONNECTION_REQUEST`, so the cancelled outbound
    /// `ConnectionComplete` does not abort `create_connection` before the accepted link completes.
    adopting_peer: Option<BdAddr>,
    remote_name_target: Option<BdAddr>,
    /// Legacy global toggle for SSP Just Works auto-accept (defaults to `false`; prefer
    /// peer-scoped `ssp_pairing_target`).
    ssp_auto_just_works: bool,
    /// Explicit peer currently authorized for SSP Just Works pairing and link-key persistence.
    ssp_pairing_target: Option<BdAddr>,
    /// Per-handle encryption generations bumped on connection, disconnection, encryption changes,
    /// and key refreshes so in-flight `ReadEncryptionKeySize` checks cannot authorize a stale
    /// handle while unrelated handles stay unaffected.
    enc_generations: HashMap<u16, u64>,
    /// Monotonic counter supplying globally unique non-zero per-handle encryption generations.
    next_enc_generation: u64,
    /// Per-handle connection epochs for active ACL links (assigned on `ConnectionComplete`,
    /// removed on `DisconnectionComplete` / `reset`) so upper layers detect handle reuse.
    conn_epochs: HashMap<u16, u64>,
    /// Monotonic counter supplying globally unique non-zero per-handle connection epochs.
    next_conn_epoch: u64,
}

impl SharedState {
    fn is_ssp_authorized(&self, peer: BdAddr) -> bool {
        self.ssp_pairing_target == Some(peer)
            || (self.ssp_pairing_target.is_none() && self.ssp_auto_just_works)
    }

    fn bump_enc_generation(&mut self, handle: u16) -> u64 {
        let mut next = self.next_enc_generation.wrapping_add(1);
        if next == 0 {
            next = 1;
        }
        self.next_enc_generation = next;
        self.enc_generations.insert(handle, next);
        next
    }

    fn clear_enc_generation(&mut self, handle: u16) {
        let mut next = self.next_enc_generation.wrapping_add(1);
        if next == 0 {
            next = 1;
        }
        self.next_enc_generation = next;
        self.enc_generations.remove(&handle);
    }

    fn alloc_conn_epoch(&mut self, handle: u16) -> u64 {
        let mut next = self.next_conn_epoch.wrapping_add(1);
        if next == 0 {
            next = 1;
        }
        self.next_conn_epoch = next;
        self.conn_epochs.insert(handle, next);
        next
    }
}

impl Default for SharedState {
    fn default() -> Self {
        Self {
            local_addr: BdAddr::ZERO,
            local_features: 0,
            buffer_size: ControllerBufferSize {
                acl_data_packet_length: 1021,
                sco_data_packet_length: 64,
                total_acl_packets: 8,
                total_sco_packets: 0,
            },
            classic_state: ClassicActivityState::Idle,
            active_handles: HashSet::new(),
            active_peers: HashMap::new(),
            encrypted_handles: HashSet::new(),
            verified_encrypted_handles: HashSet::new(),
            host_encrypting_handles: HashSet::new(),
            enc_verify_cancels: HashMap::new(),
            ble_scan_mode: BleScanMode::Stopped,
            adoption_policy: IncomingAdoptionPolicy::default(),
            paging_target: None,
            adopting_peer: None,
            remote_name_target: None,
            ssp_auto_just_works: false,
            ssp_pairing_target: None,
            enc_generations: HashMap::new(),
            next_enc_generation: 0,
            conn_epochs: HashMap::new(),
            next_conn_epoch: 0,
        }
    }
}

struct HostEncryptGuard {
    state: Arc<RwLock<SharedState>>,
    handle: u16,
}

impl Drop for HostEncryptGuard {
    fn drop(&mut self) {
        if let Ok(mut s) = self.state.write() {
            s.host_encrypting_handles.remove(&self.handle);
        }
    }
}

/// Internal cloneable HCI command sender used both by [`HciHost`] and spawned SSP/adoption responders.
#[derive(Clone)]
struct HciCmdClient {
    transport: Arc<dyn HciTransport>,
    cmd_lock: Arc<Mutex<()>>,
    pending: Arc<Mutex<HashMap<u16, oneshot::Sender<CommandReply>>>>,
    timeout: Duration,
}

impl HciCmdClient {
    async fn send_command_complete(&self, opcode: u16, params: Vec<u8>) -> BtResult<Vec<u8>> {
        let reply = self.send_raw(opcode, params).await?;
        match reply {
            CommandReply::Complete(ret) => {
                if let Some(&status) = ret.first() {
                    if status != 0x00 {
                        return Err(BtError::hci_status(opcode, status));
                    }
                }
                Ok(ret)
            }
            CommandReply::Status(0x00) => Ok(vec![0x00]),
            CommandReply::Status(status) => Err(BtError::hci_status(opcode, status)),
        }
    }

    async fn send_command_status(&self, opcode: u16, params: Vec<u8>) -> BtResult<()> {
        let reply = self.send_raw(opcode, params).await?;
        match reply {
            CommandReply::Status(0x00) => Ok(()),
            CommandReply::Status(status) => Err(BtError::hci_status(opcode, status)),
            CommandReply::Complete(ret) => {
                let status = ret.first().copied().unwrap_or(0x00);
                if status == 0x00 {
                    Ok(())
                } else {
                    Err(BtError::hci_status(opcode, status))
                }
            }
        }
    }

    async fn send_raw(&self, opcode: u16, params: Vec<u8>) -> BtResult<CommandReply> {
        // Acquiring `cmd_lock` before spawning is cancellation-safe (nothing sent to USB yet).
        // Once acquired, the in-flight USB command + reply wait executes in a detached task that
        // retains `guard` until the controller replies or times out, so dropping a caller future
        // (e.g. inside `tokio::select!`) never violates `Num_HCI_Command_Packets == 1` or leaves
        // a stale `pending[opcode]` entry for a later command to consume.
        let guard = self.cmd_lock.clone().lock_owned().await;
        let transport = self.transport.clone();
        let pending = self.pending.clone();
        let timeout = self.timeout;
        let (done_tx, done_rx) = oneshot::channel();

        tokio::spawn(async move {
            let _guard = guard;
            let (reply_tx, reply_rx) = oneshot::channel();
            {
                let mut map = pending.lock().await;
                map.insert(opcode, reply_tx);
            }

            if let Err(err) = transport
                .send_command(HciCommand::new(opcode, params))
                .await
            {
                let mut map = pending.lock().await;
                map.remove(&opcode);
                let _ = done_tx.send(Err(err));
                return;
            }

            let outcome = match tokio::time::timeout(timeout, reply_rx).await {
                Ok(Ok(reply)) => Ok(reply),
                Ok(Err(_)) => Err(BtError::ChannelClosed(format!(
                    "HCI command 0x{opcode:04X} waiter dropped"
                ))),
                Err(_) => {
                    let mut map = pending.lock().await;
                    map.remove(&opcode);
                    Err(BtError::Timeout(format!(
                        "HCI command 0x{opcode:04X} timed out after {timeout:?}"
                    )))
                }
            };
            let _ = done_tx.send(outcome);
        });

        done_rx.await.unwrap_or_else(|_| {
            Err(BtError::ChannelClosed(format!(
                "HCI command 0x{opcode:04X} executor dropped"
            )))
        })
    }
}

struct AclCreditState {
    enabled: bool,
    max_credits: u16,
    total_in_flight: u16,
    in_flight_by_handle: HashMap<u16, u16>,
    wait_timeout: Duration,
    generation: u64,
}

/// Host-to-Controller HCI ACL data credit tracker (Bluetooth Core Spec Vol 4, Part E, §4.1).
///
/// Tracks uncompleted ACL TX packets per connection handle against the controller's
/// `HCI_Read_Buffer_Size.total_acl_packets` capacity, releasing credits on
/// `HCI_Number_Of_Completed_Packets`, `HCI_Disconnection_Complete`, `HCI_Reset`, or send errors.
struct AclFlowControl {
    state: StdMutex<AclCreditState>,
    changed_tx: watch::Sender<u64>,
    changed_rx: watch::Receiver<u64>,
}

impl AclFlowControl {
    fn new(initial_max_credits: u16) -> Self {
        let (changed_tx, changed_rx) = watch::channel(0u64);
        Self {
            state: StdMutex::new(AclCreditState {
                enabled: false,
                max_credits: initial_max_credits.max(1),
                total_in_flight: 0,
                in_flight_by_handle: HashMap::new(),
                wait_timeout: DEFAULT_ACL_CREDIT_TIMEOUT,
                generation: 0,
            }),
            changed_tx,
            changed_rx,
        }
    }

    fn bump_locked(&self, st: &mut AclCreditState) {
        st.generation = st.generation.wrapping_add(1);
        let _ = self.changed_tx.send(st.generation);
    }

    fn set_enabled(&self, enabled: bool) {
        if let Ok(mut st) = self.state.lock() {
            if st.enabled != enabled {
                st.enabled = enabled;
                if !enabled {
                    st.in_flight_by_handle.clear();
                    st.total_in_flight = 0;
                }
                self.bump_locked(&mut st);
            }
        }
    }

    fn set_timeout(&self, timeout: Duration) {
        if let Ok(mut st) = self.state.lock() {
            st.wait_timeout = timeout.max(Duration::from_millis(1));
        }
    }

    fn configure_capacity(&self, max_credits: u16) {
        if let Ok(mut st) = self.state.lock() {
            st.max_credits = max_credits.max(1);
            self.bump_locked(&mut st);
        }
    }

    fn reset(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.in_flight_by_handle.clear();
            st.total_in_flight = 0;
            self.bump_locked(&mut st);
        }
    }

    fn snapshot(&self) -> (u16, u16) {
        self.state
            .lock()
            .map(|st| (st.total_in_flight, st.max_credits))
            .unwrap_or((0, 8))
    }

    async fn acquire(&self, handle: u16) -> BtResult<bool> {
        let mut rx = self.changed_rx.clone();
        let mut deadline: Option<tokio::time::Instant> = None;
        loop {
            let (cur_gen, timeout, in_flight, max_credits) = {
                let mut st = self
                    .state
                    .lock()
                    .map_err(|_| BtError::InvalidState("ACL flow control lock poisoned".into()))?;
                if !st.enabled {
                    return Ok(false);
                }
                if st.total_in_flight < st.max_credits {
                    st.total_in_flight = st.total_in_flight.saturating_add(1);
                    let entry = st.in_flight_by_handle.entry(handle).or_insert(0);
                    *entry = entry.saturating_add(1);
                    return Ok(true);
                }
                (
                    st.generation,
                    st.wait_timeout,
                    st.total_in_flight,
                    st.max_credits,
                )
            };

            let dl = *deadline.get_or_insert_with(|| tokio::time::Instant::now() + timeout);
            if *rx.borrow_and_update() != cur_gen {
                continue;
            }
            if tokio::time::timeout_at(dl, rx.changed()).await.is_err() {
                // Re-check once under lock before declaring exhaustion.
                let mut st = self
                    .state
                    .lock()
                    .map_err(|_| BtError::InvalidState("ACL flow control lock poisoned".into()))?;
                if !st.enabled {
                    return Ok(false);
                }
                if st.total_in_flight < st.max_credits {
                    st.total_in_flight = st.total_in_flight.saturating_add(1);
                    let entry = st.in_flight_by_handle.entry(handle).or_insert(0);
                    *entry = entry.saturating_add(1);
                    return Ok(true);
                }
                return Err(BtError::Timeout(format!(
                    "HCI ACL TX credits exhausted ({in_flight}/{max_credits} in flight on handle 0x{handle:04X})"
                )));
            }
        }
    }

    fn release_failed_send(&self, handle: u16) {
        if let Ok(mut st) = self.state.lock() {
            let mut released = false;
            let mut remove = false;
            if let Some(entry) = st.in_flight_by_handle.get_mut(&handle) {
                if *entry > 0 {
                    *entry -= 1;
                    released = true;
                    remove = *entry == 0;
                }
            }
            if released {
                st.total_in_flight = st.total_in_flight.saturating_sub(1);
                if remove {
                    st.in_flight_by_handle.remove(&handle);
                }
                self.bump_locked(&mut st);
            }
        }
    }

    fn on_completed_packets(&self, handle: u16, count: u16) {
        if count == 0 {
            return;
        }
        if let Ok(mut st) = self.state.lock() {
            let mut released = 0u16;
            let mut remove = false;
            if let Some(entry) = st.in_flight_by_handle.get_mut(&handle) {
                released = count.min(*entry);
                if released > 0 {
                    *entry -= released;
                    remove = *entry == 0;
                }
            }
            if released > 0 {
                st.total_in_flight = st.total_in_flight.saturating_sub(released);
                if remove {
                    st.in_flight_by_handle.remove(&handle);
                }
                self.bump_locked(&mut st);
            }
        }
    }

    fn on_disconnect(&self, handle: u16) {
        if let Ok(mut st) = self.state.lock() {
            if let Some(held) = st.in_flight_by_handle.remove(&handle) {
                if held > 0 {
                    st.total_in_flight = st.total_in_flight.saturating_sub(held);
                    self.bump_locked(&mut st);
                }
            }
        }
    }
}

/// Asynchronous Bluetooth HCI Host controller manager.
///
/// Manages:
/// - Command/Event correlation with 5 s timeouts
/// - Automatic SSP Just Works pairing & atomic [`KeyStore`] persistence
/// - Incoming BR/EDR `ConnectionRequest` adoption
/// - Strict idle-only BLE passive scanning (1M PHY 30 ms / 100 ms, Extended -> Legacy fallback,
///   automatically stopped before Classic inquiry/paging/streaming)
/// - ACL TX/RX plumbing, optional Host-to-Controller ACL credit flow control, & rolling 250-packet [`LinkMonitor`] tracking
pub struct HciHost {
    transport: Arc<dyn HciTransport>,
    cmd: HciCmdClient,
    state: Arc<RwLock<SharedState>>,
    ble_scan_lock: Arc<Mutex<()>>,
    keystore: Option<KeyStore>,
    link_monitor: Arc<LinkMonitor>,
    acl_flow: Arc<AclFlowControl>,
    events_tx: broadcast::Sender<ParsedHciEvent>,
    discovery_cancel_tx: watch::Sender<u64>,
    acl_rx: Mutex<Option<mpsc::Receiver<HciAclPacket>>>,
    ble_rx: Mutex<Option<mpsc::Receiver<BleAdvReport>>>,
    rx_task: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for HciHost {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.rx_task.try_lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
        if let Ok(mut pending) = self.cmd.pending.try_lock() {
            pending.clear();
        }
    }
}

impl HciHost {
    /// Start an [`HciHost`] over any [`HciTransport`] with an optional persistent [`KeyStore`].
    pub fn new(transport: Arc<dyn HciTransport>, keystore: Option<KeyStore>) -> Arc<Self> {
        Self::with_timeout(transport, keystore, COMMAND_TIMEOUT)
    }

    /// Start an [`HciHost`] with a custom command timeout (primarily for fast unit tests).
    pub fn with_timeout(
        transport: Arc<dyn HciTransport>,
        keystore: Option<KeyStore>,
        command_timeout: Duration,
    ) -> Arc<Self> {
        let pending = Arc::new(Mutex::new(
            HashMap::<u16, oneshot::Sender<CommandReply>>::new(),
        ));
        let cmd = HciCmdClient {
            transport: transport.clone(),
            cmd_lock: Arc::new(Mutex::new(())),
            pending: pending.clone(),
            timeout: command_timeout,
        };
        let state = Arc::new(RwLock::new(SharedState::default()));
        let ble_scan_lock = Arc::new(Mutex::new(()));
        let link_monitor = Arc::new(LinkMonitor::new());
        let acl_flow = Arc::new(AclFlowControl::new(8));
        let (events_tx, _) = broadcast::channel::<ParsedHciEvent>(256);
        let (discovery_cancel_tx, _) = watch::channel(0u64);
        let (acl_tx, acl_rx) = mpsc::channel::<HciAclPacket>(512);
        let (ble_tx, ble_rx) = mpsc::channel::<BleAdvReport>(256);

        let rx_task = spawn_rx_dispatcher(
            transport.clone(),
            cmd.clone(),
            pending,
            state.clone(),
            ble_scan_lock.clone(),
            keystore.clone(),
            link_monitor.clone(),
            acl_flow.clone(),
            events_tx.clone(),
            acl_tx,
            ble_tx,
        );

        Arc::new(Self {
            transport,
            cmd,
            state,
            ble_scan_lock,
            keystore,
            link_monitor,
            acl_flow,
            events_tx,
            discovery_cancel_tx,
            acl_rx: Mutex::new(Some(acl_rx)),
            ble_rx: Mutex::new(Some(ble_rx)),
            rx_task: Mutex::new(Some(rx_task)),
        })
    }

    /// Shut down the background RX dispatch task.
    pub async fn shutdown(&self) {
        if let Some(handle) = self.rx_task.lock().await.take() {
            handle.abort();
        }
        self.cmd.pending.lock().await.clear();
    }

    /// Subscribe to parsed HCI events.
    pub fn subscribe_events(&self) -> broadcast::Receiver<ParsedHciEvent> {
        self.events_tx.subscribe()
    }

    /// Take exclusive ownership of the incoming HCI ACL packet stream (consumed by `L2capManager`).
    pub async fn take_acl_receiver(&self) -> Option<mpsc::Receiver<HciAclPacket>> {
        self.acl_rx.lock().await.take()
    }

    /// Take exclusive ownership of the incoming BLE advertising report stream.
    pub async fn take_ble_adv_receiver(&self) -> Option<mpsc::Receiver<BleAdvReport>> {
        self.ble_rx.lock().await.take()
    }

    /// Access the shared rolling 250-packet [`LinkMonitor`].
    pub fn link_monitor(&self) -> Arc<LinkMonitor> {
        self.link_monitor.clone()
    }

    /// Enable or disable Host-to-Controller HCI ACL TX credit flow control.
    ///
    /// When enabled, [`Self::send_acl`] caps uncompleted ACL packets at
    /// `HCI_Read_Buffer_Size.total_acl_packets`, waiting for `Number_Of_Completed_Packets`
    /// or `Disconnection_Complete` up to the configured credit timeout so a stalled baseband
    /// cannot overflow USB controller TX buffers.
    pub fn set_acl_flow_control(&self, enabled: bool) {
        self.acl_flow.set_enabled(enabled);
    }

    /// Configure the wait timeout used when HCI ACL TX credits are exhausted.
    pub fn set_acl_flow_control_timeout(&self, timeout: Duration) {
        self.acl_flow.set_timeout(timeout);
    }

    /// Return `(in_flight, max_credits)` currently tracked by HCI ACL TX flow control.
    pub fn acl_credits_in_flight(&self) -> (u16, u16) {
        self.acl_flow.snapshot()
    }

    /// Access the attached [`KeyStore`], if configured.
    pub fn keystore(&self) -> Option<&KeyStore> {
        self.keystore.as_ref()
    }

    /// Return the local controller BD_ADDR (populated after [`Self::initialize`] or [`Self::read_bd_addr`]).
    pub fn local_bd_addr(&self) -> BdAddr {
        self.state
            .read()
            .map(|s| s.local_addr)
            .unwrap_or(BdAddr::ZERO)
    }

    /// Return the cached controller ACL buffer dimensions.
    pub fn buffer_size(&self) -> ControllerBufferSize {
        self.state
            .read()
            .map(|s| s.buffer_size)
            .unwrap_or(ControllerBufferSize {
                acl_data_packet_length: 1021,
                sco_data_packet_length: 64,
                total_acl_packets: 8,
                total_sco_packets: 0,
            })
    }

    /// Return the current Bluetooth Classic activity state.
    pub fn classic_state(&self) -> ClassicActivityState {
        self.state
            .read()
            .map(|s| s.classic_state)
            .unwrap_or(ClassicActivityState::Idle)
    }

    /// Return the current BLE passive scan mode (`Stopped`, `Extended`, or `Legacy`).
    pub fn ble_scan_mode(&self) -> BleScanMode {
        self.state
            .read()
            .map(|s| s.ble_scan_mode)
            .unwrap_or(BleScanMode::Stopped)
    }

    /// Configure whether incoming SSP Just Works requests are automatically answered for any peer.
    ///
    /// Defaults to `false`. Prefer [`Self::set_ssp_pairing_target`] so pairing and link-key
    /// persistence stay scoped to one explicitly requested headset address.
    pub fn set_ssp_auto_just_works(&self, enabled: bool) {
        if let Ok(mut s) = self.state.write() {
            s.ssp_auto_just_works = enabled;
            if !enabled {
                s.ssp_pairing_target = None;
            }
        }
    }

    /// Scope automatic SSP Just Works pairing and `LinkKeyNotification` persistence strictly to
    /// `peer` (`Some(addr)` during an explicit user-initiated pairing flow, `None` otherwise).
    pub fn set_ssp_pairing_target(&self, peer: Option<BdAddr>) {
        if let Ok(mut s) = self.state.write() {
            s.ssp_pairing_target = peer;
            if peer.is_none() {
                s.ssp_auto_just_works = false;
            }
        }
    }

    /// Returns `true` only when `handle` has active baseband encryption whose key size has been
    /// verified `>= MIN_ENCRYPTION_KEY_SIZE_OCTETS` (16 octets / 128 bits).
    #[must_use]
    pub fn is_link_encrypted(&self, handle: u16) -> bool {
        let h = handle & 0x0FFF;
        self.state
            .read()
            .map(|s| s.verified_encrypted_handles.contains(&h))
            .unwrap_or(false)
    }

    /// Returns a snapshot of all currently active 12-bit ACL connection handles.
    #[must_use]
    pub fn active_handles(&self) -> HashSet<u16> {
        self.state
            .read()
            .map(|s| s.active_handles.clone())
            .unwrap_or_default()
    }

    /// Returns the monotonic connection epoch for an active 12-bit ACL handle, or `None` if disconnected.
    #[must_use]
    pub fn handle_connection_epoch(&self, handle: u16) -> Option<u64> {
        let h = handle & 0x0FFF;
        self.state
            .read()
            .ok()
            .and_then(|s| s.conn_epochs.get(&h).copied())
    }

    /// Returns a snapshot of `(handle -> connection_epoch)` for all currently active 12-bit ACL handles.
    #[must_use]
    pub fn active_handle_epochs(&self) -> HashMap<u16, u64> {
        self.state
            .read()
            .map(|s| s.conn_epochs.clone())
            .unwrap_or_default()
    }

    /// Returns all currently active ACL handles for peers other than `keep_peer`.
    #[must_use]
    pub fn other_active_handles(&self, keep_peer: BdAddr) -> Vec<u16> {
        self.state
            .read()
            .map(|s| {
                s.active_peers
                    .iter()
                    .filter_map(|(addr, (handle, _))| (*addr != keep_peer).then_some(*handle))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Configure how incoming BR/EDR `ConnectionRequest` events are handled.
    pub fn set_incoming_adoption_policy(&self, policy: IncomingAdoptionPolicy) {
        if let Ok(mut s) = self.state.write() {
            s.adoption_policy = policy;
        }
    }

    /// Mark whether active A2DP media streaming is underway (strictly gates BLE scanning).
    pub async fn set_streaming(&self, streaming: bool) -> BtResult<()> {
        if streaming {
            let _scan_guard = self.ble_scan_lock.lock().await;
            self.stop_ble_passive_scan_locked().await?;
            if let Ok(mut s) = self.state.write() {
                s.classic_state = ClassicActivityState::Streaming;
            }
            return Ok(());
        }
        if let Ok(mut s) = self.state.write() {
            if !s.active_handles.is_empty() {
                s.classic_state = ClassicActivityState::Connected;
            } else {
                s.classic_state = ClassicActivityState::Idle;
            }
        }
        Ok(())
    }

    /// Remove any stored link keys for `peer` from the attached [`KeyStore`].
    pub fn remove_peer_key(&self, peer: BdAddr) -> BtResult<usize> {
        match &self.keystore {
            Some(ks) => ks.remove_peer(peer),
            None => Ok(0),
        }
    }

    /// Standard controller bring-up sequence:
    /// `Reset` -> `SetEventMask` -> `ReadLocalSupportedFeatures` -> `ReadBufferSize` ->
    /// `ReadBdAddr` -> `WriteSimplePairingMode(1)` -> `WriteSecureConnectionsHostSupport(1)` ->
    /// `SetMinEncryptionKeySize(16)` -> `WriteInquiryMode(EIR)` ->
    /// `WriteLeHostSupport` (best-effort) -> `LeSetEventMask` (best-effort) -> `WriteScanEnable(PageOnly)`.
    pub async fn initialize(&self, local_name: Option<&str>) -> BtResult<BdAddr> {
        self.reset().await?;
        // Standard full Classic + EIR (bit 46) + SSP (bits 48..53) + LE Meta (bit 61) event mask.
        // Note: 0x2000_1FFF_FFFF_FFFF masks out bits 45..60, silently dropping Extended Inquiry
        // Result (0x2F, bit 46) and all SSP events (0x31..0x36, bits 48..53).
        if self.set_event_mask(0x3FFF_FFFF_FFFF_FFFF).await.is_err() {
            self.set_event_mask(0x20FF_FFFF_FFFF_FFFF).await?;
        }
        let _ = self.read_local_features().await?;
        let _ = self.read_buffer_size().await?;
        let addr = self.read_bd_addr().await?;
        self.write_simple_pairing_mode(true).await?;
        // Enable BR/EDR Secure Connections (P-256 + AES-CCM + mutual authentication) on standard
        // controllers, and always enforce 16-octet (128-bit) minimum encryption key size (KNOB
        // defense). Barrot 33FA:* dongles running unpatched ROM firmware under WinUSB exhibit a
        // deterministic ~750-ACL-packet baseband freeze under Secure Connections (AES-CCM), so
        // disable SC host support on Barrot to match `airpod-windows` (`classic_sc_enabled = False`)
        // while keeping 128-bit encryption enforcement active.
        let enable_sc = !self.transport.info().barrot_trim_quirk;
        if let Err(err) = self.write_secure_connections_host_support(enable_sc).await {
            debug!(%err, enable_sc, "HCI_Write_Secure_Connections_Host_Support not supported by controller");
        } else if !enable_sc {
            tracing::info!("Disabled BR/EDR Secure Connections host support for Barrot ROM controller (keeping 128-bit min key size)");
        }
        if let Err(err) = self
            .set_min_encryption_key_size(MIN_ENCRYPTION_KEY_SIZE_OCTETS)
            .await
        {
            debug!(%err, "HCI_Set_Min_Encryption_Key_Size not supported by controller");
        }
        let _ = self.write_inquiry_mode(0x02).await; // Extended Inquiry Result
        if let Some(name) = local_name {
            let _ = self.write_local_name(name).await;
        }
        // Computer / Desktop Workstation + Audio Rendering CoD (0x240104)
        let _ = self.write_class_of_device(0x24_01_04).await;
        // BT 4.1+ / 5.x / 6.0 requires Simultaneous_LE_Host = 0 (reserved).
        let _ = self.write_le_host_support(true, false).await;
        let _ = self.le_set_event_mask(0x0000_0000_0000_1FFF).await;
        self.write_scan_enable(ScanEnable::PageOnly).await?;
        Ok(addr)
    }

    /// `HCI_Reset` (`0x0C03`).
    pub async fn reset(&self) -> BtResult<()> {
        self.cmd
            .send_command_complete(opcodes::RESET, vec![])
            .await?;
        if let Ok(mut s) = self.state.write() {
            s.active_handles.clear();
            s.active_peers.clear();
            s.encrypted_handles.clear();
            s.verified_encrypted_handles.clear();
            s.host_encrypting_handles.clear();
            for (_, cancel) in s.enc_verify_cancels.drain() {
                let _ = cancel.send(());
            }
            s.enc_generations.clear();
            s.next_enc_generation = s.next_enc_generation.wrapping_add(1).max(1);
            s.conn_epochs.clear();
            s.next_conn_epoch = s.next_conn_epoch.wrapping_add(1).max(1);
            s.classic_state = ClassicActivityState::Idle;
            s.ble_scan_mode = BleScanMode::Stopped;
            s.paging_target = None;
            s.adopting_peer = None;
            s.remote_name_target = None;
        }
        self.link_monitor.reset();
        self.acl_flow.reset();
        Ok(())
    }

    /// `HCI_Write_Secure_Connections_Host_Support` (`0x0C7A`).
    pub async fn write_secure_connections_host_support(&self, enabled: bool) -> BtResult<()> {
        self.cmd
            .send_command_complete(
                opcodes::WRITE_SECURE_CONNECTIONS_HOST_SUPPORT,
                vec![u8::from(enabled)],
            )
            .await?;
        Ok(())
    }

    /// `HCI_Set_Min_Encryption_Key_Size` (`0x0C84`, Bluetooth 5.1+).
    pub async fn set_min_encryption_key_size(&self, min_octets: u8) -> BtResult<()> {
        self.cmd
            .send_command_complete(opcodes::SET_MIN_ENCRYPTION_KEY_SIZE, vec![min_octets])
            .await?;
        Ok(())
    }

    /// `HCI_Read_Encryption_Key_Size` (`0x1408`) — returns the negotiated key length in octets.
    pub async fn read_encryption_key_size(&self, handle: u16) -> BtResult<u8> {
        let h = handle & 0x0FFF;
        let ret = self
            .cmd
            .send_command_complete(opcodes::READ_ENCRYPTION_KEY_SIZE, h.to_le_bytes().to_vec())
            .await?;
        if ret.len() < 4 {
            return Err(BtError::Protocol(
                "short ReadEncryptionKeySize response".into(),
            ));
        }
        let ret_handle = u16::from_le_bytes([ret[1], ret[2]]) & 0x0FFF;
        if ret_handle != h {
            return Err(BtError::Protocol(format!(
                "ReadEncryptionKeySize handle mismatch: requested 0x{h:04X}, got 0x{ret_handle:04X}"
            )));
        }
        Ok(ret[3])
    }

    /// Verify that an already-encrypted BR/EDR link uses at least `MIN_ENCRYPTION_KEY_SIZE_OCTETS`
    /// (16 octets / 128 bits), disconnecting the handle if the key size was downgraded (KNOB).
    pub async fn verify_encryption_strength(&self, handle: u16) -> BtResult<u8> {
        let h = handle & 0x0FFF;
        let gen_before = {
            let s = self
                .state
                .read()
                .map_err(|_| BtError::InvalidState("HCI state lock poisoned".into()))?;
            if !s.encrypted_handles.contains(&h) {
                return Err(BtError::InvalidState(format!(
                    "cannot verify encryption key size on unencrypted handle 0x{h:04X}"
                )));
            }
            s.enc_generations.get(&h).copied().ok_or_else(|| {
                BtError::InvalidState(format!(
                    "missing encryption generation for handle 0x{h:04X}"
                ))
            })?
        };
        let key_size = match self.read_encryption_key_size(h).await {
            Ok(size) => size,
            Err(err) => {
                let still_same_gen = self
                    .state
                    .write()
                    .map(|mut s| {
                        if s.enc_generations.get(&h).copied() == Some(gen_before)
                            && s.encrypted_handles.contains(&h)
                        {
                            s.verified_encrypted_handles.remove(&h);
                            s.encrypted_handles.remove(&h);
                            s.bump_enc_generation(h);
                            if let Some(cancel) = s.enc_verify_cancels.remove(&h) {
                                let _ = cancel.send(());
                            }
                            true
                        } else {
                            false
                        }
                    })
                    .unwrap_or(false);
                if still_same_gen {
                    let _ = self.disconnect(h, 0x05).await;
                }
                return Err(err);
            }
        };
        if key_size < MIN_ENCRYPTION_KEY_SIZE_OCTETS {
            warn!(
                handle = h,
                key_size,
                min_required = MIN_ENCRYPTION_KEY_SIZE_OCTETS,
                "rejecting downgraded Bluetooth encryption key size (KNOB defense)"
            );
            let still_same_gen = self
                .state
                .write()
                .map(|mut s| {
                    if s.enc_generations.get(&h).copied() == Some(gen_before)
                        && s.encrypted_handles.contains(&h)
                    {
                        s.verified_encrypted_handles.remove(&h);
                        s.encrypted_handles.remove(&h);
                        s.bump_enc_generation(h);
                        if let Some(cancel) = s.enc_verify_cancels.remove(&h) {
                            let _ = cancel.send(());
                        }
                        true
                    } else {
                        false
                    }
                })
                .unwrap_or(false);
            if still_same_gen {
                let _ = self.disconnect(h, 0x05).await;
                return Err(BtError::Protocol(format!(
                    "Bluetooth encryption key size {key_size} bytes is below required minimum {MIN_ENCRYPTION_KEY_SIZE_OCTETS} bytes"
                )));
            }
            return Err(BtError::InvalidState(
                "ACL encryption state changed during key-size verification".into(),
            ));
        }
        let still_valid = {
            let mut s = self
                .state
                .write()
                .map_err(|_| BtError::InvalidState("HCI state lock poisoned".into()))?;
            if s.enc_generations.get(&h).copied() == Some(gen_before)
                && s.encrypted_handles.contains(&h)
            {
                s.verified_encrypted_handles.insert(h);
                true
            } else {
                false
            }
        };
        if !still_valid {
            return Err(BtError::InvalidState(
                "ACL encryption state changed during key-size verification".into(),
            ));
        }
        Ok(key_size)
    }

    /// `HCI_Set_Event_Mask` (`0x0C01`).
    pub async fn set_event_mask(&self, mask: u64) -> BtResult<()> {
        self.cmd
            .send_command_complete(opcodes::SET_EVENT_MASK, mask.to_le_bytes().to_vec())
            .await?;
        Ok(())
    }

    /// `HCI_LE_Set_Event_Mask` (`0x2001`).
    pub async fn le_set_event_mask(&self, mask: u64) -> BtResult<()> {
        self.cmd
            .send_command_complete(opcodes::LE_SET_EVENT_MASK, mask.to_le_bytes().to_vec())
            .await?;
        Ok(())
    }

    /// `HCI_Write_LE_Host_Support` (`0x0C6D`).
    pub async fn write_le_host_support(
        &self,
        le_supported: bool,
        simultaneous: bool,
    ) -> BtResult<()> {
        self.cmd
            .send_command_complete(
                opcodes::WRITE_LE_HOST_SUPPORT,
                vec![u8::from(le_supported), u8::from(simultaneous)],
            )
            .await?;
        Ok(())
    }

    /// `HCI_Read_Local_Version_Information` (`0x1001`).
    pub async fn read_local_version_info(&self) -> BtResult<LocalVersionInfo> {
        let ret = self
            .cmd
            .send_command_complete(opcodes::READ_LOCAL_VERSION_INFO, vec![])
            .await?;
        if ret.len() < 9 {
            return Err(BtError::Protocol(
                "short ReadLocalVersionInformation response".into(),
            ));
        }
        Ok(LocalVersionInfo {
            hci_version: ret[1],
            hci_subversion: u16::from_le_bytes([ret[2], ret[3]]),
            lmp_version: ret[4],
            manufacturer: u16::from_le_bytes([ret[5], ret[6]]),
            lmp_subversion: u16::from_le_bytes([ret[7], ret[8]]),
        })
    }

    /// `HCI_Read_Local_Supported_Features` (`0x1003`).
    pub async fn read_local_features(&self) -> BtResult<u64> {
        let ret = self
            .cmd
            .send_command_complete(opcodes::READ_LOCAL_SUPPORTED_FEATURES, vec![])
            .await?;
        if ret.len() < 9 {
            return Err(BtError::Protocol(
                "short ReadLocalSupportedFeatures response".into(),
            ));
        }
        let features = u64::from_le_bytes(ret[1..9].try_into().unwrap());
        if let Ok(mut s) = self.state.write() {
            s.local_features = features;
        }
        Ok(features)
    }

    /// `HCI_Read_Buffer_Size` (`0x1005`).
    pub async fn read_buffer_size(&self) -> BtResult<ControllerBufferSize> {
        let ret = self
            .cmd
            .send_command_complete(opcodes::READ_BUFFER_SIZE, vec![])
            .await?;
        if ret.len() < 8 {
            return Err(BtError::Protocol("short ReadBufferSize response".into()));
        }
        let size = ControllerBufferSize {
            acl_data_packet_length: u16::from_le_bytes([ret[1], ret[2]]),
            sco_data_packet_length: ret[3],
            total_acl_packets: u16::from_le_bytes([ret[4], ret[5]]),
            total_sco_packets: u16::from_le_bytes([ret[6], ret[7]]),
        };
        if let Ok(mut s) = self.state.write() {
            s.buffer_size = size;
        }
        self.acl_flow.configure_capacity(size.total_acl_packets);
        Ok(size)
    }

    /// `HCI_Read_BD_ADDR` (`0x1009`).
    pub async fn read_bd_addr(&self) -> BtResult<BdAddr> {
        let ret = self
            .cmd
            .send_command_complete(opcodes::READ_BD_ADDR, vec![])
            .await?;
        if ret.len() < 7 {
            return Err(BtError::Protocol("short ReadBdAddr response".into()));
        }
        let addr = BdAddr::from_le_slice(&ret[1..7])?;
        if let Ok(mut s) = self.state.write() {
            s.local_addr = addr;
        }
        Ok(addr)
    }

    /// `HCI_Write_Simple_Pairing_Mode` (`0x0C56`).
    pub async fn write_simple_pairing_mode(&self, enabled: bool) -> BtResult<()> {
        self.cmd
            .send_command_complete(opcodes::WRITE_SIMPLE_PAIRING_MODE, vec![u8::from(enabled)])
            .await?;
        Ok(())
    }

    /// `HCI_Write_Scan_Enable` (`0x0C1A`).
    pub async fn write_scan_enable(&self, mode: ScanEnable) -> BtResult<()> {
        self.cmd
            .send_command_complete(opcodes::WRITE_SCAN_ENABLE, vec![mode as u8])
            .await?;
        Ok(())
    }

    /// `HCI_Write_Inquiry_Mode` (`0x0C45`): `0x00` standard, `0x01` RSSI, `0x02` Extended Inquiry Result (EIR).
    pub async fn write_inquiry_mode(&self, mode: u8) -> BtResult<()> {
        self.cmd
            .send_command_complete(opcodes::WRITE_INQUIRY_MODE, vec![mode])
            .await?;
        Ok(())
    }

    /// `HCI_Write_Local_Name` (`0x0C13`), zero-padded to 248 bytes.
    pub async fn write_local_name(&self, name: &str) -> BtResult<()> {
        let mut buf = vec![0u8; 248];
        let bytes = name.as_bytes();
        let copy_len = bytes.len().min(247);
        buf[..copy_len].copy_from_slice(&bytes[..copy_len]);
        self.cmd
            .send_command_complete(opcodes::WRITE_LOCAL_NAME, buf)
            .await?;
        Ok(())
    }

    /// `HCI_Write_Class_Of_Device` (`0x0C24`) (24-bit little-endian CoD).
    pub async fn write_class_of_device(&self, cod: u32) -> BtResult<()> {
        let bytes = [
            (cod & 0xFF) as u8,
            ((cod >> 8) & 0xFF) as u8,
            ((cod >> 16) & 0xFF) as u8,
        ];
        self.cmd
            .send_command_complete(opcodes::WRITE_CLASS_OF_DEVICE, bytes.to_vec())
            .await?;
        Ok(())
    }

    /// `HCI_Write_Page_Timeout` (`0x0C18`) in 0.625 ms slots (e.g., `0x2000` = 5.12 s).
    pub async fn write_page_timeout(&self, slots: u16) -> BtResult<()> {
        self.cmd
            .send_command_complete(opcodes::WRITE_PAGE_TIMEOUT, slots.to_le_bytes().to_vec())
            .await?;
        Ok(())
    }

    /// `HCI_Write_Automatic_Flush_Timeout` (`0x0C28`) in 0.625 ms slots (`0` = infinite/no flush).
    pub async fn write_automatic_flush_timeout(
        &self,
        handle: u16,
        flush_timeout_slots: u16,
    ) -> BtResult<()> {
        let mut params = Vec::with_capacity(4);
        params.extend_from_slice(&(handle & 0x0FFF).to_le_bytes());
        params.extend_from_slice(&flush_timeout_slots.to_le_bytes());
        self.cmd
            .send_command_complete(opcodes::WRITE_AUTOMATIC_FLUSH_TIMEOUT, params)
            .await?;
        Ok(())
    }

    /// `HCI_Write_Link_Policy_Settings` (`0x080D`) — toggle active streaming vs Sniff sleep.
    pub async fn write_link_policy_settings(
        &self,
        handle: u16,
        policy: LinkPolicy,
    ) -> BtResult<()> {
        let mut params = Vec::with_capacity(4);
        params.extend_from_slice(&(handle & 0x0FFF).to_le_bytes());
        params.extend_from_slice(&policy.0.to_le_bytes());
        self.cmd
            .send_command_complete(opcodes::WRITE_LINK_POLICY_SETTINGS, params)
            .await?;
        Ok(())
    }

    /// `HCI_Write_Default_Link_Policy_Settings` (`0x080F`).
    pub async fn write_default_link_policy_settings(&self, policy: LinkPolicy) -> BtResult<()> {
        self.cmd
            .send_command_complete(
                opcodes::WRITE_DEFAULT_LINK_POLICY_SETTINGS,
                policy.0.to_le_bytes().to_vec(),
            )
            .await?;
        Ok(())
    }

    /// `HCI_Exit_Sniff_Mode` (`0x0804`).
    pub async fn exit_sniff_mode(&self, handle: u16) -> BtResult<()> {
        self.cmd
            .send_command_status(
                opcodes::EXIT_SNIFF_MODE,
                (handle & 0x0FFF).to_le_bytes().to_vec(),
            )
            .await
    }

    /// `HCI_Role_Discovery` (`0x0809`) — returns `0x00` for Central or `0x01` for Peripheral.
    pub async fn role_discovery(&self, handle: u16) -> BtResult<u8> {
        let ret = self
            .cmd
            .send_command_complete(
                opcodes::ROLE_DISCOVERY,
                (handle & 0x0FFF).to_le_bytes().to_vec(),
            )
            .await?;
        if ret.len() < 4 {
            return Err(BtError::Protocol("short RoleDiscovery response".into()));
        }
        Ok(ret[3])
    }

    /// Start Classic BR/EDR Inquiry (`0x0401`) for `inquiry_length` (`1..=48`, each unit = 1.28 s).
    ///
    /// Strictly stops any active BLE passive scan before starting Classic inquiry.
    pub async fn start_inquiry(&self, inquiry_length_units: u8, max_responses: u8) -> BtResult<()> {
        let was_inquiring = self
            .state
            .read()
            .map(|s| s.classic_state == ClassicActivityState::Inquiring)
            .unwrap_or(false);
        if was_inquiring {
            let _ = self.inquiry_cancel().await;
        }
        {
            let _scan_guard = self.ble_scan_lock.lock().await;
            self.stop_ble_passive_scan_locked().await?;
            if let Ok(mut s) = self.state.write() {
                s.classic_state = ClassicActivityState::Inquiring;
            }
        }
        let params = vec![
            GIAC_LAP[0],
            GIAC_LAP[1],
            GIAC_LAP[2],
            inquiry_length_units.clamp(1, 0x30),
            max_responses,
        ];
        match self
            .cmd
            .send_command_status(opcodes::INQUIRY, params.clone())
            .await
        {
            Ok(()) => Ok(()),
            Err(BtError::HciCommandFailed { status: 0x0C, .. }) => {
                // Controller still had an inquiry active (e.g. previous pass didn't finish);
                // cancel once and retry Inquiry cleanly.
                let _ = self
                    .cmd
                    .send_command_complete(opcodes::INQUIRY_CANCEL, vec![])
                    .await;
                if let Err(err) = self.cmd.send_command_status(opcodes::INQUIRY, params).await {
                    self.recompute_classic_state();
                    return Err(err);
                }
                Ok(())
            }
            Err(err) => {
                self.recompute_classic_state();
                Err(err)
            }
        }
    }

    /// Cancel an active BR/EDR Inquiry (`0x0402`).
    pub async fn inquiry_cancel(&self) -> BtResult<()> {
        self.discovery_cancel_tx
            .send_modify(|g| *g = g.wrapping_add(1));
        let res = self
            .cmd
            .send_command_complete(opcodes::INQUIRY_CANCEL, vec![])
            .await
            .map(|_| ());
        self.recompute_classic_state();
        res
    }

    /// Cancel an in-progress `HCI_Remote_Name_Request` (`0x041A`).
    pub async fn remote_name_request_cancel(&self, addr: BdAddr) -> BtResult<()> {
        let res = self
            .cmd
            .send_command_complete(
                opcodes::REMOTE_NAME_REQUEST_CANCEL,
                addr.to_le_bytes().to_vec(),
            )
            .await
            .map(|_| ());
        if let Ok(mut s) = self.state.write() {
            if s.remote_name_target == Some(addr) {
                s.remote_name_target = None;
            }
            recompute_classic_state_locked(&mut s);
        }
        res
    }

    async fn cancel_rnr_and_drain(
        &self,
        addr: BdAddr,
        rx: &mut broadcast::Receiver<ParsedHciEvent>,
    ) {
        if self.remote_name_request_cancel(addr).await.is_ok() {
            let _ = tokio::time::timeout(Duration::from_millis(600), async {
                loop {
                    match rx.recv().await {
                        Ok(ParsedHciEvent::RemoteNameRequestComplete { addr: ev_addr, .. })
                            if ev_addr == addr =>
                        {
                            break;
                        }
                        Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(_) => break,
                    }
                }
            })
            .await;
        }
    }

    /// Cancel any in-progress Classic Inquiry or Remote Name Request and drain completion events
    /// so subsequent `HCI_Create_Connection` (`0x0405`) calls are not rejected with `0x0C`.
    pub async fn cancel_pending_discovery(&self) {
        self.discovery_cancel_tx
            .send_modify(|g| *g = g.wrapping_add(1));
        let _ = self
            .cmd
            .send_command_complete(opcodes::INQUIRY_CANCEL, vec![])
            .await;
        let pending_rnr = self.state.read().ok().and_then(|s| s.remote_name_target);
        if let Some(addr) = pending_rnr {
            let mut rx = self.subscribe_events();
            self.cancel_rnr_and_drain(addr, &mut rx).await;
        }
        self.recompute_classic_state();
    }

    /// Run a complete BR/EDR Inquiry scan and collect deduplicated discovered devices (with EIR names, RSSI, CoD).
    pub async fn discover_devices(&self, duration_units_1_28s: u8) -> BtResult<Vec<InquiryDevice>> {
        let mut rx = self.subscribe_events();
        self.start_inquiry(duration_units_1_28s, 0).await?;
        let mut cancel_rx = self.discovery_cancel_tx.subscribe();

        let timeout = Duration::from_secs(u64::from(duration_units_1_28s.clamp(1, 48)) * 2 + 5);
        let mut found: HashMap<BdAddr, InquiryDevice> = HashMap::new();

        let _ = tokio::time::timeout(timeout, async {
            loop {
                tokio::select! {
                    biased;
                    changed = cancel_rx.changed() => {
                        if changed.is_ok() {
                            break;
                        }
                    }
                    ev = rx.recv() => {
                        match ev {
                            Ok(ParsedHciEvent::InquiryDevice(dev)) => {
                                merge_inquiry_device(&mut found, dev);
                            }
                            Ok(ParsedHciEvent::InquiryDevices(devs)) => {
                                for dev in devs {
                                    merge_inquiry_device(&mut found, dev);
                                }
                            }
                            Ok(ParsedHciEvent::InquiryComplete { .. }) => break,
                            Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
        })
        .await;

        self.recompute_classic_state();
        Ok(found.into_values().collect())
    }

    /// Fetch the Bluetooth Classic friendly name of a discovered peer (`HCI_Remote_Name_Request`, `0x0419`).
    ///
    /// Strictly cancels the controller-side request (`0x041A`) and drains `RemoteNameRequestComplete`
    /// on timeout or discovery cancellation so the baseband is not left paging into a later
    /// `HCI_Create_Connection` (`0x0405`).
    pub async fn remote_name_request(
        &self,
        addr: BdAddr,
        page_scan_rep_mode: u8,
        clock_offset: u16,
        timeout: Duration,
    ) -> BtResult<Option<String>> {
        {
            let _scan_guard = self.ble_scan_lock.lock().await;
            self.stop_ble_passive_scan_locked().await?;
        }
        let mut rx = self.subscribe_events();
        let mut cancel_rx = self.discovery_cancel_tx.subscribe();
        if let Ok(mut s) = self.state.write() {
            s.remote_name_target = Some(addr);
        }
        let mut params = Vec::with_capacity(10);
        params.extend_from_slice(&addr.to_le_bytes());
        params.push(page_scan_rep_mode);
        params.push(0x00); // Reserved
        params.extend_from_slice(&clock_offset.to_le_bytes());
        if let Err(err) = self
            .cmd
            .send_command_status(opcodes::REMOTE_NAME_REQUEST, params)
            .await
        {
            if let Ok(mut s) = self.state.write() {
                if s.remote_name_target == Some(addr) {
                    s.remote_name_target = None;
                }
            }
            return Err(err);
        }

        let wait_res = tokio::time::timeout(timeout, async {
            loop {
                tokio::select! {
                    biased;
                    changed = cancel_rx.changed() => {
                        if changed.is_ok() {
                            return None;
                        }
                    }
                    ev = rx.recv() => {
                        match ev {
                            Ok(ParsedHciEvent::RemoteNameRequestComplete {
                                addr: ev_addr,
                                name,
                                ..
                            }) if ev_addr == addr => return Some(name),
                            Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(_) => return None,
                        }
                    }
                }
            }
        })
        .await;

        match wait_res {
            Ok(Some(name)) => {
                if let Ok(mut s) = self.state.write() {
                    if s.remote_name_target == Some(addr) {
                        s.remote_name_target = None;
                    }
                }
                Ok(name)
            }
            Ok(None) | Err(_) => {
                self.cancel_rnr_and_drain(addr, &mut rx).await;
                Ok(None)
            }
        }
    }

    /// Initiate a Classic ACL connection (`0x0405`), strictly stopping BLE passive scan first.
    ///
    /// Also handles incoming `ConnectionRequest` adoption if `peer` initiates simultaneously.
    pub async fn create_connection(
        &self,
        peer: BdAddr,
        timeout: Duration,
    ) -> BtResult<ConnectionInfo> {
        // The peer may already be linked: AirPods page their last host on their own, and the
        // incoming-adoption policy accepts that even when nothing here is waiting for it.
        // Paging again would fail with `0x0B (Connection Already Exists)` until the link drops.
        if let Some(info) = self.existing_connection(peer) {
            debug!(%peer, handle = info.handle, "adopting existing ACL instead of paging");
            return Ok(info);
        }
        // Cancel any active Classic Inquiry or Remote Name Request so `Create_Connection` isn't
        // rejected with `0x0C (Command Disallowed)`.
        let has_pending_discovery = self.classic_state() == ClassicActivityState::Inquiring
            || self
                .state
                .read()
                .map(|s| s.remote_name_target.is_some())
                .unwrap_or(false);
        if has_pending_discovery {
            self.cancel_pending_discovery().await;
        }
        let mut rx = self.subscribe_events();
        {
            let _scan_guard = self.ble_scan_lock.lock().await;
            self.stop_ble_passive_scan_locked().await?;
            if let Ok(mut s) = self.state.write() {
                s.classic_state = ClassicActivityState::Paging;
                s.paging_target = Some(peer);
                s.adopting_peer = None;
            }
        }

        // Packet types: DM1 | DH1 | DM3 | DH3 | DM5 | DH5 (`0xCC18`), R1 page scan, allow role switch = 1.
        let mut params = Vec::with_capacity(13);
        params.extend_from_slice(&peer.to_le_bytes());
        params.extend_from_slice(&0xCC18u16.to_le_bytes());
        params.push(0x01); // Page_Scan_Repetition_Mode R1
        params.push(0x00); // Reserved
        params.extend_from_slice(&0x0000u16.to_le_bytes()); // Clock offset
        params.push(0x01); // Allow Role Switch

        let mut send_res = self
            .cmd
            .send_command_status(opcodes::CREATE_CONNECTION, params.clone())
            .await;
        if matches!(
            &send_res,
            Err(BtError::HciCommandFailed {
                opcode: opcodes::CREATE_CONNECTION,
                status: 0x0C,
                ..
            })
        ) {
            // Controller rejected Create_Connection with `0x0C (Command Disallowed)` — typically a
            // lingering BR/EDR Inquiry or Remote Name Request on Barrot/Realtek dongles. Cancel
            // any pending discovery, pause briefly for baseband teardown, and retry once.
            debug!(
                %peer,
                "CreateConnection returned 0x0C (Command Disallowed); cancelling pending discovery and retrying once"
            );
            self.cancel_pending_discovery().await;
            {
                let _scan_guard = self.ble_scan_lock.lock().await;
                let _ = self.stop_ble_passive_scan_locked().await;
                if let Ok(mut s) = self.state.write() {
                    s.classic_state = ClassicActivityState::Paging;
                    s.paging_target = Some(peer);
                    s.adopting_peer = None;
                }
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
            send_res = self
                .cmd
                .send_command_status(opcodes::CREATE_CONNECTION, params)
                .await;
        }

        if let Err(err) = send_res {
            // When the AirPods initiate an incoming reconnection at the same instant we page,
            // the controller rejects our outbound CreateConnection with `0x0B` while our event
            // loop adopts the incoming link; wait briefly for that ConnectionComplete.
            let already_exists = matches!(
                &err,
                BtError::HciCommandFailed {
                    opcode: opcodes::CREATE_CONNECTION,
                    status: 0x0B,
                    ..
                }
            );
            if already_exists {
                let adopted = tokio::time::timeout(Duration::from_secs(3), async {
                    loop {
                        match rx.recv().await {
                            Ok(ParsedHciEvent::ConnectionComplete {
                                status: 0x00,
                                handle,
                                addr,
                                link_type,
                                encryption_enabled,
                            }) if addr == peer => {
                                return Some(ConnectionInfo {
                                    handle,
                                    addr,
                                    link_type,
                                    encryption_enabled,
                                });
                            }
                            Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(_) => return None,
                        }
                    }
                })
                .await;
                if let Ok(mut s) = self.state.write() {
                    s.paging_target = None;
                    if s.adopting_peer == Some(peer) {
                        s.adopting_peer = None;
                    }
                }
                if let Ok(Some(info)) = adopted {
                    self.recompute_classic_state();
                    return Ok(info);
                }
                if let Some(info) = self.existing_connection(peer) {
                    self.recompute_classic_state();
                    return Ok(info);
                }
            }
            if let Ok(mut s) = self.state.write() {
                s.paging_target = None;
                if s.adopting_peer == Some(peer) {
                    s.adopting_peer = None;
                }
            }
            self.recompute_classic_state();
            return Err(err);
        }

        let mut skipped_adoption_cancel = false;
        let wait_res = tokio::time::timeout(timeout, async {
            loop {
                match rx.recv().await {
                    Ok(ParsedHciEvent::ConnectionComplete {
                        status,
                        handle,
                        addr,
                        link_type,
                        encryption_enabled,
                    }) if addr == peer => {
                        if status == 0x00 {
                            return Ok(ConnectionInfo {
                                handle,
                                addr,
                                link_type,
                                encryption_enabled,
                            });
                        }
                        if !skipped_adoption_cancel
                            && self
                                .state
                                .read()
                                .map(|s| s.adopting_peer == Some(peer))
                                .unwrap_or(false)
                        {
                            skipped_adoption_cancel = true;
                            if let Ok(mut s) = self.state.write() {
                                if s.adopting_peer == Some(peer) {
                                    s.adopting_peer = None;
                                }
                            }
                            debug!(
                                %peer,
                                status = format_args!("0x{status:02X}"),
                                "ignoring cancelled outbound ConnectionComplete while adopting incoming ConnectionRequest"
                            );
                            continue;
                        }
                        return Err(BtError::hci_status(opcodes::CREATE_CONNECTION, status));
                    }
                    Ok(_) => continue,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => {
                        return Err(BtError::ChannelClosed(
                            "HCI event channel closed while awaiting ConnectionComplete".into(),
                        ))
                    }
                }
            }
        })
        .await;

        if let Ok(mut s) = self.state.write() {
            s.paging_target = None;
            if s.adopting_peer == Some(peer) {
                s.adopting_peer = None;
            }
        }

        match wait_res {
            Ok(Ok(info)) => Ok(info),
            Ok(Err(e)) => {
                self.recompute_classic_state();
                Err(e)
            }
            Err(_) => {
                let _ = self.create_connection_cancel(peer).await;
                // Wait briefly for the controller's matching ConnectionComplete event so
                // subsequent HCI_Create_Connection / LE_Set_Scan_Enable calls do not collide
                // with `0x0B (Connection Already Exists)` on Barrot/Realtek dongles.
                let drain = tokio::time::timeout(Duration::from_millis(1_500), async {
                    loop {
                        match rx.recv().await {
                            Ok(ParsedHciEvent::ConnectionComplete {
                                status,
                                handle,
                                addr,
                                link_type,
                                encryption_enabled,
                            }) if addr == peer => {
                                return (status == 0x00).then_some(ConnectionInfo {
                                    handle,
                                    addr,
                                    link_type,
                                    encryption_enabled,
                                });
                            }
                            Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(_) => return None,
                        }
                    }
                })
                .await;
                self.recompute_classic_state();
                if let Ok(Some(info)) = drain {
                    return Ok(info);
                }
                Err(BtError::Timeout(format!(
                    "CreateConnection to {peer} timed out after {timeout:?}"
                )))
            }
        }
    }

    /// The live ACL to `peer`, if the controller already has one.
    pub fn existing_connection(&self, peer: BdAddr) -> Option<ConnectionInfo> {
        let s = self.state.read().ok()?;
        let &(handle, link_type) = s.active_peers.get(&peer)?;
        Some(ConnectionInfo {
            handle,
            addr: peer,
            link_type,
            encryption_enabled: s.encrypted_handles.contains(&handle),
        })
    }

    /// Cancel an in-progress `HCI_Create_Connection` (`0x0408`).
    pub async fn create_connection_cancel(&self, peer: BdAddr) -> BtResult<()> {
        self.cmd
            .send_command_complete(
                opcodes::CREATE_CONNECTION_CANCEL,
                peer.to_le_bytes().to_vec(),
            )
            .await?;
        if let Ok(mut s) = self.state.write() {
            if s.paging_target == Some(peer) {
                s.paging_target = None;
            }
        }
        self.recompute_classic_state();
        Ok(())
    }

    /// Explicitly accept an incoming `ConnectionRequest` (`0x0409`). `role = 0x00` Central, `0x01` Peripheral.
    pub async fn accept_connection_request(&self, peer: BdAddr, role: u8) -> BtResult<()> {
        self.stop_ble_passive_scan().await?;
        let mut params = Vec::with_capacity(7);
        params.extend_from_slice(&peer.to_le_bytes());
        params.push(role);
        self.cmd
            .send_command_status(opcodes::ACCEPT_CONNECTION_REQUEST, params)
            .await
    }

    /// Reject an incoming `ConnectionRequest` (`0x040A`).
    pub async fn reject_connection_request(&self, peer: BdAddr, reason: u8) -> BtResult<()> {
        let mut params = Vec::with_capacity(7);
        params.extend_from_slice(&peer.to_le_bytes());
        params.push(reason);
        self.cmd
            .send_command_status(opcodes::REJECT_CONNECTION_REQUEST, params)
            .await
    }

    /// Disconnect an ACL handle (`0x0406`). Reason `0x13` = Remote User Terminated Connection.
    pub async fn disconnect(&self, handle: u16, reason: u8) -> BtResult<()> {
        let mut params = Vec::with_capacity(3);
        params.extend_from_slice(&(handle & 0x0FFF).to_le_bytes());
        params.push(reason);
        self.cmd
            .send_command_status(opcodes::DISCONNECT, params)
            .await
    }

    /// Trigger BR/EDR authentication / SSP pairing (`0x0411`) and await `AuthenticationComplete`.
    pub async fn authenticate(&self, handle: u16, timeout: Duration) -> BtResult<()> {
        let mut rx = self.subscribe_events();
        self.cmd
            .send_command_status(
                opcodes::AUTHENTICATION_REQUESTED,
                (handle & 0x0FFF).to_le_bytes().to_vec(),
            )
            .await?;

        tokio::time::timeout(timeout, async {
            loop {
                match rx.recv().await {
                    Ok(ParsedHciEvent::AuthenticationComplete {
                        status,
                        handle: ev_handle,
                    }) if ev_handle == (handle & 0x0FFF) => {
                        return if status == 0x00 {
                            Ok(())
                        } else {
                            Err(BtError::hci_status(
                                opcodes::AUTHENTICATION_REQUESTED,
                                status,
                            ))
                        };
                    }
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => {
                        return Err(BtError::ChannelClosed(
                            "event channel closed during authentication".into(),
                        ))
                    }
                }
            }
        })
        .await
        .map_err(|_| BtError::Timeout("AuthenticationComplete timed out".into()))?
    }

    /// Enable or disable link-layer encryption (`0x0413`), await `EncryptionChange`, and
    /// when enabling enforce that encryption is active with >= `MIN_ENCRYPTION_KEY_SIZE_OCTETS`.
    pub async fn set_connection_encryption(
        &self,
        handle: u16,
        enable: bool,
        timeout: Duration,
    ) -> BtResult<bool> {
        let h = handle & 0x0FFF;
        if let Ok(mut s) = self.state.write() {
            if let Some(cancel) = s.enc_verify_cancels.remove(&h) {
                let _ = cancel.send(());
            }
            if enable {
                s.host_encrypting_handles.insert(h);
            } else {
                s.encrypted_handles.remove(&h);
                s.verified_encrypted_handles.remove(&h);
                s.bump_enc_generation(h);
            }
        }
        let _host_enc_guard = enable.then(|| HostEncryptGuard {
            state: self.state.clone(),
            handle: h,
        });
        let mut rx = self.subscribe_events();
        let mut params = Vec::with_capacity(3);
        params.extend_from_slice(&h.to_le_bytes());
        params.push(u8::from(enable));
        self.cmd
            .send_command_status(opcodes::SET_CONNECTION_ENCRYPTION, params)
            .await?;

        let active = tokio::time::timeout(timeout, async {
            loop {
                match rx.recv().await {
                    Ok(ParsedHciEvent::EncryptionChange {
                        status,
                        handle: ev_handle,
                        enabled,
                    }) if ev_handle == h => {
                        return if status == 0x00 {
                            Ok(enabled != 0)
                        } else {
                            Err(BtError::hci_status(
                                opcodes::SET_CONNECTION_ENCRYPTION,
                                status,
                            ))
                        };
                    }
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => {
                        return Err(BtError::ChannelClosed(
                            "event channel closed during encryption change".into(),
                        ))
                    }
                }
            }
        })
        .await
        .map_err(|_| BtError::Timeout("EncryptionChange timed out".into()))??;

        if enable {
            if !active {
                let _ = self.disconnect(h, 0x05).await;
                return Err(BtError::Protocol(
                    "Bluetooth controller reported link encryption disabled after enable request"
                        .into(),
                ));
            }
            self.verify_encryption_strength(h).await?;
        }
        Ok(active)
    }

    /// `HCI_IO_Capability_Request_Reply` (`0x042B`) — defaults to Just Works (`NoInputNoOutput`, `NoOob`, `GeneralBonding`).
    pub async fn io_capability_request_reply(
        &self,
        peer: BdAddr,
        io_cap: u8,
        oob_present: u8,
        auth_req: u8,
    ) -> BtResult<()> {
        let mut params = Vec::with_capacity(9);
        params.extend_from_slice(&peer.to_le_bytes());
        params.push(io_cap);
        params.push(oob_present);
        params.push(auth_req);
        self.cmd
            .send_command_complete(opcodes::IO_CAPABILITY_REQUEST_REPLY, params)
            .await?;
        Ok(())
    }

    /// `HCI_User_Confirmation_Request_Reply` (`0x042C`).
    pub async fn user_confirmation_request_reply(&self, peer: BdAddr) -> BtResult<()> {
        self.cmd
            .send_command_complete(
                opcodes::USER_CONFIRMATION_REQUEST_REPLY,
                peer.to_le_bytes().to_vec(),
            )
            .await?;
        Ok(())
    }

    /// `HCI_Link_Key_Request_Reply` (`0x040B`).
    pub async fn link_key_request_reply(&self, peer: BdAddr, key: LinkKey) -> BtResult<()> {
        let mut params = Vec::with_capacity(22);
        params.extend_from_slice(&peer.to_le_bytes());
        params.extend_from_slice(key.as_bytes());
        self.cmd
            .send_command_complete(opcodes::LINK_KEY_REQUEST_REPLY, params)
            .await?;
        Ok(())
    }

    /// `HCI_Link_Key_Request_Negative_Reply` (`0x040C`).
    pub async fn link_key_request_negative_reply(&self, peer: BdAddr) -> BtResult<()> {
        self.cmd
            .send_command_complete(
                opcodes::LINK_KEY_REQUEST_NEGATIVE_REPLY,
                peer.to_le_bytes().to_vec(),
            )
            .await?;
        Ok(())
    }

    /// `HCI_Read_RSSI` (`0x1405`) -> signed RSSI in dBm.
    pub async fn read_rssi(&self, handle: u16) -> BtResult<i8> {
        let ret = self
            .cmd
            .send_command_complete(opcodes::READ_RSSI, (handle & 0x0FFF).to_le_bytes().to_vec())
            .await?;
        if ret.len() < 4 {
            return Err(BtError::Protocol("short ReadRssi response".into()));
        }
        Ok(ret[3] as i8)
    }

    /// `HCI_Read_Link_Quality` (`0x1403`) -> `0..=255`.
    pub async fn read_link_quality(&self, handle: u16) -> BtResult<u8> {
        let ret = self
            .cmd
            .send_command_complete(
                opcodes::READ_LINK_QUALITY,
                (handle & 0x0FFF).to_le_bytes().to_vec(),
            )
            .await?;
        if ret.len() < 4 {
            return Err(BtError::Protocol("short ReadLinkQuality response".into()));
        }
        Ok(ret[3])
    }

    /// `HCI_Read_AFH_Channel_Map` (`0x1406`) -> `(afh_mode, 10-byte 79-channel map)`.
    pub async fn read_afh_channel_map(&self, handle: u16) -> BtResult<(u8, [u8; 10])> {
        let ret = self
            .cmd
            .send_command_complete(
                opcodes::READ_AFH_CHANNEL_MAP,
                (handle & 0x0FFF).to_le_bytes().to_vec(),
            )
            .await?;
        if ret.len() < 14 {
            return Err(BtError::Protocol("short ReadAfhChannelMap response".into()));
        }
        let mut map = [0u8; 10];
        map.copy_from_slice(&ret[4..14]);
        Ok((ret[3], map))
    }

    /// Start passive BLE 1M PHY scanning (30 ms window / 100 ms interval) ONLY when Classic is strictly idle.
    ///
    /// Attempts Extended Scanning (`0x2041`/`0x2042`) first and automatically falls back to Legacy
    /// Scanning (`0x200B`/`0x200C`) if the controller rejects the extended commands.
    /// Returns `Err(BtError::InvalidState)` if Classic inquiry, paging, connection, or streaming is active!
    pub async fn start_ble_passive_scan(&self) -> BtResult<BleScanMode> {
        let _scan_guard = self.ble_scan_lock.lock().await;
        let (classic_state, current_scan) = {
            let s = self
                .state
                .read()
                .map_err(|_| BtError::InvalidState("HCI state lock poisoned".into()))?;
            (s.classic_state, s.ble_scan_mode)
        };

        if classic_state != ClassicActivityState::Idle {
            return Err(BtError::InvalidState(format!(
                "BLE passive scan refused: Classic radio is not idle ({classic_state:?})"
            )));
        }

        if current_scan != BleScanMode::Stopped {
            return Ok(current_scan);
        }

        // Try Extended Scan first: own_addr=0x00 (Public), filter=0x00 (All), PHYs=0x01 (LE 1M),
        // scan_type=0x00 (Passive), interval=0x00A0 (100 ms), window=0x0030 (30 ms).
        let mut ext_params = Vec::with_capacity(8);
        ext_params.push(0x00); // Own_Address_Type = Public
        ext_params.push(0x00); // Scanning_Filter_Policy = Accept all
        ext_params.push(0x01); // Scanning_PHYs = LE 1M PHY
        ext_params.push(0x00); // Scan_Type = Passive
        ext_params.extend_from_slice(&BLE_SCAN_INTERVAL_100MS.to_le_bytes());
        ext_params.extend_from_slice(&BLE_SCAN_WINDOW_30MS.to_le_bytes());

        let ext_ok = match self
            .cmd
            .send_command_complete(opcodes::LE_SET_EXTENDED_SCAN_PARAMETERS, ext_params)
            .await
        {
            Ok(_) => {
                // Enable=1, Filter_Duplicates=0 (need RSSI updates for proximity smoothing!), Duration=0, Period=0
                let ext_en = vec![0x01, 0x00, 0x00, 0x00, 0x00, 0x00];
                self.cmd
                    .send_command_complete(opcodes::LE_SET_EXTENDED_SCAN_ENABLE, ext_en)
                    .await
                    .is_ok()
            }
            Err(BtError::HciCommandFailed { opcode, status, .. }) => {
                debug!(
                    opcode = format_args!("0x{opcode:04X}"),
                    status = format_args!("0x{status:02X}"),
                    "LE Extended Scan unsupported by controller; falling back to legacy LE scan"
                );
                false
            }
            Err(e) => return Err(e),
        };

        let enabled_mode = if ext_ok {
            BleScanMode::Extended
        } else {
            // Legacy fallback: scan_type=0x00 (Passive), interval=100ms, window=30ms, own_addr=0, filter=0.
            let mut leg_params = Vec::with_capacity(7);
            leg_params.push(0x00); // Passive
            leg_params.extend_from_slice(&BLE_SCAN_INTERVAL_100MS.to_le_bytes());
            leg_params.extend_from_slice(&BLE_SCAN_WINDOW_30MS.to_le_bytes());
            leg_params.push(0x00); // Own_Address_Type = Public
            leg_params.push(0x00); // Scanning_Filter_Policy = Accept all

            self.cmd
                .send_command_complete(opcodes::LE_SET_SCAN_PARAMETERS, leg_params)
                .await?;
            self.cmd
                .send_command_complete(opcodes::LE_SET_SCAN_ENABLE, vec![0x01, 0x00])
                .await?;
            BleScanMode::Legacy
        };

        // Re-verify Classic remained Idle while the scan enable commands were in flight
        // (e.g., an asynchronous incoming ConnectionComplete could have arrived).
        let raced_classic = {
            let mut s = self
                .state
                .write()
                .map_err(|_| BtError::InvalidState("HCI state lock poisoned".into()))?;
            if s.classic_state != ClassicActivityState::Idle {
                Some(s.classic_state)
            } else {
                s.ble_scan_mode = enabled_mode;
                None
            }
        };

        if let Some(non_idle) = raced_classic {
            let _ = stop_ble_scan_via_client(&self.cmd, enabled_mode).await;
            return Err(BtError::InvalidState(format!(
                "BLE passive scan aborted: Classic radio became active ({non_idle:?})"
            )));
        }

        Ok(enabled_mode)
    }

    /// Stop BLE passive scanning if currently running (no-op if already stopped).
    pub async fn stop_ble_passive_scan(&self) -> BtResult<()> {
        let _scan_guard = self.ble_scan_lock.lock().await;
        self.stop_ble_passive_scan_locked().await
    }

    async fn stop_ble_passive_scan_locked(&self) -> BtResult<()> {
        let mode = self.ble_scan_mode();
        match mode {
            BleScanMode::Stopped => return Ok(()),
            BleScanMode::Extended => {
                let _ = self
                    .cmd
                    .send_command_complete(
                        opcodes::LE_SET_EXTENDED_SCAN_ENABLE,
                        vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                    )
                    .await;
            }
            BleScanMode::Legacy => {
                let _ = self
                    .cmd
                    .send_command_complete(opcodes::LE_SET_SCAN_ENABLE, vec![0x00, 0x00])
                    .await;
            }
        }
        if let Ok(mut s) = self.state.write() {
            s.ble_scan_mode = BleScanMode::Stopped;
        }
        Ok(())
    }

    /// Send an HCI ACL packet and record its transmit timestamp in [`LinkMonitor`].
    pub async fn send_acl(
        &self,
        handle: u16,
        pb_flag: PacketBoundaryFlag,
        payload: Vec<u8>,
    ) -> BtResult<()> {
        let clean_handle = handle & 0x0FFF;
        let acquired_credit = self.acl_flow.acquire(clean_handle).await?;
        let sent_at = Instant::now();
        self.link_monitor.record_acl_sent_at(clean_handle, sent_at);
        let res = self
            .transport
            .send_acl(HciAclPacket::new(clean_handle, pb_flag, payload))
            .await;
        if res.is_err() {
            self.link_monitor
                .cancel_last_acl_sent(clean_handle, sent_at);
            if acquired_credit {
                self.acl_flow.release_failed_send(clean_handle);
            }
        }
        res
    }

    fn recompute_classic_state(&self) {
        if let Ok(mut s) = self.state.write() {
            recompute_classic_state_locked(&mut s);
        }
    }
}

fn recompute_classic_state_locked(s: &mut SharedState) {
    if !s.active_handles.is_empty() {
        if s.classic_state != ClassicActivityState::Streaming {
            s.classic_state = ClassicActivityState::Connected;
        }
    } else if s.paging_target.is_some() {
        s.classic_state = ClassicActivityState::Paging;
    } else {
        s.classic_state = ClassicActivityState::Idle;
    }
}

fn merge_inquiry_device(found: &mut HashMap<BdAddr, InquiryDevice>, dev: InquiryDevice) {
    found
        .entry(dev.addr)
        .and_modify(|existing| {
            if dev.name.is_some() {
                existing.name = dev.name.clone();
            }
            if dev.rssi.is_some() {
                existing.rssi = dev.rssi;
            }
            if !dev.eir_raw.is_empty() {
                existing.eir_raw = dev.eir_raw.clone();
            }
        })
        .or_insert(dev);
}

#[allow(clippy::too_many_arguments)]
fn spawn_rx_dispatcher(
    transport: Arc<dyn HciTransport>,
    cmd: HciCmdClient,
    pending: Arc<Mutex<HashMap<u16, oneshot::Sender<CommandReply>>>>,
    state: Arc<RwLock<SharedState>>,
    ble_scan_lock: Arc<Mutex<()>>,
    keystore: Option<KeyStore>,
    link_monitor: Arc<LinkMonitor>,
    acl_flow: Arc<AclFlowControl>,
    events_tx: broadcast::Sender<ParsedHciEvent>,
    acl_tx: mpsc::Sender<HciAclPacket>,
    ble_tx: mpsc::Sender<BleAdvReport>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let packet = match transport.recv().await {
                Ok(pkt) => pkt,
                Err(e) => {
                    debug!("HCI RX loop terminating: {e}");
                    return;
                }
            };

            match packet {
                HciRxPacket::Acl(acl) => match acl_tx.try_send(acl) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(dropped)) => {
                        warn!(
                            handle = dropped.handle,
                            len = dropped.payload.len(),
                            "HCI ACL RX queue full; dropping ACL packet to prevent dispatcher deadlock"
                        );
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        trace!("HCI ACL receiver dropped; discarding incoming ACL packet");
                    }
                },
                HciRxPacket::Event(raw_ev) => {
                    let parsed = parse_hci_event(&raw_ev);
                    handle_parsed_event(
                        parsed,
                        &cmd,
                        &pending,
                        &state,
                        &ble_scan_lock,
                        keystore.as_ref(),
                        &link_monitor,
                        &acl_flow,
                        &events_tx,
                        &ble_tx,
                    )
                    .await;
                }
            }
        }
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_parsed_event(
    parsed: ParsedHciEvent,
    cmd: &HciCmdClient,
    pending: &Arc<Mutex<HashMap<u16, oneshot::Sender<CommandReply>>>>,
    state: &Arc<RwLock<SharedState>>,
    ble_scan_lock: &Arc<Mutex<()>>,
    keystore: Option<&KeyStore>,
    link_monitor: &Arc<LinkMonitor>,
    acl_flow: &Arc<AclFlowControl>,
    events_tx: &broadcast::Sender<ParsedHciEvent>,
    ble_tx: &mpsc::Sender<BleAdvReport>,
) {
    match &parsed {
        ParsedHciEvent::CommandComplete {
            opcode,
            return_params,
            ..
        } => {
            if let Some(tx) = pending.lock().await.remove(opcode) {
                let _ = tx.send(CommandReply::Complete(return_params.clone()));
            }
        }
        ParsedHciEvent::CommandStatus { status, opcode, .. } => {
            if let Some(tx) = pending.lock().await.remove(opcode) {
                let _ = tx.send(CommandReply::Status(*status));
            }
        }
        ParsedHciEvent::NumberOfCompletedPackets(entries) => {
            for &(handle, count) in entries {
                link_monitor.record_acl_completed(handle, count);
                acl_flow.on_completed_packets(handle & 0x0FFF, count);
            }
        }
        ParsedHciEvent::HardwareError { code } => {
            warn!(
                code = format_args!("0x{code:02X}"),
                "HCI Hardware_Error event from controller"
            );
        }
        ParsedHciEvent::RoleChange {
            status,
            addr,
            new_role,
        } => {
            tracing::info!(
                %addr,
                status = format_args!("0x{status:02X}"),
                role = match new_role {
                    0x00 => "central",
                    0x01 => "peripheral",
                    _ => "unknown",
                },
                "HCI Role_Change event"
            );
        }
        ParsedHciEvent::ModeChange {
            status,
            handle,
            current_mode,
            interval,
        } => {
            tracing::info!(
                handle,
                status = format_args!("0x{status:02X}"),
                mode = match current_mode {
                    0x00 => "active",
                    0x01 => "hold",
                    0x02 => "sniff",
                    _ => "unknown",
                },
                interval_slots = interval,
                "HCI Mode_Change event"
            );
        }
        ParsedHciEvent::Unknown(ev) => match ev.event_code {
            events::DATA_BUFFER_OVERFLOW | events::FLUSH_OCCURRED | events::MAX_SLOTS_CHANGE => {
                debug!(
                    event_code = format_args!("0x{:02X}", ev.event_code),
                    len = ev.params.len(),
                    params = format_args!("{:02X?}", &ev.params[..ev.params.len().min(16)]),
                    "HCI controller link event"
                );
            }
            _ => {
                tracing::info!(
                    event_code = format_args!("0x{:02X}", ev.event_code),
                    len = ev.params.len(),
                    params = format_args!("{:02X?}", &ev.params[..ev.params.len().min(16)]),
                    "HCI event (unhandled)"
                );
            }
        },
        ParsedHciEvent::ConnectionComplete {
            status,
            handle,
            addr,
            link_type,
            encryption_enabled,
        } => {
            let h = *handle & 0x0FFF;
            if *status == 0x00 {
                let verify_job = if let Ok(mut s) = state.write() {
                    s.active_handles.insert(h);
                    s.alloc_conn_epoch(h);
                    if *link_type == 0x01 {
                        s.active_peers.insert(*addr, (h, *link_type));
                    }
                    s.paging_target = None;
                    if s.classic_state != ClassicActivityState::Streaming {
                        s.classic_state = ClassicActivityState::Connected;
                    }
                    // Clear any stale encryption verification carried by a reused handle.
                    s.verified_encrypted_handles.remove(&h);
                    let enc_gen = s.bump_enc_generation(h);
                    if *encryption_enabled {
                        s.encrypted_handles.insert(h);
                        if !s.host_encrypting_handles.contains(&h) {
                            let (cancel_tx, cancel_rx) = oneshot::channel();
                            if let Some(prev) = s.enc_verify_cancels.insert(h, cancel_tx) {
                                let _ = prev.send(());
                            }
                            Some((enc_gen, cancel_rx))
                        } else {
                            None
                        }
                    } else {
                        s.encrypted_handles.remove(&h);
                        if let Some(prev) = s.enc_verify_cancels.remove(&h) {
                            let _ = prev.send(());
                        }
                        None
                    }
                } else {
                    None
                };
                if let Some((enc_gen, cancel_rx)) = verify_job {
                    spawn_peer_encryption_key_size_check(
                        cmd.clone(),
                        state.clone(),
                        h,
                        enc_gen,
                        cancel_rx,
                    );
                }
            } else if let Ok(mut s) = state.write() {
                if s.adopting_peer == Some(*addr) {
                    // Outbound paging cancel during simultaneous incoming ConnectionRequest adoption;
                    // stay in Paging until the accepted incoming link finishes.
                    s.classic_state = ClassicActivityState::Paging;
                } else {
                    s.paging_target = None;
                    recompute_classic_state_locked(&mut s);
                }
            }
        }
        ParsedHciEvent::DisconnectionComplete { status, handle, .. } => {
            if *status == 0x00 {
                let h = *handle & 0x0FFF;
                link_monitor.clear_handle(h);
                acl_flow.on_disconnect(h);
                if let Ok(mut s) = state.write() {
                    s.active_handles.remove(&h);
                    s.conn_epochs.remove(&h);
                    s.active_peers.retain(|_, (ph, _)| *ph != h);
                    s.encrypted_handles.remove(&h);
                    s.verified_encrypted_handles.remove(&h);
                    s.host_encrypting_handles.remove(&h);
                    s.clear_enc_generation(h);
                    if let Some(cancel) = s.enc_verify_cancels.remove(&h) {
                        let _ = cancel.send(());
                    }
                    recompute_classic_state_locked(&mut s);
                }
            }
        }
        ParsedHciEvent::EncryptionChange {
            status,
            handle,
            enabled,
        } => {
            let h = *handle & 0x0FFF;
            if *status == 0x00 && *enabled != 0 {
                let verify_job = if let Ok(mut s) = state.write() {
                    // Require fresh key-size verification on every EncryptionChange (including key refresh).
                    s.verified_encrypted_handles.remove(&h);
                    let enc_gen = s.bump_enc_generation(h);
                    s.encrypted_handles.insert(h);
                    if !s.host_encrypting_handles.contains(&h) {
                        let (cancel_tx, cancel_rx) = oneshot::channel();
                        if let Some(prev) = s.enc_verify_cancels.insert(h, cancel_tx) {
                            let _ = prev.send(());
                        }
                        Some((enc_gen, cancel_rx))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((enc_gen, cancel_rx)) = verify_job {
                    spawn_peer_encryption_key_size_check(
                        cmd.clone(),
                        state.clone(),
                        h,
                        enc_gen,
                        cancel_rx,
                    );
                }
            } else {
                let was_encrypted = state
                    .write()
                    .map(|mut s| {
                        if let Some(cancel) = s.enc_verify_cancels.remove(&h) {
                            let _ = cancel.send(());
                        }
                        s.bump_enc_generation(h);
                        s.verified_encrypted_handles.remove(&h);
                        s.encrypted_handles.remove(&h)
                    })
                    .unwrap_or(false);
                if was_encrypted {
                    warn!(
                        handle = h,
                        status = *status,
                        enabled = *enabled,
                        "Bluetooth baseband encryption disabled mid-session; terminating ACL link"
                    );
                    let cmd_clone = cmd.clone();
                    tokio::spawn(async move {
                        let mut params = Vec::with_capacity(3);
                        params.extend_from_slice(&h.to_le_bytes());
                        params.push(0x05); // Authentication Failure
                        if let Err(e) = cmd_clone
                            .send_command_status(opcodes::DISCONNECT, params)
                            .await
                        {
                            warn!("failed to disconnect unencrypted handle 0x{h:04X}: {e}");
                        }
                    });
                }
            }
        }
        ParsedHciEvent::EncryptionKeyRefreshComplete { status, handle } => {
            let h = *handle & 0x0FFF;
            if *status == 0x00 {
                let verify_job = if let Ok(mut s) = state.write() {
                    s.verified_encrypted_handles.remove(&h);
                    let enc_gen = s.bump_enc_generation(h);
                    s.encrypted_handles.insert(h);
                    let (cancel_tx, cancel_rx) = oneshot::channel();
                    if let Some(prev) = s.enc_verify_cancels.insert(h, cancel_tx) {
                        let _ = prev.send(());
                    }
                    Some((enc_gen, cancel_rx))
                } else {
                    None
                };
                if let Some((enc_gen, cancel_rx)) = verify_job {
                    spawn_peer_encryption_key_size_check(
                        cmd.clone(),
                        state.clone(),
                        h,
                        enc_gen,
                        cancel_rx,
                    );
                }
            } else {
                if let Ok(mut s) = state.write() {
                    if let Some(cancel) = s.enc_verify_cancels.remove(&h) {
                        let _ = cancel.send(());
                    }
                    s.bump_enc_generation(h);
                    s.verified_encrypted_handles.remove(&h);
                    s.encrypted_handles.remove(&h);
                }
                warn!(
                    handle = h,
                    status = *status,
                    "Bluetooth encryption key refresh failed; terminating ACL link"
                );
                let cmd_clone = cmd.clone();
                tokio::spawn(async move {
                    let mut params = Vec::with_capacity(3);
                    params.extend_from_slice(&h.to_le_bytes());
                    params.push(0x05); // Authentication Failure
                    if let Err(e) = cmd_clone
                        .send_command_status(opcodes::DISCONNECT, params)
                        .await
                    {
                        warn!(
                            "failed to disconnect handle 0x{h:04X} after EncryptionKeyRefreshComplete failure: {e}"
                        );
                    }
                });
            }
        }
        ParsedHciEvent::InquiryComplete { .. } => {
            if let Ok(mut s) = state.write() {
                if s.classic_state == ClassicActivityState::Inquiring {
                    s.classic_state = if s.active_handles.is_empty() {
                        ClassicActivityState::Idle
                    } else {
                        ClassicActivityState::Connected
                    };
                }
            }
        }
        ParsedHciEvent::RemoteNameRequestComplete { addr, .. } => {
            if let Ok(mut s) = state.write() {
                if s.remote_name_target == Some(*addr) {
                    s.remote_name_target = None;
                }
                recompute_classic_state_locked(&mut s);
            }
        }
        ParsedHciEvent::ConnectionRequest {
            addr, link_type, ..
        } => {
            // Only handle ACL connections (link_type == 0x01).
            if *link_type == 0x01 {
                let (should_accept, was_paging_same) = state
                    .write()
                    .map(|mut s| {
                        let same_page = s.paging_target == Some(*addr);
                        let allow = same_page
                            || match &s.adoption_policy {
                                IncomingAdoptionPolicy::AcceptAll => true,
                                IncomingAdoptionPolicy::RejectAll => false,
                                IncomingAdoptionPolicy::AllowList(set) => set.contains(addr),
                            };
                        if allow && same_page {
                            s.adopting_peer = Some(*addr);
                        }
                        (allow, same_page)
                    })
                    .unwrap_or((false, false));

                let cmd_clone = cmd.clone();
                let state_clone = state.clone();
                let scan_lock_clone = ble_scan_lock.clone();
                let peer = *addr;
                tokio::spawn(async move {
                    if should_accept {
                        // Strictly stop any active BLE scan and transition Classic to Paging
                        // under `ble_scan_lock` so concurrent `start_ble_passive_scan` cannot race.
                        {
                            let _scan_guard = scan_lock_clone.lock().await;
                            let active_ble_mode = state_clone
                                .read()
                                .map(|s| s.ble_scan_mode)
                                .unwrap_or(BleScanMode::Stopped);
                            if active_ble_mode != BleScanMode::Stopped {
                                let _ = stop_ble_scan_via_client(&cmd_clone, active_ble_mode).await;
                                if let Ok(mut s) = state_clone.write() {
                                    s.ble_scan_mode = BleScanMode::Stopped;
                                }
                            }
                            if let Ok(mut s) = state_clone.write() {
                                s.classic_state = ClassicActivityState::Paging;
                            }
                        }
                        if was_paging_same {
                            let _ = cmd_clone
                                .send_command_complete(
                                    opcodes::CREATE_CONNECTION_CANCEL,
                                    peer.to_le_bytes().to_vec(),
                                )
                                .await;
                        }
                        let mut params = Vec::with_capacity(7);
                        params.extend_from_slice(&peer.to_le_bytes());
                        params.push(0x00); // Role = Central (preferred for A2DP Source)
                        if let Err(e) = cmd_clone
                            .send_command_status(opcodes::ACCEPT_CONNECTION_REQUEST, params)
                            .await
                        {
                            warn!("failed to accept incoming ConnectionRequest from {peer}: {e}");
                            if let Ok(mut s) = state_clone.write() {
                                if s.adopting_peer == Some(peer) {
                                    s.adopting_peer = None;
                                }
                                if was_paging_same && s.paging_target == Some(peer) {
                                    s.paging_target = None;
                                }
                                recompute_classic_state_locked(&mut s);
                            }
                        }
                    } else {
                        let mut params = Vec::with_capacity(7);
                        params.extend_from_slice(&peer.to_le_bytes());
                        params.push(0x0F); // Unacceptable BD_ADDR
                        let _ = cmd_clone
                            .send_command_status(opcodes::REJECT_CONNECTION_REQUEST, params)
                            .await;
                    }
                });
            }
        }
        ParsedHciEvent::IoCapabilityRequest { addr } => {
            let authorized = state
                .read()
                .map(|s| s.is_ssp_authorized(*addr))
                .unwrap_or(false);
            let cmd_clone = cmd.clone();
            let peer = *addr;
            tokio::spawn(async move {
                if authorized {
                    // SSP Just Works: NoInputNoOutput (0x03), OOB=0x00, General Bonding No-MITM (0x04).
                    let mut params = Vec::with_capacity(9);
                    params.extend_from_slice(&peer.to_le_bytes());
                    params.push(0x03);
                    params.push(0x00);
                    params.push(0x04);
                    if let Err(e) = cmd_clone
                        .send_command_complete(opcodes::IO_CAPABILITY_REQUEST_REPLY, params)
                        .await
                    {
                        warn!("SSP IO_Capability_Request_Reply failed for {peer}: {e}");
                    }
                } else {
                    warn!(peer = %peer, "rejecting unsolicited SSP IO_Capability_Request");
                    let mut params = Vec::with_capacity(7);
                    params.extend_from_slice(&peer.to_le_bytes());
                    params.push(0x18); // Pairing Not Allowed
                    let _ = cmd_clone
                        .send_command_complete(
                            opcodes::IO_CAPABILITY_REQUEST_NEGATIVE_REPLY,
                            params,
                        )
                        .await;
                }
            });
        }
        ParsedHciEvent::UserConfirmationRequest { addr, .. } => {
            let authorized = state
                .read()
                .map(|s| s.is_ssp_authorized(*addr))
                .unwrap_or(false);
            let cmd_clone = cmd.clone();
            let peer = *addr;
            tokio::spawn(async move {
                if authorized {
                    if let Err(e) = cmd_clone
                        .send_command_complete(
                            opcodes::USER_CONFIRMATION_REQUEST_REPLY,
                            peer.to_le_bytes().to_vec(),
                        )
                        .await
                    {
                        warn!("SSP User_Confirmation_Request_Reply failed for {peer}: {e}");
                    }
                } else {
                    warn!(peer = %peer, "rejecting unsolicited SSP User_Confirmation_Request");
                    let _ = cmd_clone
                        .send_command_complete(
                            opcodes::USER_CONFIRMATION_REQUEST_NEGATIVE_REPLY,
                            peer.to_le_bytes().to_vec(),
                        )
                        .await;
                }
            });
        }
        ParsedHciEvent::LinkKeyRequest { addr } => {
            // Always reply with a stored link key during reconnection even when
            // `ssp_auto_just_works` is `false` (which only gates new SSP pairing).
            let local_addr = state.read().map(|s| s.local_addr).unwrap_or(BdAddr::ZERO);
            let found_key = keystore
                .and_then(|ks| ks.get(local_addr, *addr))
                .filter(|r| r.key_type != LINK_KEY_TYPE_DEBUG_COMBINATION)
                .map(|r| r.key);
            let cmd_clone = cmd.clone();
            let peer = *addr;
            tokio::spawn(async move {
                match found_key {
                    Some(key) => {
                        let mut params = Vec::with_capacity(22);
                        params.extend_from_slice(&peer.to_le_bytes());
                        params.extend_from_slice(key.as_bytes());
                        if let Err(e) = cmd_clone
                            .send_command_complete(opcodes::LINK_KEY_REQUEST_REPLY, params)
                            .await
                        {
                            warn!("Link_Key_Request_Reply failed for {peer}: {e}");
                        }
                    }
                    None => {
                        if let Err(e) = cmd_clone
                            .send_command_complete(
                                opcodes::LINK_KEY_REQUEST_NEGATIVE_REPLY,
                                peer.to_le_bytes().to_vec(),
                            )
                            .await
                        {
                            warn!("Link_Key_Request_Negative_Reply failed for {peer}: {e}");
                        }
                    }
                }
            });
        }
        ParsedHciEvent::LinkKeyNotification {
            addr,
            key,
            key_type,
        } => {
            let authorized = state
                .read()
                .map(|s| s.is_ssp_authorized(*addr))
                .unwrap_or(false);
            if *key_type == LINK_KEY_TYPE_DEBUG_COMBINATION || !authorized {
                if *key_type == LINK_KEY_TYPE_DEBUG_COMBINATION {
                    warn!(
                        peer = %addr,
                        "refusing SSP Debug Combination Key (type 0x03); terminating active ACL link"
                    );
                } else {
                    warn!(
                        peer = %addr,
                        "refusing unsolicited LinkKeyNotification (peer not authorized for pairing); terminating active ACL link"
                    );
                }
                let active_handle = state.write().ok().and_then(|mut s| {
                    let h = s.active_peers.get(addr).map(|&(h, _)| h)?;
                    if let Some(cancel) = s.enc_verify_cancels.remove(&h) {
                        let _ = cancel.send(());
                    }
                    s.encrypted_handles.remove(&h);
                    s.verified_encrypted_handles.remove(&h);
                    s.bump_enc_generation(h);
                    Some(h)
                });
                if let Some(h) = active_handle {
                    let cmd_clone = cmd.clone();
                    tokio::spawn(async move {
                        let mut params = Vec::with_capacity(3);
                        params.extend_from_slice(&h.to_le_bytes());
                        params.push(0x05); // Authentication Failure
                        if let Err(e) = cmd_clone
                            .send_command_status(opcodes::DISCONNECT, params)
                            .await
                        {
                            warn!(
                                "failed to disconnect handle 0x{h:04X} after rejected LinkKeyNotification: {e}"
                            );
                        }
                    });
                }
            } else if let Some(ks) = keystore {
                let local_addr = state.read().map(|s| s.local_addr).unwrap_or(BdAddr::ZERO);
                if let Err(e) = ks.put(local_addr, *addr, *key, *key_type, None) {
                    warn!("failed to persist SSP link key for {addr}: {e}");
                } else {
                    debug!(local = %local_addr, peer = %addr, key_type, "persisted SSP link key");
                }
            }
        }
        ParsedHciEvent::BleAdvertisingReports(reports) => {
            for r in reports {
                let _ = ble_tx.try_send(r.clone());
            }
        }
        _ => {}
    }

    let _ = events_tx.send(parsed);
}

async fn stop_ble_scan_via_client(cmd: &HciCmdClient, mode: BleScanMode) -> BtResult<()> {
    match mode {
        BleScanMode::Stopped => Ok(()),
        BleScanMode::Extended => cmd
            .send_command_complete(
                opcodes::LE_SET_EXTENDED_SCAN_ENABLE,
                vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            )
            .await
            .map(|_| ()),
        BleScanMode::Legacy => cmd
            .send_command_complete(opcodes::LE_SET_SCAN_ENABLE, vec![0x00, 0x00])
            .await
            .map(|_| ()),
    }
}

fn spawn_peer_encryption_key_size_check(
    cmd: HciCmdClient,
    state: Arc<RwLock<SharedState>>,
    handle: u16,
    expected_gen: u64,
    mut cancel_rx: oneshot::Receiver<()>,
) {
    tokio::spawn(async move {
        if !matches!(
            cancel_rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ) || !state
            .read()
            .map(|s| {
                s.encrypted_handles.contains(&handle)
                    && s.enc_generations.get(&handle).copied() == Some(expected_gen)
            })
            .unwrap_or(false)
        {
            return;
        }

        let res = tokio::select! {
            biased;
            _ = &mut cancel_rx => return,
            r = cmd.send_command_complete(
                opcodes::READ_ENCRYPTION_KEY_SIZE,
                handle.to_le_bytes().to_vec(),
            ) => r,
        };

        let reject_reason = match res {
            Ok(ret) if ret.len() >= 4 => {
                let ret_handle = u16::from_le_bytes([ret[1], ret[2]]) & 0x0FFF;
                if ret_handle != handle {
                    Some(format!(
                        "ReadEncryptionKeySize handle mismatch (requested 0x{handle:04X}, got 0x{ret_handle:04X}) during peer-initiated encryption check; failing closed"
                    ))
                } else {
                    let key_size = ret[3];
                    if key_size < MIN_ENCRYPTION_KEY_SIZE_OCTETS {
                        Some(format!(
                            "rejecting downgraded peer-initiated Bluetooth encryption key size ({key_size} < {MIN_ENCRYPTION_KEY_SIZE_OCTETS}, KNOB defense)"
                        ))
                    } else {
                        None
                    }
                }
            }
            Ok(ret) => Some(format!(
                "short ReadEncryptionKeySize response ({} bytes) during peer-initiated encryption check; failing closed",
                ret.len()
            )),
            Err(e) => Some(format!(
                "ReadEncryptionKeySize check for peer-initiated encryption failed ({e}); failing closed"
            )),
        };

        let should_disconnect = if let Ok(mut s) = state.write() {
            if !matches!(
                cancel_rx.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ) || s.enc_generations.get(&handle).copied() != Some(expected_gen)
            {
                return;
            }
            s.enc_verify_cancels.remove(&handle);

            if reject_reason.is_some() {
                s.verified_encrypted_handles.remove(&handle);
                let was_encrypted = s.encrypted_handles.remove(&handle);
                if was_encrypted {
                    s.bump_enc_generation(handle);
                }
                was_encrypted
            } else {
                if s.encrypted_handles.contains(&handle) {
                    s.verified_encrypted_handles.insert(handle);
                }
                false
            }
        } else {
            false
        };

        if let Some(reason) = reject_reason {
            if should_disconnect {
                warn!(handle, "{reason}");
                let mut params = Vec::with_capacity(3);
                params.extend_from_slice(&handle.to_le_bytes());
                params.push(0x05); // Authentication Failure
                if let Err(e) = cmd.send_command_status(opcodes::DISCONNECT, params).await {
                    warn!(
                        "failed to disconnect handle 0x{handle:04X} after peer encryption verification failure: {e}"
                    );
                }
            }
        }
    });
}
