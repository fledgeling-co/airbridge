//! Clean `HciTransport` abstraction and deterministic in-memory transport for offline testing.

use crate::error::{BtError, BtResult};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};

/// Boxed `Send` future alias so `HciTransport` is object-safe (`Arc<dyn HciTransport>`).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Bluetooth HCI ACL Packet Boundary (PB) flag (Core Spec Vol 4 Part E §5.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketBoundaryFlag {
    /// First non-automatically-flushable packet of a higher-layer message (L2CAP Start).
    /// Used for signaling channels and Apple AAC-ELD media packets (never flushed).
    FirstNonFlushable = 0x00,
    /// Continuing fragment of a higher-layer message.
    Continuing = 0x01,
    /// First automatically-flushable packet of a higher-layer message (L2CAP Start).
    /// Used for non-ELD audio media (SBC / AAC) when controller auto-flush is configured.
    FirstFlushable = 0x02,
    /// Complete L2CAP PDU (controller-to-host only in rare controllers).
    Complete = 0x03,
}

impl PacketBoundaryFlag {
    /// Decode 2-bit PB field from HCI ACL header.
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0x00 => Self::FirstNonFlushable,
            0x01 => Self::Continuing,
            0x02 => Self::FirstFlushable,
            _ => Self::Complete,
        }
    }

    /// Returns `true` if this fragment starts a new L2CAP PDU.
    pub const fn is_start(self) -> bool {
        matches!(
            self,
            Self::FirstNonFlushable | Self::FirstFlushable | Self::Complete
        )
    }

    /// Returns `true` if this packet is marked automatically flushable.
    pub const fn is_flushable(self) -> bool {
        matches!(self, Self::FirstFlushable)
    }
}

/// Bluetooth HCI ACL Broadcast (BC) flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BroadcastFlag {
    /// Point-to-point ACL-U logical transport.
    PointToPoint = 0x00,
    /// BR/EDR broadcast packet.
    ActivePeripheralBroadcast = 0x01,
    /// Reserved (legacy parked broadcast).
    Reserved2 = 0x02,
    /// Reserved.
    Reserved3 = 0x03,
}

impl BroadcastFlag {
    /// Decode 2-bit BC field from HCI ACL header.
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0x00 => Self::PointToPoint,
            0x01 => Self::ActivePeripheralBroadcast,
            0x02 => Self::Reserved2,
            _ => Self::Reserved3,
        }
    }
}

/// HCI Command Packet (without H4 type indicator).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HciCommand {
    /// 16-bit HCI opcode (`(ogf << 10) | ocf`).
    pub opcode: u16,
    /// Command parameter bytes (at most 255 bytes per Bluetooth Core Spec).
    pub params: Vec<u8>,
}

impl HciCommand {
    /// Construct a new HCI command packet.
    pub fn new(opcode: u16, params: Vec<u8>) -> Self {
        Self { opcode, params }
    }

    /// Extract the 6-bit Opcode Group Field (OGF).
    pub const fn ogf(&self) -> u8 {
        ((self.opcode >> 10) & 0x3F) as u8
    }

    /// Extract the 10-bit Opcode Command Field (OCF).
    pub const fn ocf(&self) -> u16 {
        self.opcode & 0x03FF
    }

    /// Serialize to USB HCI / H4 command payload bytes: `[op_lo, op_hi, len, params...]`.
    pub fn to_bytes(&self) -> BtResult<Vec<u8>> {
        if self.params.len() > u8::MAX as usize {
            return Err(BtError::Protocol(format!(
                "HCI command 0x{:04X} params length {} exceeds 255",
                self.opcode,
                self.params.len()
            )));
        }
        let mut out = Vec::with_capacity(3 + self.params.len());
        out.extend_from_slice(&self.opcode.to_le_bytes());
        out.push(self.params.len() as u8);
        out.extend_from_slice(&self.params);
        Ok(out)
    }

    /// Parse from raw command payload bytes (`[op_lo, op_hi, len, params...]`).
    pub fn from_bytes(raw: &[u8]) -> BtResult<Self> {
        if raw.len() < 3 {
            return Err(BtError::Protocol(format!(
                "truncated HCI command header ({} bytes)",
                raw.len()
            )));
        }
        let opcode = u16::from_le_bytes([raw[0], raw[1]]);
        let len = raw[2] as usize;
        if raw.len() < 3 + len {
            return Err(BtError::Protocol(format!(
                "truncated HCI command 0x{opcode:04X}: need {}, got {}",
                3 + len,
                raw.len()
            )));
        }
        Ok(Self {
            opcode,
            params: raw[3..3 + len].to_vec(),
        })
    }
}

/// HCI Event Packet (without H4 type indicator).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HciEvent {
    /// 8-bit HCI event code.
    pub event_code: u8,
    /// Event parameter bytes.
    pub params: Vec<u8>,
}

impl HciEvent {
    /// Construct a new HCI event packet.
    pub fn new(event_code: u8, params: Vec<u8>) -> Self {
        Self { event_code, params }
    }

    /// Serialize to `[event_code, param_len, params...]`.
    pub fn to_bytes(&self) -> BtResult<Vec<u8>> {
        if self.params.len() > u8::MAX as usize {
            return Err(BtError::Protocol(format!(
                "HCI event 0x{:02X} params length {} exceeds 255",
                self.event_code,
                self.params.len()
            )));
        }
        let mut out = Vec::with_capacity(2 + self.params.len());
        out.push(self.event_code);
        out.push(self.params.len() as u8);
        out.extend_from_slice(&self.params);
        Ok(out)
    }

    /// Parse from raw event bytes `[event_code, param_len, params...]`.
    pub fn from_bytes(raw: &[u8]) -> BtResult<Self> {
        if raw.len() < 2 {
            return Err(BtError::Protocol(format!(
                "truncated HCI event header ({} bytes)",
                raw.len()
            )));
        }
        let event_code = raw[0];
        let len = raw[1] as usize;
        if raw.len() < 2 + len {
            return Err(BtError::Protocol(format!(
                "truncated HCI event 0x{event_code:02X}: need {}, got {}",
                2 + len,
                raw.len()
            )));
        }
        Ok(Self {
            event_code,
            params: raw[2..2 + len].to_vec(),
        })
    }
}

/// HCI ACL Data Packet (without H4 type indicator).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HciAclPacket {
    /// 12-bit ACL connection handle (`0x0000..=0x0EFF`).
    pub handle: u16,
    /// Packet Boundary flag.
    pub pb_flag: PacketBoundaryFlag,
    /// Broadcast flag.
    pub bc_flag: BroadcastFlag,
    /// ACL payload bytes (an L2CAP PDU or fragment thereof).
    pub payload: Vec<u8>,
}

impl HciAclPacket {
    /// Construct a new point-to-point HCI ACL packet.
    pub fn new(handle: u16, pb_flag: PacketBoundaryFlag, payload: Vec<u8>) -> Self {
        Self {
            handle: handle & 0x0FFF,
            pb_flag,
            bc_flag: BroadcastFlag::PointToPoint,
            payload,
        }
    }

    /// Serialize to 4-byte ACL header + payload.
    pub fn to_bytes(&self) -> BtResult<Vec<u8>> {
        if self.payload.len() > u16::MAX as usize {
            return Err(BtError::Protocol(format!(
                "HCI ACL payload length {} exceeds 65535",
                self.payload.len()
            )));
        }
        let header: u16 = (self.handle & 0x0FFF)
            | (((self.pb_flag as u16) & 0x03) << 12)
            | (((self.bc_flag as u16) & 0x03) << 14);
        let len = self.payload.len() as u16;
        let mut out = Vec::with_capacity(4 + self.payload.len());
        out.extend_from_slice(&header.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Parse from raw 4-byte ACL header + payload.
    pub fn from_bytes(raw: &[u8]) -> BtResult<Self> {
        if raw.len() < 4 {
            return Err(BtError::Protocol(format!(
                "truncated HCI ACL header ({} bytes)",
                raw.len()
            )));
        }
        let header = u16::from_le_bytes([raw[0], raw[1]]);
        let len = u16::from_le_bytes([raw[2], raw[3]]) as usize;
        if raw.len() < 4 + len {
            return Err(BtError::Protocol(format!(
                "truncated HCI ACL payload: need {}, got {}",
                4 + len,
                raw.len()
            )));
        }
        Ok(Self {
            handle: header & 0x0FFF,
            pb_flag: PacketBoundaryFlag::from_bits(((header >> 12) & 0x03) as u8),
            bc_flag: BroadcastFlag::from_bits(((header >> 14) & 0x03) as u8),
            payload: raw[4..4 + len].to_vec(),
        })
    }
}

/// Incoming packet yielded by [`HciTransport::recv`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HciRxPacket {
    /// HCI Event packet (from Interrupt IN endpoint or mock controller).
    Event(HciEvent),
    /// HCI ACL Data packet (from Bulk IN endpoint or mock controller).
    Acl(HciAclPacket),
}

/// Metadata describing an active [`HciTransport`] backend.
#[derive(Debug, Clone, Default)]
pub struct TransportInfo {
    /// Human-readable adapter label.
    pub name: String,
    /// USB Vendor ID if backed by USB.
    pub vendor_id: Option<u16>,
    /// USB Product ID if backed by USB.
    pub product_id: Option<u16>,
    /// Whether the Barrot trailing-byte packet-boundary trim quirk is active.
    pub barrot_trim_quirk: bool,
}

/// Bidirectional asynchronous HCI transport trait.
///
/// Implemented by [`crate::usb_hci::UsbHciTransport`] for real USB Bluetooth adapters
/// and by [`MemoryTransport`] for deterministic offline unit & integration tests.
pub trait HciTransport: Send + Sync {
    /// Send an HCI command packet to the controller (EP0 control OUT on USB).
    fn send_command(&self, cmd: HciCommand) -> BoxFuture<'_, BtResult<()>>;

    /// Send an HCI ACL data packet to the controller (Bulk OUT on USB).
    fn send_acl(&self, acl: HciAclPacket) -> BoxFuture<'_, BtResult<()>>;

    /// Receive the next incoming HCI Event or ACL Data packet.
    fn recv(&self) -> BoxFuture<'_, BtResult<HciRxPacket>>;

    /// Best-effort hardware/USB reset of the underlying controller transport.
    fn reset_device(&self) -> BoxFuture<'_, BtResult<()>> {
        Box::pin(async { Ok(()) })
    }

    /// Return diagnostic metadata about this transport.
    fn info(&self) -> TransportInfo {
        TransportInfo::default()
    }
}

/// Outbound packet sent from host into a [`MemoryTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockHostTx {
    /// Command transmitted by the host.
    Command(HciCommand),
    /// ACL data packet transmitted by the host.
    Acl(HciAclPacket),
}

/// Host-side in-memory implementation of [`HciTransport`].
pub struct MemoryTransport {
    tx_to_ctrl: mpsc::UnboundedSender<MockHostTx>,
    rx_from_ctrl: Mutex<mpsc::UnboundedReceiver<HciRxPacket>>,
    info: TransportInfo,
}

/// Controller/peer-side handle paired with a [`MemoryTransport`].
pub struct MockControllerEndpoint {
    rx_from_host: mpsc::UnboundedReceiver<MockHostTx>,
    tx_to_host: mpsc::UnboundedSender<HciRxPacket>,
}

impl MemoryTransport {
    /// Create a connected `(Arc<MemoryTransport>, MockControllerEndpoint)` pair.
    pub fn pair() -> (Arc<Self>, MockControllerEndpoint) {
        Self::pair_with_info(TransportInfo {
            name: "In-Memory Mock HCI Transport".to_string(),
            vendor_id: None,
            product_id: None,
            barrot_trim_quirk: false,
        })
    }

    /// Create a connected mock pair with custom [`TransportInfo`] (e.g. Barrot VID:PID quirks).
    pub fn pair_with_info(info: TransportInfo) -> (Arc<Self>, MockControllerEndpoint) {
        let (tx_to_ctrl, rx_from_host) = mpsc::unbounded_channel();
        let (tx_to_host, rx_from_ctrl) = mpsc::unbounded_channel();
        let host = Arc::new(Self {
            tx_to_ctrl,
            rx_from_ctrl: Mutex::new(rx_from_ctrl),
            info,
        });
        let controller = MockControllerEndpoint {
            rx_from_host,
            tx_to_host,
        };
        (host, controller)
    }
}

impl HciTransport for MemoryTransport {
    fn send_command(&self, cmd: HciCommand) -> BoxFuture<'_, BtResult<()>> {
        let res = self
            .tx_to_ctrl
            .send(MockHostTx::Command(cmd))
            .map_err(|_| BtError::ChannelClosed("mock controller closed".into()));
        Box::pin(async move { res })
    }

    fn send_acl(&self, acl: HciAclPacket) -> BoxFuture<'_, BtResult<()>> {
        let res = self
            .tx_to_ctrl
            .send(MockHostTx::Acl(acl))
            .map_err(|_| BtError::ChannelClosed("mock controller closed".into()));
        Box::pin(async move { res })
    }

    fn recv(&self) -> BoxFuture<'_, BtResult<HciRxPacket>> {
        Box::pin(async move {
            let mut rx = self.rx_from_ctrl.lock().await;
            rx.recv()
                .await
                .ok_or_else(|| BtError::ChannelClosed("mock transport RX closed".into()))
        })
    }

    fn info(&self) -> TransportInfo {
        self.info.clone()
    }
}

impl MockControllerEndpoint {
    /// Receive the next command or ACL packet sent by the host.
    pub async fn recv(&mut self) -> Option<MockHostTx> {
        self.rx_from_host.recv().await
    }

    /// Inject an HCI Event packet to the host.
    pub fn send_event(&self, event: HciEvent) -> BtResult<()> {
        self.tx_to_host
            .send(HciRxPacket::Event(event))
            .map_err(|_| BtError::ChannelClosed("host transport dropped".into()))
    }

    /// Inject an HCI ACL packet to the host.
    pub fn send_acl(&self, acl: HciAclPacket) -> BtResult<()> {
        self.tx_to_host
            .send(HciRxPacket::Acl(acl))
            .map_err(|_| BtError::ChannelClosed("host transport dropped".into()))
    }
}
