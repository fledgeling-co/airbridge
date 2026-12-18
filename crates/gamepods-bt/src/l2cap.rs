//! Minimal L2CAP Classic signaling (`CID 0x0001`), dynamic CID management,
//! MTU & AirPods Flush Timeout (`0x02`) negotiation, and ACL fragmentation/reassembly.

use crate::error::{BtError, BtResult};
use crate::hci::{HciHost, ParsedHciEvent};
use crate::transport::{HciAclPacket, PacketBoundaryFlag};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU16, AtomicU8, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, oneshot, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

/// L2CAP Classic Signaling Channel fixed CID.
pub const CID_SIGNALING: u16 = 0x0001;
/// Default L2CAP Classic MTU (Core Spec Vol 3 Part A §5.1).
pub const DEFAULT_L2CAP_MTU: u16 = 672;
/// Default L2CAP Flush Timeout (`0xFFFF` = infinite / reliable).
pub const DEFAULT_FLUSH_TIMEOUT: u16 = 0xFFFF;
/// Default handshake timeout for L2CAP channel establishment.
pub const L2CAP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Well-known L2CAP Protocol/Service Multiplexer (PSM) values used with AirPods.
pub mod psm {
    /// Service Discovery Protocol (SDP).
    pub const SDP: u16 = 0x0001;
    /// Audio/Video Control Transport Protocol (AVCTP / AVRCP).
    pub const AVCTP: u16 = 0x0017;
    /// Audio/Video Distribution Transport Protocol (AVDTP / A2DP).
    pub const AVDTP: u16 = 0x0019;
    /// Apple Accessory Control Protocol (AACP).
    pub const AACP: u16 = 0x1001;
}

/// L2CAP Signaling command codes.
pub mod sig_codes {
    pub const COMMAND_REJECT: u8 = 0x01;
    pub const CONNECTION_REQUEST: u8 = 0x02;
    pub const CONNECTION_RESPONSE: u8 = 0x03;
    pub const CONFIGURATION_REQUEST: u8 = 0x04;
    pub const CONFIGURATION_RESPONSE: u8 = 0x05;
    pub const DISCONNECTION_REQUEST: u8 = 0x06;
    pub const DISCONNECTION_RESPONSE: u8 = 0x07;
    pub const ECHO_REQUEST: u8 = 0x08;
    pub const ECHO_RESPONSE: u8 = 0x09;
    pub const INFORMATION_REQUEST: u8 = 0x0A;
    pub const INFORMATION_RESPONSE: u8 = 0x0B;
}

/// L2CAP Configuration Option types.
pub mod config_opt {
    pub const MTU: u8 = 0x01;
    /// Flush Timeout option — AirPods send `0x02` during L2CAP configuration; must be accepted!
    pub const FLUSH_TIMEOUT: u8 = 0x02;
    pub const QOS: u8 = 0x03;
    pub const RETRANSMISSION_AND_FLOW_CONTROL: u8 = 0x04;
    pub const FCS: u8 = 0x05;
}

/// L2CAP Connection Response result codes.
pub mod conn_result {
    pub const SUCCESS: u16 = 0x0000;
    pub const PENDING: u16 = 0x0001;
    pub const PSM_NOT_SUPPORTED: u16 = 0x0002;
    pub const SECURITY_BLOCK: u16 = 0x0003;
    pub const NO_RESOURCES: u16 = 0x0004;
    pub const INVALID_SOURCE_CID: u16 = 0x0006;
}

/// Maximum number of concurrent open or half-open L2CAP channels permitted per ACL handle.
const MAX_CHANNELS_PER_HANDLE: usize = 32;

/// L2CAP Configuration Response result codes.
pub mod cfg_result {
    pub const SUCCESS: u16 = 0x0000;
    pub const UNACCEPTABLE_PARAMETERS: u16 = 0x0001;
    pub const REJECTED: u16 = 0x0002;
    pub const UNKNOWN_OPTIONS: u16 = 0x0003;
}

/// Parsed L2CAP Configuration Option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L2capConfigOption {
    /// Maximum Transmission Unit (`0x01`).
    Mtu(u16),
    /// Flush Timeout in milliseconds (`0x02`, `0xFFFF` = infinite).
    FlushTimeout(u16),
    /// Quality of Service (`0x03`, 22 bytes).
    Qos(Vec<u8>),
    /// Retransmission and Flow Control (`0x04`, 9 bytes).
    RetransmissionAndFlowControl(Vec<u8>),
    /// Frame Check Sequence (`0x05`, 1 byte).
    Fcs(u8),
    /// Any other configuration option (hint if `option_type & 0x80 != 0`).
    Other { option_type: u8, data: Vec<u8> },
}

impl L2capConfigOption {
    /// Encode option into TLV wire format `[type, len, value...]`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Mtu(mtu) => {
                out.push(config_opt::MTU);
                out.push(2);
                out.extend_from_slice(&mtu.to_le_bytes());
            }
            Self::FlushTimeout(timeout) => {
                out.push(config_opt::FLUSH_TIMEOUT);
                out.push(2);
                out.extend_from_slice(&timeout.to_le_bytes());
            }
            Self::Qos(bytes) => {
                out.push(config_opt::QOS);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
            }
            Self::RetransmissionAndFlowControl(bytes) => {
                out.push(config_opt::RETRANSMISSION_AND_FLOW_CONTROL);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
            }
            Self::Fcs(fcs) => {
                out.push(config_opt::FCS);
                out.push(1);
                out.push(*fcs);
            }
            Self::Other { option_type, data } => {
                out.push(*option_type);
                out.push(data.len() as u8);
                out.extend_from_slice(data);
            }
        }
    }

    /// Parse a sequence of L2CAP configuration option TLVs.
    pub fn decode_list(mut raw: &[u8]) -> BtResult<Vec<Self>> {
        let mut opts = Vec::new();
        while !raw.is_empty() {
            if raw.len() < 2 {
                return Err(BtError::L2cap(
                    "truncated L2CAP config option header".into(),
                ));
            }
            let opt_type = raw[0];
            let opt_len = raw[1] as usize;
            if raw.len() < 2 + opt_len {
                return Err(BtError::L2cap(format!(
                    "truncated L2CAP config option 0x{opt_type:02X}: need {opt_len}, have {}",
                    raw.len() - 2
                )));
            }
            let val = &raw[2..2 + opt_len];
            raw = &raw[2 + opt_len..];

            let base_type = opt_type & 0x7F;
            let opt = match base_type {
                config_opt::MTU if opt_len == 2 => Self::Mtu(u16::from_le_bytes([val[0], val[1]])),
                config_opt::FLUSH_TIMEOUT if opt_len == 2 => {
                    Self::FlushTimeout(u16::from_le_bytes([val[0], val[1]]))
                }
                config_opt::QOS => Self::Qos(val.to_vec()),
                config_opt::RETRANSMISSION_AND_FLOW_CONTROL => {
                    Self::RetransmissionAndFlowControl(val.to_vec())
                }
                config_opt::FCS if opt_len == 1 => Self::Fcs(val[0]),
                _ => Self::Other {
                    option_type: opt_type,
                    data: val.to_vec(),
                },
            };
            opts.push(opt);
        }
        Ok(opts)
    }

    /// Encode a list of options to bytes.
    pub fn encode_list(opts: &[Self]) -> Vec<u8> {
        let mut out = Vec::new();
        for o in opts {
            o.encode(&mut out);
        }
        out
    }
}

/// Parsed L2CAP signaling packet (sent on `CID 0x0001`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalingCommand {
    pub code: u8,
    pub identifier: u8,
    pub data: Vec<u8>,
}

impl SignalingCommand {
    /// Construct a signaling command.
    pub fn new(code: u8, identifier: u8, data: Vec<u8>) -> Self {
        Self {
            code,
            identifier,
            data,
        }
    }

    /// Encode `[code, identifier, len_lo, len_hi, data...]`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.data.len());
        out.push(self.code);
        out.push(self.identifier);
        out.extend_from_slice(&(self.data.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    /// Decode one or more back-to-back signaling commands from a `CID 0x0001` L2CAP PDU payload.
    pub fn decode_all(mut raw: &[u8]) -> BtResult<Vec<Self>> {
        let mut cmds = Vec::new();
        while !raw.is_empty() {
            if raw.len() < 4 {
                return Err(BtError::L2cap(
                    "truncated L2CAP signaling command header".into(),
                ));
            }
            let code = raw[0];
            let identifier = raw[1];
            let len = u16::from_le_bytes([raw[2], raw[3]]) as usize;
            if raw.len() < 4 + len {
                return Err(BtError::L2cap(format!(
                    "truncated L2CAP signaling command 0x{code:02X}: need {len}, got {}",
                    raw.len() - 4
                )));
            }
            cmds.push(Self {
                code,
                identifier,
                data: raw[4..4 + len].to_vec(),
            });
            raw = &raw[4 + len..];
        }
        Ok(cmds)
    }
}

/// Fragment an L2CAP PDU `(cid, payload)` into one or more HCI ACL packets respecting `max_acl_data_len`.
///
/// The first fragment uses [`PacketBoundaryFlag::FirstFlushable`] when `flushable == true`
/// (SBC/AAC audio media) or [`PacketBoundaryFlag::FirstNonFlushable`] when `flushable == false`
/// (signaling, SDP, AVRCP, AACP, and Apple AAC-ELD). Subsequent fragments always use
/// [`PacketBoundaryFlag::Continuing`].
pub fn fragment_l2cap_pdu(
    handle: u16,
    cid: u16,
    payload: &[u8],
    max_acl_data_len: usize,
    flushable: bool,
) -> BtResult<Vec<HciAclPacket>> {
    if payload.len() > u16::MAX as usize {
        return Err(BtError::L2cap(format!(
            "L2CAP payload length {} exceeds 65535",
            payload.len()
        )));
    }
    let mtu = max_acl_data_len.max(27);
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    frame.extend_from_slice(&cid.to_le_bytes());
    frame.extend_from_slice(payload);

    let first_pb = if flushable {
        PacketBoundaryFlag::FirstFlushable
    } else {
        PacketBoundaryFlag::FirstNonFlushable
    };

    let mut packets = Vec::with_capacity(frame.len().div_ceil(mtu));
    for (idx, chunk) in frame.chunks(mtu).enumerate() {
        let pb = if idx == 0 {
            first_pb
        } else {
            PacketBoundaryFlag::Continuing
        };
        packets.push(HciAclPacket::new(handle, pb, chunk.to_vec()));
    }
    Ok(packets)
}

#[derive(Debug)]
struct PartialL2capFrame {
    expected_total: usize,
    buf: Vec<u8>,
}

/// Per-connection-handle ACL-to-L2CAP PDU reassembler.
#[derive(Debug, Default)]
pub struct L2capReassembler {
    partials: HashMap<u16, PartialL2capFrame>,
}

/// Complete reassembled L2CAP Basic Frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L2capFrame {
    pub handle: u16,
    pub cid: u16,
    pub payload: Vec<u8>,
}

impl L2capReassembler {
    /// Create a new reassembler.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed an incoming HCI ACL packet and return a completed [`L2capFrame`] if assembly finished.
    pub fn push(&mut self, acl: HciAclPacket) -> Option<L2capFrame> {
        let handle = acl.handle;
        if acl.pb_flag.is_start() {
            if acl.payload.len() < 4 {
                warn!(
                    handle,
                    len = acl.payload.len(),
                    "dropping undersized L2CAP start ACL packet"
                );
                self.partials.remove(&handle);
                return None;
            }
            let l2cap_len = u16::from_le_bytes([acl.payload[0], acl.payload[1]]) as usize;
            let expected_total = 4 + l2cap_len;
            if acl.payload.len() >= expected_total {
                let cid = u16::from_le_bytes([acl.payload[2], acl.payload[3]]);
                let payload = acl.payload[4..expected_total].to_vec();
                self.partials.remove(&handle);
                return Some(L2capFrame {
                    handle,
                    cid,
                    payload,
                });
            }
            let mut buf = Vec::with_capacity(expected_total);
            buf.extend_from_slice(&acl.payload);
            self.partials.insert(
                handle,
                PartialL2capFrame {
                    expected_total,
                    buf,
                },
            );
            None
        } else {
            let partial = self.partials.get_mut(&handle)?;
            partial.buf.extend_from_slice(&acl.payload);
            if partial.buf.len() >= partial.expected_total {
                let done = self.partials.remove(&handle)?;
                let cid = u16::from_le_bytes([done.buf[2], done.buf[3]]);
                let payload = done.buf[4..done.expected_total].to_vec();
                return Some(L2capFrame {
                    handle,
                    cid,
                    payload,
                });
            }
            None
        }
    }

    /// Drop any incomplete frame buffered for a disconnected ACL handle.
    pub fn clear_handle(&mut self, handle: u16) {
        self.partials.remove(&handle);
    }

    fn buffered_handles(&self) -> Vec<u16> {
        self.partials.keys().copied().collect()
    }
}

/// Established L2CAP Classic dynamic channel handle.
pub struct L2capChannel {
    handle: u16,
    psm: u16,
    local_cid: u16,
    remote_cid: u16,
    local_mtu: u16,
    remote_mtu: u16,
    peer_flush_timeout: u16,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    manager: Arc<L2capManager>,
}

impl L2capChannel {
    /// Underlying HCI ACL connection handle.
    pub const fn acl_handle(&self) -> u16 {
        self.handle
    }

    /// L2CAP PSM associated with this channel.
    pub const fn psm(&self) -> u16 {
        self.psm
    }

    /// Local dynamic CID (`>= 0x0040`).
    pub const fn local_cid(&self) -> u16 {
        self.local_cid
    }

    /// Peer's remote CID.
    pub const fn remote_cid(&self) -> u16 {
        self.remote_cid
    }

    /// Local receive MTU advertised to the peer.
    pub const fn local_mtu(&self) -> u16 {
        self.local_mtu
    }

    /// Remote transmit MTU negotiated by the peer.
    pub const fn remote_mtu(&self) -> u16 {
        self.remote_mtu
    }

    /// Flush timeout requested/negotiated by the peer (`0xFFFF` = infinite).
    pub const fn peer_flush_timeout(&self) -> u16 {
        self.peer_flush_timeout
    }

    /// Send a non-flushable L2CAP SDU (signaling, SDP, AVRCP, AACP, Apple AAC-ELD).
    pub async fn send(&self, payload: &[u8]) -> BtResult<()> {
        self.manager
            .send_sdu(self.handle, self.remote_cid, payload, false)
            .await
    }

    /// Send an L2CAP SDU with explicit ACL flushable flag (`true` for SBC/AAC non-ELD media).
    pub async fn send_with_flushable(&self, payload: &[u8], flushable: bool) -> BtResult<()> {
        self.manager
            .send_sdu(self.handle, self.remote_cid, payload, flushable)
            .await
    }

    /// Receive the next reassembled L2CAP SDU from the peer (`None` when channel closes).
    pub async fn recv(&self) -> Option<Vec<u8>> {
        self.rx.lock().await.recv().await
    }

    /// Gracefully disconnect this L2CAP channel via `DisconnectionRequest`.
    pub async fn close(&self) -> BtResult<()> {
        self.manager
            .disconnect_channel(self.handle, self.local_cid, self.remote_cid)
            .await
    }
}

struct ChannelState {
    handle: u16,
    conn_epoch: Option<u64>,
    psm: u16,
    local_cid: u16,
    remote_cid: u16,
    local_mtu: u16,
    remote_mtu: u16,
    peer_flush_timeout: u16,
    local_config_done: bool,
    remote_config_done: bool,
    tx: mpsc::Sender<Vec<u8>>,
    rx_pending: Option<mpsc::Receiver<Vec<u8>>>,
    /// Notified once outbound channel finishes Connection + bilateral Configuration.
    outbound_waiter: Option<oneshot::Sender<BtResult<L2capChannel>>>,
    /// Server channel to deliver accepted inbound channels once bilateral Configuration completes.
    inbound_deliver: Option<mpsc::Sender<L2capChannel>>,
}

struct RegisteredServer {
    local_mtu: u16,
    tx: mpsc::Sender<L2capChannel>,
}

/// Asynchronous L2CAP Classic manager layered on top of [`HciHost`].
pub struct L2capManager {
    hci: Arc<HciHost>,
    next_cid: AtomicU16,
    next_sig_id: AtomicU8,
    channels: Mutex<HashMap<(u16, u16), ChannelState>>,
    servers: Mutex<HashMap<u16, RegisteredServer>>,
    /// Maps `(handle, sig_id)` -> `local_cid` for outbound `ConnectionRequest` correlation.
    pending_conn_reqs: Mutex<HashMap<(u16, u8), u16>>,
    /// Per-ACL-handle TX mutex serializing multi-fragment L2CAP SDU transmission (`First*` + `Continuing`).
    acl_tx_locks: Mutex<HashMap<u16, Arc<Mutex<()>>>>,
    rx_task: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for L2capManager {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.rx_task.try_lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

impl L2capManager {
    /// Attach an [`L2capManager`] to an [`HciHost`], taking ownership of its incoming ACL stream.
    pub async fn start(hci: Arc<HciHost>) -> BtResult<Arc<Self>> {
        let acl_rx = hci.take_acl_receiver().await.ok_or_else(|| {
            BtError::InvalidState("HciHost ACL receiver was already taken".into())
        })?;
        let hci_events = hci.subscribe_events();
        let tracked_epochs = hci.active_handle_epochs();

        let manager = Arc::new(Self {
            hci,
            next_cid: AtomicU16::new(0x0040),
            next_sig_id: AtomicU8::new(1),
            channels: Mutex::new(HashMap::new()),
            servers: Mutex::new(HashMap::new()),
            pending_conn_reqs: Mutex::new(HashMap::new()),
            acl_tx_locks: Mutex::new(HashMap::new()),
            rx_task: Mutex::new(None),
        });

        let task =
            spawn_l2cap_rx_loop(Arc::downgrade(&manager), acl_rx, hci_events, tracked_epochs);
        *manager.rx_task.lock().await = Some(task);
        Ok(manager)
    }

    /// Stop the background L2CAP RX loop.
    pub async fn shutdown(&self) {
        if let Some(handle) = self.rx_task.lock().await.take() {
            handle.abort();
        }
    }

    /// Register a local L2CAP PSM server (e.g. `psm::SDP`, `psm::AVDTP`, `psm::AVCTP`).
    ///
    /// Incoming channels are yielded on the returned receiver once bilateral Configuration succeeds.
    pub async fn register_server(&self, psm: u16, local_mtu: u16) -> mpsc::Receiver<L2capChannel> {
        let (tx, rx) = mpsc::channel(16);
        self.servers.lock().await.insert(
            psm,
            RegisteredServer {
                local_mtu: local_mtu.max(48),
                tx,
            },
        );
        rx
    }

    /// Unregister a local PSM server.
    pub async fn unregister_server(&self, psm: u16) {
        self.servers.lock().await.remove(&psm);
    }

    /// Open an outbound L2CAP dynamic channel to `psm` on ACL `handle` and perform full MTU negotiation.
    pub async fn open_channel(
        self: &Arc<Self>,
        handle: u16,
        psm: u16,
        local_mtu: u16,
    ) -> BtResult<L2capChannel> {
        self.open_channel_with_timeout(handle, psm, local_mtu, L2CAP_HANDSHAKE_TIMEOUT)
            .await
    }

    /// Open an outbound L2CAP dynamic channel with a custom handshake timeout.
    ///
    /// Enforces Bluetooth BR/EDR Security Mode 4 (Core Spec Vol 3 Part C §5.2.2): all non-SDP
    /// channels (`psm != psm::SDP`) require verified `>= 16`-octet baseband encryption.
    pub async fn open_channel_with_timeout(
        self: &Arc<Self>,
        handle: u16,
        psm: u16,
        local_mtu: u16,
        timeout: Duration,
    ) -> BtResult<L2capChannel> {
        if psm != psm::SDP && !self.hci.is_link_encrypted(handle) {
            return Err(BtError::Protocol(format!(
                "refusing outbound L2CAP channel for PSM 0x{psm:04X} on unencrypted handle 0x{handle:04X} (Security Mode 4)"
            )));
        }
        let local_cid = self.alloc_cid();
        let sig_id = self.alloc_sig_id();
        let local_mtu = local_mtu.max(48);
        let conn_epoch = self.hci.handle_connection_epoch(handle);

        let (data_tx, data_rx) = mpsc::channel(256);
        let (wait_tx, wait_rx) = oneshot::channel();

        {
            let mut chs = self.channels.lock().await;
            chs.insert(
                (handle, local_cid),
                ChannelState {
                    handle,
                    conn_epoch,
                    psm,
                    local_cid,
                    remote_cid: 0,
                    local_mtu,
                    remote_mtu: DEFAULT_L2CAP_MTU,
                    peer_flush_timeout: DEFAULT_FLUSH_TIMEOUT,
                    local_config_done: false,
                    remote_config_done: false,
                    tx: data_tx,
                    rx_pending: Some(data_rx),
                    outbound_waiter: Some(wait_tx),
                    inbound_deliver: None,
                },
            );
        }
        self.pending_conn_reqs
            .lock()
            .await
            .insert((handle, sig_id), local_cid);

        let mut req_data = Vec::with_capacity(4);
        req_data.extend_from_slice(&psm.to_le_bytes());
        req_data.extend_from_slice(&local_cid.to_le_bytes());

        if let Err(e) = self
            .send_signaling(
                handle,
                SignalingCommand::new(sig_codes::CONNECTION_REQUEST, sig_id, req_data),
            )
            .await
        {
            self.channels.lock().await.remove(&(handle, local_cid));
            self.pending_conn_reqs
                .lock()
                .await
                .remove(&(handle, sig_id));
            return Err(e);
        }

        match tokio::time::timeout(timeout, wait_rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(BtError::ChannelClosed(format!(
                "L2CAP open_channel(psm=0x{psm:04X}) waiter dropped"
            ))),
            Err(_) => {
                self.channels.lock().await.remove(&(handle, local_cid));
                self.pending_conn_reqs
                    .lock()
                    .await
                    .remove(&(handle, sig_id));
                Err(BtError::Timeout(format!(
                    "L2CAP open_channel(psm=0x{psm:04X}) timed out after {timeout:?}"
                )))
            }
        }
    }

    /// Send an L2CAP SDU to `(handle, remote_cid)`, automatically fragmenting across HCI ACL MTU.
    ///
    /// Serializes multi-fragment ACL packet sequences per ACL handle so concurrent writers
    /// (e.g. A2DP media + AACP + L2CAP signaling) cannot interleave `First*` and `Continuing`
    /// fragments on the same baseband link.
    pub async fn send_sdu(
        &self,
        handle: u16,
        remote_cid: u16,
        payload: &[u8],
        flushable: bool,
    ) -> BtResult<()> {
        let clean_handle = handle & 0x0FFF;
        let max_acl = usize::from(self.hci.buffer_size().acl_data_packet_length).max(27);
        let fragments = fragment_l2cap_pdu(clean_handle, remote_cid, payload, max_acl, flushable)?;
        let tx_lock = {
            let mut locks = self.acl_tx_locks.lock().await;
            locks
                .entry(clean_handle)
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };
        let _tx_guard = tx_lock.lock().await;
        for frag in fragments {
            self.hci
                .send_acl(frag.handle, frag.pb_flag, frag.payload)
                .await?;
        }
        Ok(())
    }

    /// Send an L2CAP signaling command on `CID 0x0001`.
    pub async fn send_signaling(&self, handle: u16, cmd: SignalingCommand) -> BtResult<()> {
        self.send_sdu(handle, CID_SIGNALING, &cmd.to_bytes(), false)
            .await
    }

    /// Disconnect a channel and clean up local state.
    pub async fn disconnect_channel(
        &self,
        handle: u16,
        local_cid: u16,
        remote_cid: u16,
    ) -> BtResult<()> {
        self.channels.lock().await.remove(&(handle, local_cid));
        let sig_id = self.alloc_sig_id();
        let mut data = Vec::with_capacity(4);
        data.extend_from_slice(&remote_cid.to_le_bytes());
        data.extend_from_slice(&local_cid.to_le_bytes());
        self.send_signaling(
            handle,
            SignalingCommand::new(sig_codes::DISCONNECTION_REQUEST, sig_id, data),
        )
        .await
    }

    fn alloc_cid(&self) -> u16 {
        let cid = self.next_cid.fetch_add(1, Ordering::Relaxed);
        if cid < 0x0040 {
            self.next_cid.store(0x0041, Ordering::Relaxed);
            0x0040
        } else {
            cid
        }
    }

    fn alloc_sig_id(&self) -> u8 {
        loop {
            let id = self.next_sig_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    async fn handle_frame(self: &Arc<Self>, frame: L2capFrame) {
        if frame.cid == CID_SIGNALING {
            match SignalingCommand::decode_all(&frame.payload) {
                Ok(cmds) => {
                    for cmd in cmds {
                        self.handle_signaling(frame.handle, cmd).await;
                    }
                }
                Err(e) => warn!(handle = frame.handle, "malformed L2CAP signaling PDU: {e}"),
            }
            return;
        }

        let tx = {
            let chs = self.channels.lock().await;
            chs.get(&(frame.handle, frame.cid)).map(|c| c.tx.clone())
        };
        if let Some(tx) = tx {
            match tx.try_send(frame.payload) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    warn!(
                        handle = frame.handle,
                        cid = format_args!("0x{:04X}", frame.cid),
                        "L2CAP channel RX queue full; dropping SDU to prevent signaling deadlock"
                    );
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    trace!(
                        handle = frame.handle,
                        cid = format_args!("0x{:04X}", frame.cid),
                        "L2CAP channel receiver dropped"
                    );
                }
            }
        } else {
            trace!(
                handle = frame.handle,
                cid = format_args!("0x{:04X}", frame.cid),
                "received L2CAP PDU for unknown CID"
            );
        }
    }

    async fn handle_signaling(self: &Arc<Self>, handle: u16, cmd: SignalingCommand) {
        match cmd.code {
            sig_codes::CONNECTION_REQUEST => self.on_connection_request(handle, cmd).await,
            sig_codes::CONNECTION_RESPONSE => self.on_connection_response(handle, cmd).await,
            sig_codes::CONFIGURATION_REQUEST => self.on_configuration_request(handle, cmd).await,
            sig_codes::CONFIGURATION_RESPONSE => self.on_configuration_response(handle, cmd).await,
            sig_codes::DISCONNECTION_REQUEST => self.on_disconnection_request(handle, cmd).await,
            sig_codes::DISCONNECTION_RESPONSE => self.on_disconnection_response(handle, cmd).await,
            sig_codes::ECHO_REQUEST => {
                let _ = self
                    .send_signaling(
                        handle,
                        SignalingCommand::new(sig_codes::ECHO_RESPONSE, cmd.identifier, cmd.data),
                    )
                    .await;
            }
            sig_codes::INFORMATION_REQUEST => self.on_information_request(handle, cmd).await,
            sig_codes::COMMAND_REJECT => {
                debug!(handle, id = cmd.identifier, data = ?cmd.data, "received L2CAP CommandReject");
            }
            other => {
                debug!(
                    handle,
                    code = format_args!("0x{other:02X}"),
                    "unsupported L2CAP signaling code; sending CommandReject"
                );
                let _ = self
                    .send_signaling(
                        handle,
                        SignalingCommand::new(
                            sig_codes::COMMAND_REJECT,
                            cmd.identifier,
                            0x0000u16.to_le_bytes().to_vec(), // Command not understood
                        ),
                    )
                    .await;
            }
        }
    }

    async fn on_connection_request(self: &Arc<Self>, handle: u16, cmd: SignalingCommand) {
        if cmd.data.len() < 4 {
            return;
        }
        let psm = u16::from_le_bytes([cmd.data[0], cmd.data[1]]);
        let remote_cid = u16::from_le_bytes([cmd.data[2], cmd.data[3]]);

        if remote_cid < 0x0040 {
            tracing::warn!(
                handle,
                psm = format_args!("0x{psm:04X}"),
                remote_cid = format_args!("0x{remote_cid:04X}"),
                "rejecting incoming L2CAP ConnectionRequest with invalid dynamic source CID"
            );
            let mut rsp = Vec::with_capacity(8);
            rsp.extend_from_slice(&0u16.to_le_bytes());
            rsp.extend_from_slice(&remote_cid.to_le_bytes());
            rsp.extend_from_slice(&conn_result::INVALID_SOURCE_CID.to_le_bytes());
            rsp.extend_from_slice(&0u16.to_le_bytes());
            let _ = self
                .send_signaling(
                    handle,
                    SignalingCommand::new(sig_codes::CONNECTION_RESPONSE, cmd.identifier, rsp),
                )
                .await;
            return;
        }

        if psm != psm::SDP && !self.hci.is_link_encrypted(handle) {
            tracing::warn!(
                handle,
                psm = format_args!("0x{psm:04X}"),
                remote_cid = format_args!("0x{remote_cid:04X}"),
                "rejecting incoming L2CAP ConnectionRequest on unencrypted link (Security Mode 4)"
            );
            let mut rsp = Vec::with_capacity(8);
            rsp.extend_from_slice(&0u16.to_le_bytes());
            rsp.extend_from_slice(&remote_cid.to_le_bytes());
            rsp.extend_from_slice(&conn_result::SECURITY_BLOCK.to_le_bytes());
            rsp.extend_from_slice(&0u16.to_le_bytes());
            let _ = self
                .send_signaling(
                    handle,
                    SignalingCommand::new(sig_codes::CONNECTION_RESPONSE, cmd.identifier, rsp),
                )
                .await;
            return;
        }

        let server_info = {
            let servers = self.servers.lock().await;
            servers.get(&psm).map(|s| (s.local_mtu, s.tx.clone()))
        };

        let Some((local_mtu, deliver_tx)) = server_info else {
            tracing::info!(
                handle,
                psm = format_args!("0x{psm:04X}"),
                remote_cid = format_args!("0x{remote_cid:04X}"),
                "rejecting incoming L2CAP ConnectionRequest (PSM not supported)"
            );
            let mut rsp = Vec::with_capacity(8);
            rsp.extend_from_slice(&0u16.to_le_bytes());
            rsp.extend_from_slice(&remote_cid.to_le_bytes());
            rsp.extend_from_slice(&conn_result::PSM_NOT_SUPPORTED.to_le_bytes());
            rsp.extend_from_slice(&0u16.to_le_bytes());
            let _ = self
                .send_signaling(
                    handle,
                    SignalingCommand::new(sig_codes::CONNECTION_RESPONSE, cmd.identifier, rsp),
                )
                .await;
            return;
        };

        let local_cid = {
            let mut chs = self.channels.lock().await;
            let active_for_handle = chs.keys().filter(|&&(h, _)| h == handle).count();
            if active_for_handle >= MAX_CHANNELS_PER_HANDLE {
                drop(chs);
                tracing::warn!(
                    handle,
                    psm = format_args!("0x{psm:04X}"),
                    remote_cid = format_args!("0x{remote_cid:04X}"),
                    active_for_handle,
                    "rejecting incoming L2CAP ConnectionRequest (per-handle channel limit reached)"
                );
                let mut rsp = Vec::with_capacity(8);
                rsp.extend_from_slice(&0u16.to_le_bytes());
                rsp.extend_from_slice(&remote_cid.to_le_bytes());
                rsp.extend_from_slice(&conn_result::NO_RESOURCES.to_le_bytes());
                rsp.extend_from_slice(&0u16.to_le_bytes());
                let _ = self
                    .send_signaling(
                        handle,
                        SignalingCommand::new(sig_codes::CONNECTION_RESPONSE, cmd.identifier, rsp),
                    )
                    .await;
                return;
            }
            let mut candidate = self.alloc_cid();
            let mut attempts = 0usize;
            while chs.contains_key(&(handle, candidate)) {
                attempts += 1;
                if attempts > MAX_CHANNELS_PER_HANDLE + 1 {
                    drop(chs);
                    let mut rsp = Vec::with_capacity(8);
                    rsp.extend_from_slice(&0u16.to_le_bytes());
                    rsp.extend_from_slice(&remote_cid.to_le_bytes());
                    rsp.extend_from_slice(&conn_result::NO_RESOURCES.to_le_bytes());
                    rsp.extend_from_slice(&0u16.to_le_bytes());
                    let _ = self
                        .send_signaling(
                            handle,
                            SignalingCommand::new(
                                sig_codes::CONNECTION_RESPONSE,
                                cmd.identifier,
                                rsp,
                            ),
                        )
                        .await;
                    return;
                }
                candidate = self.alloc_cid();
            }
            let (data_tx, data_rx) = mpsc::channel(256);
            let conn_epoch = self.hci.handle_connection_epoch(handle);
            chs.insert(
                (handle, candidate),
                ChannelState {
                    handle,
                    conn_epoch,
                    psm,
                    local_cid: candidate,
                    remote_cid,
                    local_mtu,
                    remote_mtu: DEFAULT_L2CAP_MTU,
                    peer_flush_timeout: DEFAULT_FLUSH_TIMEOUT,
                    local_config_done: false,
                    remote_config_done: false,
                    tx: data_tx,
                    rx_pending: Some(data_rx),
                    outbound_waiter: None,
                    inbound_deliver: Some(deliver_tx),
                },
            );
            candidate
        };
        tracing::info!(
            handle,
            psm = format_args!("0x{psm:04X}"),
            local_cid = format_args!("0x{local_cid:04X}"),
            remote_cid = format_args!("0x{remote_cid:04X}"),
            "accepting incoming L2CAP ConnectionRequest"
        );

        // Reply ConnectionResponse(Success).
        let mut rsp = Vec::with_capacity(8);
        rsp.extend_from_slice(&local_cid.to_le_bytes());
        rsp.extend_from_slice(&remote_cid.to_le_bytes());
        rsp.extend_from_slice(&conn_result::SUCCESS.to_le_bytes());
        rsp.extend_from_slice(&0u16.to_le_bytes());
        let _ = self
            .send_signaling(
                handle,
                SignalingCommand::new(sig_codes::CONNECTION_RESPONSE, cmd.identifier, rsp),
            )
            .await;

        // Immediately send our ConfigurationRequest with our preferred receive MTU.
        self.send_our_config_request(handle, remote_cid, local_mtu)
            .await;
    }

    async fn on_connection_response(self: &Arc<Self>, handle: u16, cmd: SignalingCommand) {
        if cmd.data.len() < 8 {
            return;
        }
        let remote_cid = u16::from_le_bytes([cmd.data[0], cmd.data[1]]);
        let local_cid = u16::from_le_bytes([cmd.data[2], cmd.data[3]]);
        let result = u16::from_le_bytes([cmd.data[4], cmd.data[5]]);

        if result == conn_result::PENDING {
            let matches_pending = self
                .pending_conn_reqs
                .lock()
                .await
                .get(&(handle, cmd.identifier))
                .copied()
                == Some(local_cid);
            if !matches_pending {
                warn!(
                    handle,
                    sig_id = cmd.identifier,
                    local_cid,
                    "ignoring unsolicited L2CAP ConnectionResponse(PENDING)"
                );
                return;
            }
            // Peer returned Connection Pending (e.g. authorization/authentication in progress); keep waiting.
            debug!(
                handle,
                local_cid, remote_cid, "L2CAP ConnectionResponse pending"
            );
            return;
        }

        let matched_pending = {
            let mut pending = self.pending_conn_reqs.lock().await;
            if pending.get(&(handle, cmd.identifier)).copied() == Some(local_cid) {
                pending.remove(&(handle, cmd.identifier));
                true
            } else {
                false
            }
        };
        if !matched_pending {
            warn!(
                handle,
                sig_id = cmd.identifier,
                local_cid,
                remote_cid,
                result,
                "ignoring unsolicited or mismatched L2CAP ConnectionResponse"
            );
            return;
        }

        if result != conn_result::SUCCESS || remote_cid < 0x0040 {
            let waiter = self
                .channels
                .lock()
                .await
                .remove(&(handle, local_cid))
                .and_then(|c| c.outbound_waiter);
            if let Some(tx) = waiter {
                let msg = if result != conn_result::SUCCESS {
                    format!("L2CAP ConnectionResponse rejected with result 0x{result:04X}")
                } else {
                    format!(
                        "L2CAP ConnectionResponse returned invalid remote CID 0x{remote_cid:04X}"
                    )
                };
                let _ = tx.send(Err(BtError::L2cap(msg)));
            }
            return;
        }

        let local_mtu = {
            let mut chs = self.channels.lock().await;
            let Some(ch) = chs.get_mut(&(handle, local_cid)) else {
                return;
            };
            ch.remote_cid = remote_cid;
            ch.local_mtu
        };

        self.send_our_config_request(handle, remote_cid, local_mtu)
            .await;
    }

    async fn send_our_config_request(&self, handle: u16, remote_cid: u16, local_mtu: u16) {
        let sig_id = self.alloc_sig_id();
        let opts = L2capConfigOption::encode_list(&[L2capConfigOption::Mtu(local_mtu)]);
        let mut req = Vec::with_capacity(4 + opts.len());
        req.extend_from_slice(&remote_cid.to_le_bytes());
        req.extend_from_slice(&0u16.to_le_bytes()); // flags = 0 (no continuation)
        req.extend_from_slice(&opts);
        let _ = self
            .send_signaling(
                handle,
                SignalingCommand::new(sig_codes::CONFIGURATION_REQUEST, sig_id, req),
            )
            .await;
    }

    async fn on_configuration_request(self: &Arc<Self>, handle: u16, cmd: SignalingCommand) {
        if cmd.data.len() < 4 {
            return;
        }
        let local_cid = u16::from_le_bytes([cmd.data[0], cmd.data[1]]);
        let flags = u16::from_le_bytes([cmd.data[2], cmd.data[3]]);
        let continuation = (flags & 0x0001) != 0;

        let parsed_opts = match L2capConfigOption::decode_list(&cmd.data[4..]) {
            Ok(opts) => opts,
            Err(e) => {
                warn!(
                    handle,
                    local_cid, "invalid L2CAP ConfigRequest options: {e}"
                );
                return;
            }
        };

        let mut accepted_opts = Vec::new();
        let mut unknown_mandatory = Vec::new();
        let mut negotiated_mtu = None;
        let mut negotiated_flush = None;

        for opt in parsed_opts {
            match opt {
                L2capConfigOption::Mtu(mtu) => {
                    let effective = mtu.max(48);
                    negotiated_mtu = Some(effective);
                    accepted_opts.push(L2capConfigOption::Mtu(effective));
                }
                // CRITICAL AIRPODS INTEROP: AirPods routinely include Flush Timeout (0x02)
                // in L2CAP Configuration Requests. Explicitly accept and echo it with Success!
                L2capConfigOption::FlushTimeout(ft) => {
                    negotiated_flush = Some(ft);
                    accepted_opts.push(L2capConfigOption::FlushTimeout(ft));
                }
                L2capConfigOption::Qos(bytes) => {
                    accepted_opts.push(L2capConfigOption::Qos(bytes));
                }
                L2capConfigOption::RetransmissionAndFlowControl(bytes) => {
                    accepted_opts.push(L2capConfigOption::RetransmissionAndFlowControl(bytes));
                }
                L2capConfigOption::Fcs(fcs) => {
                    accepted_opts.push(L2capConfigOption::Fcs(fcs));
                }
                L2capConfigOption::Other { option_type, data } => {
                    // Per Bluetooth Core Spec Vol 3 Part A §5, bit 7 set means "hint" (safe to ignore).
                    if option_type & 0x80 == 0 {
                        unknown_mandatory.push(L2capConfigOption::Other { option_type, data });
                    }
                }
            }
        }

        let (remote_cid, ready_delivery) = {
            let mut chs = self.channels.lock().await;
            let Some(ch) = chs.get_mut(&(handle, local_cid)) else {
                return;
            };
            if ch.remote_cid == 0 {
                warn!(
                    handle,
                    local_cid,
                    "ignoring L2CAP ConfigurationRequest before peer remote CID is established"
                );
                return;
            }
            if let Some(mtu) = negotiated_mtu {
                ch.remote_mtu = mtu;
            }
            if let Some(ft) = negotiated_flush {
                ch.peer_flush_timeout = ft;
            }
            if unknown_mandatory.is_empty() && !continuation {
                ch.remote_config_done = true;
            }
            let rcid = ch.remote_cid;
            let ready = if unknown_mandatory.is_empty() {
                self.try_take_ready_channel(ch)
            } else {
                None
            };
            (rcid, ready)
        };

        let (result, rsp_opts) = if unknown_mandatory.is_empty() {
            (
                cfg_result::SUCCESS,
                L2capConfigOption::encode_list(&accepted_opts),
            )
        } else {
            (
                cfg_result::UNKNOWN_OPTIONS,
                L2capConfigOption::encode_list(&unknown_mandatory),
            )
        };

        let mut rsp = Vec::with_capacity(6 + rsp_opts.len());
        rsp.extend_from_slice(&remote_cid.to_le_bytes());
        rsp.extend_from_slice(&0u16.to_le_bytes()); // flags = 0
        rsp.extend_from_slice(&result.to_le_bytes());
        rsp.extend_from_slice(&rsp_opts);

        let _ = self
            .send_signaling(
                handle,
                SignalingCommand::new(sig_codes::CONFIGURATION_RESPONSE, cmd.identifier, rsp),
            )
            .await;

        if let Some(delivery) = ready_delivery {
            delivery.deliver(&self.channels).await;
        }
    }

    async fn on_configuration_response(self: &Arc<Self>, handle: u16, cmd: SignalingCommand) {
        if cmd.data.len() < 6 {
            return;
        }
        let local_cid = u16::from_le_bytes([cmd.data[0], cmd.data[1]]);
        let flags = u16::from_le_bytes([cmd.data[2], cmd.data[3]]);
        let result = u16::from_le_bytes([cmd.data[4], cmd.data[5]]);
        let continuation = (flags & 0x0001) != 0;

        let delivery = {
            let mut chs = self.channels.lock().await;
            if result != cfg_result::SUCCESS {
                if let Some(mut ch) = chs.remove(&(handle, local_cid)) {
                    if let Some(tx) = ch.outbound_waiter.take() {
                        let _ = tx.send(Err(BtError::L2cap(format!(
                            "peer rejected L2CAP ConfigurationResponse with result 0x{result:04X}"
                        ))));
                    }
                }
                return;
            }
            let Some(ch) = chs.get_mut(&(handle, local_cid)) else {
                return;
            };
            if !continuation {
                ch.local_config_done = true;
            }
            self.try_take_ready_channel(ch)
        };

        if let Some(d) = delivery {
            d.deliver(&self.channels).await;
        }
    }

    async fn on_disconnection_request(self: &Arc<Self>, handle: u16, cmd: SignalingCommand) {
        if cmd.data.len() < 4 {
            return;
        }
        let local_cid = u16::from_le_bytes([cmd.data[0], cmd.data[1]]);
        let remote_cid = u16::from_le_bytes([cmd.data[2], cmd.data[3]]);
        self.channels.lock().await.remove(&(handle, local_cid));

        let mut rsp = Vec::with_capacity(4);
        rsp.extend_from_slice(&local_cid.to_le_bytes());
        rsp.extend_from_slice(&remote_cid.to_le_bytes());
        let _ = self
            .send_signaling(
                handle,
                SignalingCommand::new(sig_codes::DISCONNECTION_RESPONSE, cmd.identifier, rsp),
            )
            .await;
    }

    async fn on_disconnection_response(self: &Arc<Self>, handle: u16, cmd: SignalingCommand) {
        if cmd.data.len() < 4 {
            return;
        }
        let local_cid = u16::from_le_bytes([cmd.data[2], cmd.data[3]]);
        self.channels.lock().await.remove(&(handle, local_cid));
    }

    async fn on_information_request(self: &Arc<Self>, handle: u16, cmd: SignalingCommand) {
        if cmd.data.len() < 2 {
            return;
        }
        let info_type = u16::from_le_bytes([cmd.data[0], cmd.data[1]]);
        let mut rsp = Vec::new();
        rsp.extend_from_slice(&info_type.to_le_bytes());
        match info_type {
            0x0002 => {
                // Extended Features Supported: Result=0x0000 (Success), Features=0x00000080 (Fixed Channels)
                rsp.extend_from_slice(&0x0000u16.to_le_bytes());
                rsp.extend_from_slice(&0x0000_0080u32.to_le_bytes());
            }
            0x0003 => {
                // Fixed Channels Supported: Result=0x0000 (Success), Bit 1 = L2CAP Signaling (CID 0x0001)
                rsp.extend_from_slice(&0x0000u16.to_le_bytes());
                rsp.extend_from_slice(&0x0000_0000_0000_0002u64.to_le_bytes());
            }
            _ => {
                // Not supported (0x0001)
                rsp.extend_from_slice(&0x0001u16.to_le_bytes());
            }
        }
        let _ = self
            .send_signaling(
                handle,
                SignalingCommand::new(sig_codes::INFORMATION_RESPONSE, cmd.identifier, rsp),
            )
            .await;
    }

    fn try_take_ready_channel(self: &Arc<Self>, ch: &mut ChannelState) -> Option<ChannelDelivery> {
        if !(ch.local_config_done && ch.remote_config_done) {
            return None;
        }
        let rx = ch.rx_pending.take()?;
        let channel = L2capChannel {
            handle: ch.handle,
            psm: ch.psm,
            local_cid: ch.local_cid,
            remote_cid: ch.remote_cid,
            local_mtu: ch.local_mtu,
            remote_mtu: ch.remote_mtu,
            peer_flush_timeout: ch.peer_flush_timeout,
            rx: Mutex::new(rx),
            manager: self.clone(),
        };

        if let Some(waiter) = ch.outbound_waiter.take() {
            return Some(ChannelDelivery::Outbound(waiter, channel));
        }
        if let Some(server_tx) = ch.inbound_deliver.take() {
            return Some(ChannelDelivery::Inbound(server_tx, channel));
        }
        None
    }

    async fn cleanup_disconnected_handle(&self, handle: u16) {
        self.cleanup_handle_for_epoch(handle, None).await;
    }

    async fn cleanup_handle_for_epoch(&self, handle: u16, keep_epoch: Option<u64>) {
        let (removed_channels, remaining_for_handle) = {
            let mut chs = self.channels.lock().await;
            let keys: Vec<(u16, u16)> = chs
                .iter()
                .filter(|&(&(h, _), ch)| {
                    h == handle && (keep_epoch.is_none() || ch.conn_epoch != keep_epoch)
                })
                .map(|(&k, _)| k)
                .collect();
            let mut removed = Vec::with_capacity(keys.len());
            for key in keys {
                if let Some(state) = chs.remove(&key) {
                    removed.push(state);
                }
            }
            let remaining: std::collections::HashSet<u16> = chs
                .keys()
                .filter(|&&(h, _)| h == handle)
                .map(|&(_, cid)| cid)
                .collect();
            (removed, remaining)
        };

        self.pending_conn_reqs
            .lock()
            .await
            .retain(|&(h, _), cid| h != handle || remaining_for_handle.contains(cid));
        if remaining_for_handle.is_empty() {
            self.acl_tx_locks.lock().await.remove(&handle);
        }

        for mut ch in removed_channels {
            if let Some(waiter) = ch.outbound_waiter.take() {
                let _ = waiter.send(Err(BtError::ChannelClosed(format!(
                    "ACL handle 0x{handle:04X} disconnected during L2CAP handshake"
                ))));
            }
        }
    }

    async fn reconcile_stale_handles(
        &self,
        reassembler: &mut L2capReassembler,
        tracked_epochs: &mut HashMap<u16, u64>,
    ) {
        let active_epochs = self.hci.active_handle_epochs();
        let mut candidate_handles = std::collections::HashSet::<u16>::new();
        candidate_handles.extend(tracked_epochs.keys().copied());
        candidate_handles.extend(active_epochs.keys().copied());
        candidate_handles.extend(reassembler.buffered_handles());
        {
            let chs = self.channels.lock().await;
            for &(h, _) in chs.keys() {
                candidate_handles.insert(h);
            }
        }
        {
            let pending = self.pending_conn_reqs.lock().await;
            for &(h, _) in pending.keys() {
                candidate_handles.insert(h);
            }
        }
        {
            let locks = self.acl_tx_locks.lock().await;
            for &h in locks.keys() {
                candidate_handles.insert(h);
            }
        }
        for h in candidate_handles {
            match active_epochs.get(&h).copied() {
                None => {
                    reassembler.clear_handle(h);
                    tracked_epochs.remove(&h);
                    self.cleanup_disconnected_handle(h).await;
                }
                Some(current_epoch) => {
                    let epoch_changed = tracked_epochs.get(&h).copied() != Some(current_epoch);
                    let has_stale_channel = {
                        let chs = self.channels.lock().await;
                        chs.values()
                            .any(|ch| ch.handle == h && ch.conn_epoch != Some(current_epoch))
                    };
                    if epoch_changed || has_stale_channel {
                        reassembler.clear_handle(h);
                        tracked_epochs.insert(h, current_epoch);
                        self.cleanup_handle_for_epoch(h, Some(current_epoch)).await;
                    }
                }
            }
        }
    }
}

enum ChannelDelivery {
    Outbound(oneshot::Sender<BtResult<L2capChannel>>, L2capChannel),
    Inbound(mpsc::Sender<L2capChannel>, L2capChannel),
}

impl ChannelDelivery {
    async fn deliver(self, channels: &Mutex<HashMap<(u16, u16), ChannelState>>) {
        match self {
            Self::Outbound(tx, ch) => {
                let handle = ch.acl_handle();
                let local_cid = ch.local_cid();
                if tx.send(Ok(ch)).is_err() {
                    channels.lock().await.remove(&(handle, local_cid));
                }
            }
            Self::Inbound(tx, ch) => {
                let handle = ch.acl_handle();
                let psm = ch.psm();
                let local_cid = ch.local_cid();
                match tx.try_send(ch) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        warn!(
                            handle,
                            psm = format_args!("0x{psm:04X}"),
                            cid = format_args!("0x{local_cid:04X}"),
                            "L2CAP inbound server queue full; dropping accepted channel to prevent signaling deadlock"
                        );
                        channels.lock().await.remove(&(handle, local_cid));
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        trace!(
                            handle,
                            psm = format_args!("0x{psm:04X}"),
                            cid = format_args!("0x{local_cid:04X}"),
                            "L2CAP inbound server receiver dropped"
                        );
                        channels.lock().await.remove(&(handle, local_cid));
                    }
                }
            }
        }
    }
}

fn spawn_l2cap_rx_loop(
    manager: Weak<L2capManager>,
    mut acl_rx: mpsc::Receiver<HciAclPacket>,
    mut hci_events: broadcast::Receiver<ParsedHciEvent>,
    mut tracked_epochs: HashMap<u16, u64>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut reassembler = L2capReassembler::new();
        let mut events_open = true;
        loop {
            tokio::select! {
                biased;
                ev = hci_events.recv(), if events_open => {
                    match ev {
                        Ok(ParsedHciEvent::DisconnectionComplete { status: 0x00, handle, .. }) => {
                            let Some(mgr) = manager.upgrade() else {
                                break;
                            };
                            let clean_handle = handle & 0x0FFF;
                            let active_epoch = mgr.hci.handle_connection_epoch(clean_handle);
                            reassembler.clear_handle(clean_handle);
                            if let Some(ep) = active_epoch {
                                tracked_epochs.insert(clean_handle, ep);
                            } else {
                                tracked_epochs.remove(&clean_handle);
                            }
                            mgr.cleanup_handle_for_epoch(clean_handle, active_epoch).await;
                        }
                        Ok(ParsedHciEvent::ConnectionComplete { status: 0x00, handle, .. }) => {
                            let Some(mgr) = manager.upgrade() else {
                                break;
                            };
                            let clean_handle = handle & 0x0FFF;
                            let active_epoch = mgr.hci.handle_connection_epoch(clean_handle);
                            reassembler.clear_handle(clean_handle);
                            if let Some(ep) = active_epoch {
                                tracked_epochs.insert(clean_handle, ep);
                            } else {
                                tracked_epochs.remove(&clean_handle);
                            }
                            mgr.cleanup_handle_for_epoch(clean_handle, active_epoch).await;
                        }
                        Ok(_) => {}
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            let Some(mgr) = manager.upgrade() else {
                                break;
                            };
                            warn!(skipped, "L2CAP HCI event loop lagged; reconciling stale ACL handles");
                            mgr.reconcile_stale_handles(&mut reassembler, &mut tracked_epochs).await;
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            events_open = false;
                        }
                    }
                }
                maybe_acl = acl_rx.recv() => {
                    let Some(acl) = maybe_acl else {
                        break;
                    };
                    let Some(mgr) = manager.upgrade() else {
                        break;
                    };
                    if let Some(frame) = reassembler.push(acl) {
                        mgr.handle_frame(frame).await;
                    }
                }
            }
        }
    })
}
