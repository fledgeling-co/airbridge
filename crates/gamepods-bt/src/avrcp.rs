//! Minimal AVRCP 1.6 over AVCTP (`PSM 0x0017`):
//! - `SetAbsoluteVolume` (7-bit `0x00..=0x7F` send & receive)
//! - `RegisterNotification(VolumeChanged)` (`Interim` / `Changed` parsing + responder)
//! - `PassThrough` key events (AirPods stem clicks: Play, Pause, Next, Previous, Stop, Volume, Mute)

use crate::error::{BtError, BtResult};
use crate::l2cap::{psm, L2capChannel, L2capManager, DEFAULT_L2CAP_MTU};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

/// Default timeout for AVRCP request-response transactions.
pub const AVRCP_TIMEOUT: Duration = Duration::from_secs(5);

/// AVCTP Profile Identifier for AVRCP (`0x110E`).
pub const PID_AVRCP: u16 = 0x110E;

/// Bluetooth SIG Company ID for AVRCP Vendor Dependent PDUs (`0x001958`).
pub const BT_SIG_COMPANY_ID: [u8; 3] = [0x00, 0x19, 0x58];

/// AV/C Command & Response Type (`ctype`) codes.
pub mod ctype {
    pub const CONTROL: u8 = 0x00;
    pub const STATUS: u8 = 0x01;
    pub const NOTIFY: u8 = 0x03;

    pub const NOT_IMPLEMENTED: u8 = 0x08;
    pub const ACCEPTED: u8 = 0x09;
    pub const REJECTED: u8 = 0x0A;
    pub const STABLE: u8 = 0x0C;
    pub const CHANGED: u8 = 0x0D;
    pub const INTERIM: u8 = 0x0F;
}

/// AV/C Subunit + Opcode constants.
pub mod avc {
    /// Panel Subunit (type 9 << 3 | id 0 = 0x48).
    pub const SUBUNIT_PANEL: u8 = 0x48;
    pub const OPCODE_VENDOR_DEPENDENT: u8 = 0x00;
    pub const OPCODE_PASS_THROUGH: u8 = 0x7C;
}

/// AVRCP Vendor-Dependent PDU IDs.
pub mod pdu {
    pub const GET_CAPABILITIES: u8 = 0x10;
    pub const REGISTER_NOTIFICATION: u8 = 0x31;
    pub const SET_ABSOLUTE_VOLUME: u8 = 0x50;
}

/// AVRCP Notification Event IDs.
pub mod event_id {
    pub const VOLUME_CHANGED: u8 = 0x0D;
}

/// AVRCP `PassThrough` operation identifiers (AirPods stem clicks & media keys).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassThroughOp {
    VolumeUp,
    VolumeDown,
    Mute,
    Play,
    Stop,
    Pause,
    Next,
    Previous,
    Other(u8),
}

impl PassThroughOp {
    /// Decode 7-bit AV/C PassThrough operation ID.
    pub const fn from_id(id: u8) -> Self {
        match id & 0x7F {
            0x41 => Self::VolumeUp,
            0x42 => Self::VolumeDown,
            0x43 => Self::Mute,
            0x44 => Self::Play,
            0x45 => Self::Stop,
            0x46 => Self::Pause,
            0x4B => Self::Next,
            0x4C => Self::Previous,
            other => Self::Other(other),
        }
    }

    /// Encode to 7-bit AV/C PassThrough operation ID.
    pub const fn to_id(self) -> u8 {
        match self {
            Self::VolumeUp => 0x41,
            Self::VolumeDown => 0x42,
            Self::Mute => 0x43,
            Self::Play => 0x44,
            Self::Stop => 0x45,
            Self::Pause => 0x46,
            Self::Next => 0x4B,
            Self::Previous => 0x4C,
            Self::Other(id) => id & 0x7F,
        }
    }
}

/// PassThrough button state (pressed vs released).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    Pressed,
    Released,
}

/// High-level AVRCP events emitted by [`AvrcpSession`] to upper layers.
#[derive(Debug, Clone, PartialEq)]
pub enum AvrcpEvent {
    /// Peer reported a volume value (either `Interim` or `Changed` from `RegisterNotification(VolumeChanged)`
    /// or an incoming `SetAbsoluteVolume` command).
    VolumeChanged {
        /// Raw 7-bit AVRCP volume (`0..=127`).
        volume: u8,
        /// Normalized volume (`0.0..=1.0`).
        normalized: f32,
        /// `true` if this came from an initial `Interim` snapshot, `false` if an active change.
        interim: bool,
    },
    /// Peer pressed or released a stem/media button (`Play`, `Pause`, `Next`, `Previous`, etc.).
    PassThrough { op: PassThroughOp, state: KeyState },
}

/// Convert 7-bit AVRCP volume (`0..=127`) to `0.0..=1.0`.
pub fn avrcp_volume_to_normalized(vol: u8) -> f32 {
    (f32::from(vol & 0x7F) / 127.0).clamp(0.0, 1.0)
}

/// Convert normalized `0.0..=1.0` scalar to 7-bit AVRCP volume (`0..=127`).
pub fn normalized_to_avrcp_volume(norm: f32) -> u8 {
    (norm.clamp(0.0, 1.0) * 127.0).round() as u8
}

/// Decoded AVCTP Single Packet framing envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvctpFrame {
    /// 4-bit transaction label (`0..=15`).
    pub tx_label: u8,
    /// `false` = Command (`C/R = 0`), `true` = Response (`C/R = 1`).
    pub is_response: bool,
    /// Invalid Profile ID flag.
    pub ipid: bool,
    /// 16-bit Profile Identifier (`0x110E` for AVRCP).
    pub pid: u16,
    /// AV/C frame bytes.
    pub avc_payload: Vec<u8>,
}

impl AvctpFrame {
    /// Encode single-packet AVCTP frame `[hdr, pid_hi, pid_lo, payload...]`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(3 + self.avc_payload.len());
        let b0 = ((self.tx_label & 0x0F) << 4)
            | ((u8::from(self.is_response)) << 1)
            | u8::from(self.ipid);
        out.push(b0);
        out.extend_from_slice(&self.pid.to_be_bytes());
        out.extend_from_slice(&self.avc_payload);
        out
    }

    /// Decode a single-packet AVCTP frame.
    pub fn from_bytes(raw: &[u8]) -> BtResult<Self> {
        if raw.len() < 3 {
            return Err(BtError::Avrcp(format!(
                "truncated AVCTP header ({} bytes)",
                raw.len()
            )));
        }
        let tx_label = (raw[0] >> 4) & 0x0F;
        let pkt_type = (raw[0] >> 2) & 0x03;
        if pkt_type != 0 {
            return Err(BtError::Avrcp(format!(
                "unsupported fragmented AVCTP packet type {pkt_type}"
            )));
        }
        let is_response = (raw[0] & 0x02) != 0;
        let ipid = (raw[0] & 0x01) != 0;
        let pid = u16::from_be_bytes([raw[1], raw[2]]);
        Ok(Self {
            tx_label,
            is_response,
            ipid,
            pid,
            avc_payload: raw[3..].to_vec(),
        })
    }
}

/// Encode an AVRCP Vendor Dependent AV/C frame.
pub fn encode_vendor_dependent(ctype_code: u8, pdu_id: u8, params: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + params.len());
    out.push(ctype_code & 0x0F);
    out.push(avc::SUBUNIT_PANEL);
    out.push(avc::OPCODE_VENDOR_DEPENDENT);
    out.extend_from_slice(&BT_SIG_COMPANY_ID);
    out.push(pdu_id);
    out.push(0x00); // Packet Type = Single
    out.extend_from_slice(&(params.len() as u16).to_be_bytes());
    out.extend_from_slice(params);
    out
}

/// Encode an AVRCP `SetAbsoluteVolume` command AV/C payload (`volume` masked to 7 bits `0..=127`).
pub fn encode_set_absolute_volume_cmd(volume: u8) -> Vec<u8> {
    encode_vendor_dependent(ctype::CONTROL, pdu::SET_ABSOLUTE_VOLUME, &[volume & 0x7F])
}

/// Encode an AVRCP `RegisterNotification(EVENT_VOLUME_CHANGED)` AV/C command payload.
pub fn encode_register_volume_notification_cmd() -> Vec<u8> {
    encode_vendor_dependent(
        ctype::NOTIFY,
        pdu::REGISTER_NOTIFICATION,
        &[event_id::VOLUME_CHANGED, 0x00, 0x00, 0x00, 0x00],
    )
}

/// Encode an AVRCP `PassThrough` AV/C frame.
pub fn encode_passthrough(ctype_code: u8, op: PassThroughOp, state: KeyState) -> Vec<u8> {
    let released = u8::from(state == KeyState::Released);
    vec![
        ctype_code & 0x0F,
        avc::SUBUNIT_PANEL,
        avc::OPCODE_PASS_THROUGH,
        (released << 7) | (op.to_id() & 0x7F),
        0x00, // operation_data_length
    ]
}

/// Parsed AVRCP AV/C message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedAvrcpMessage {
    VendorDependent {
        ctype: u8,
        pdu_id: u8,
        params: Vec<u8>,
    },
    PassThrough {
        ctype: u8,
        op: PassThroughOp,
        state: KeyState,
    },
    Other {
        ctype: u8,
        opcode: u8,
    },
}

/// Decode an AV/C payload carried inside an AVRCP AVCTP frame.
pub fn parse_avc_payload(raw: &[u8]) -> BtResult<ParsedAvrcpMessage> {
    if raw.len() < 3 {
        return Err(BtError::Avrcp(format!(
            "truncated AV/C header ({} bytes)",
            raw.len()
        )));
    }
    let ctype_code = raw[0] & 0x0F;
    let opcode = raw[2];
    match opcode {
        avc::OPCODE_VENDOR_DEPENDENT => {
            if raw.len() < 10 {
                return Err(BtError::Avrcp(
                    "truncated AVRCP vendor-dependent PDU".into(),
                ));
            }
            if raw[3..6] != BT_SIG_COMPANY_ID {
                return Ok(ParsedAvrcpMessage::Other {
                    ctype: ctype_code,
                    opcode,
                });
            }
            let pdu_id = raw[6];
            let param_len = u16::from_be_bytes([raw[8], raw[9]]) as usize;
            if raw.len() < 10 + param_len {
                return Err(BtError::Avrcp(
                    "truncated AVRCP vendor-dependent params".into(),
                ));
            }
            Ok(ParsedAvrcpMessage::VendorDependent {
                ctype: ctype_code,
                pdu_id,
                params: raw[10..10 + param_len].to_vec(),
            })
        }
        avc::OPCODE_PASS_THROUGH => {
            if raw.len() < 5 {
                return Err(BtError::Avrcp("truncated AV/C PassThrough PDU".into()));
            }
            let op_byte = raw[3];
            let state = if (op_byte & 0x80) != 0 {
                KeyState::Released
            } else {
                KeyState::Pressed
            };
            let op = PassThroughOp::from_id(op_byte & 0x7F);
            Ok(ParsedAvrcpMessage::PassThrough {
                ctype: ctype_code,
                op,
                state,
            })
        }
        _ => Ok(ParsedAvrcpMessage::Other {
            ctype: ctype_code,
            opcode,
        }),
    }
}

struct PendingNotification {
    peer_tx_label: u8,
}

/// Asynchronous AVRCP 1.6 session layered on top of an AVCTP `L2capChannel` (`PSM 0x0017`).
pub struct AvrcpSession {
    channel: Arc<L2capChannel>,
    next_tx_label: AtomicU8,
    pending: Arc<Mutex<HashMap<u8, oneshot::Sender<ParsedAvrcpMessage>>>>,
    /// Tracks active outbound `RegisterNotification(VolumeChanged)` transaction label so
    /// asynchronous `Changed (0x0D)` follow-ups are parsed cleanly even after `Interim (0x0F)`.
    outbound_vol_notify_tx: Arc<Mutex<Option<u8>>>,
    /// Tracks an incoming peer `RegisterNotification(VolumeChanged)` waiting for local volume change.
    inbound_vol_notify: Arc<Mutex<Option<PendingNotification>>>,
    /// Current local 7-bit volume (`0..=127`) returned for incoming `RegisterNotification` interim replies.
    local_volume: Arc<AtomicU8>,
    events_rx: Mutex<Option<mpsc::Receiver<AvrcpEvent>>>,
    rx_task: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for AvrcpSession {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.rx_task.try_lock() {
            if let Some(h) = guard.take() {
                h.abort();
            }
        }
        if let Ok(mut pending) = self.pending.try_lock() {
            pending.clear();
        }
    }
}

impl AvrcpSession {
    /// Start an AVRCP session on an open AVCTP `L2capChannel` (`PSM 0x0017`).
    pub fn new(channel: L2capChannel, initial_volume_7bit: u8) -> Arc<Self> {
        let channel = Arc::new(channel);
        let pending = Arc::new(Mutex::new(HashMap::new()));
        let outbound_vol_notify_tx = Arc::new(Mutex::new(None));
        let inbound_vol_notify = Arc::new(Mutex::new(None));
        let local_volume = Arc::new(AtomicU8::new(initial_volume_7bit & 0x7F));
        let (events_tx, events_rx) = mpsc::channel(64);

        let task = spawn_avrcp_loop(
            channel.clone(),
            pending.clone(),
            outbound_vol_notify_tx.clone(),
            inbound_vol_notify.clone(),
            local_volume.clone(),
            events_tx,
        );

        Arc::new(Self {
            channel,
            next_tx_label: AtomicU8::new(1),
            pending,
            outbound_vol_notify_tx,
            inbound_vol_notify,
            local_volume,
            events_rx: Mutex::new(Some(events_rx)),
            rx_task: Mutex::new(Some(task)),
        })
    }

    /// Connect outbound AVCTP (`PSM 0x0017`) via [`L2capManager`] and start an [`AvrcpSession`].
    pub async fn connect(
        l2cap: &Arc<L2capManager>,
        acl_handle: u16,
        initial_volume_7bit: u8,
    ) -> BtResult<Arc<Self>> {
        let ch = l2cap
            .open_channel(acl_handle, psm::AVCTP, DEFAULT_L2CAP_MTU)
            .await?;
        Ok(Self::new(ch, initial_volume_7bit))
    }

    /// Shut down the background AVRCP receive task and wake any pending command waiters.
    pub async fn shutdown(&self) {
        if let Some(h) = self.rx_task.lock().await.take() {
            h.abort();
        }
        self.pending.lock().await.clear();
        *self.outbound_vol_notify_tx.lock().await = None;
    }

    /// Take the stream of parsed [`AvrcpEvent`]s (`VolumeChanged`, `PassThrough`).
    pub async fn take_event_receiver(&self) -> Option<mpsc::Receiver<AvrcpEvent>> {
        self.events_rx.lock().await.take()
    }

    /// Send AVRCP `SetAbsoluteVolume` (`0x50`) (`volume` is 7-bit `0..=127`) and return the peer's acknowledged volume.
    pub async fn set_absolute_volume(&self, volume_7bit: u8) -> BtResult<u8> {
        let clamped = volume_7bit & 0x7F;
        self.local_volume.store(clamped, Ordering::Relaxed);
        let payload = encode_set_absolute_volume_cmd(clamped);
        let rsp = self.send_command_await_reply(payload).await?;
        match rsp {
            ParsedAvrcpMessage::VendorDependent {
                ctype: ctype::ACCEPTED,
                pdu_id: pdu::SET_ABSOLUTE_VOLUME,
                params,
            } if !params.is_empty() => Ok(params[0] & 0x7F),
            ParsedAvrcpMessage::VendorDependent {
                ctype: c,
                pdu_id: pdu::SET_ABSOLUTE_VOLUME,
                ..
            } => Err(BtError::Avrcp(format!(
                "SetAbsoluteVolume returned unexpected ctype 0x{c:02X}"
            ))),
            other => Err(BtError::Avrcp(format!(
                "unexpected SetAbsoluteVolume reply: {other:?}"
            ))),
        }
    }

    /// Send AVRCP `RegisterNotification(EVENT_VOLUME_CHANGED)` (`0x31`, `0x0D`) and return the peer's
    /// initial `Interim` 7-bit volume (`0..=127`). Subsequent `Changed` notifications arrive as [`AvrcpEvent::VolumeChanged`].
    pub async fn register_volume_changed(&self) -> BtResult<u8> {
        let (tx_label, rx) = self.alloc_and_register_tx(true).await?;

        let frame = AvctpFrame {
            tx_label,
            is_response: false,
            ipid: false,
            pid: PID_AVRCP,
            avc_payload: encode_register_volume_notification_cmd(),
        };

        if let Err(e) = self.channel.send(&frame.to_bytes()).await {
            self.pending.lock().await.remove(&tx_label);
            self.clear_vol_notify_tx(tx_label).await;
            return Err(e);
        }

        let rsp = match tokio::time::timeout(AVRCP_TIMEOUT, rx).await {
            Ok(Ok(m)) => m,
            Ok(Err(_)) => {
                self.clear_vol_notify_tx(tx_label).await;
                return Err(BtError::ChannelClosed(
                    "AVRCP channel closed waiting for RegisterNotification Interim".into(),
                ));
            }
            Err(_) => {
                self.pending.lock().await.remove(&tx_label);
                self.clear_vol_notify_tx(tx_label).await;
                return Err(BtError::Timeout(
                    "AVRCP RegisterNotification(VolumeChanged) timed out".into(),
                ));
            }
        };

        match rsp {
            ParsedAvrcpMessage::VendorDependent {
                ctype: ctype::INTERIM | ctype::CHANGED,
                pdu_id: pdu::REGISTER_NOTIFICATION,
                params,
            } if params.len() >= 2 && params[0] == event_id::VOLUME_CHANGED => Ok(params[1] & 0x7F),
            other => {
                self.clear_vol_notify_tx(tx_label).await;
                Err(BtError::Avrcp(format!(
                    "unexpected RegisterNotification(VolumeChanged) response: {other:?}"
                )))
            }
        }
    }

    /// Push a `Changed (0x0D)` volume update to the peer if the peer registered `RegisterNotification(VolumeChanged)`.
    pub async fn notify_local_volume_changed(&self, volume_7bit: u8) -> BtResult<bool> {
        let clamped = volume_7bit & 0x7F;
        self.local_volume.store(clamped, Ordering::Relaxed);
        let maybe_peer = self.inbound_vol_notify.lock().await.take();
        let Some(notif) = maybe_peer else {
            return Ok(false);
        };
        let avc = encode_vendor_dependent(
            ctype::CHANGED,
            pdu::REGISTER_NOTIFICATION,
            &[event_id::VOLUME_CHANGED, clamped],
        );
        let frame = AvctpFrame {
            tx_label: notif.peer_tx_label,
            is_response: true,
            ipid: false,
            pid: PID_AVRCP,
            avc_payload: avc,
        };
        self.channel.send(&frame.to_bytes()).await?;
        Ok(true)
    }

    /// Send an AVRCP `PassThrough` press+release pair to the peer.
    pub async fn send_passthrough(&self, op: PassThroughOp) -> BtResult<()> {
        for state in [KeyState::Pressed, KeyState::Released] {
            let avc = encode_passthrough(ctype::CONTROL, op, state);
            let _ = self.send_command_await_reply(avc).await?;
        }
        Ok(())
    }

    async fn alloc_and_register_tx(
        &self,
        is_vol_notify: bool,
    ) -> BtResult<(u8, oneshot::Receiver<ParsedAvrcpMessage>)> {
        let mut pending = self.pending.lock().await;
        let mut vol_tx = self.outbound_vol_notify_tx.lock().await;

        let reserved_vol = *vol_tx;
        let start = self.next_tx_label.load(Ordering::Relaxed) & 0x0F;
        let mut chosen = None;
        for offset in 0..16u8 {
            let candidate = start.wrapping_add(offset) & 0x0F;
            if Some(candidate) == reserved_vol || pending.contains_key(&candidate) {
                continue;
            }
            chosen = Some(candidate);
            break;
        }

        let Some(tx_label) = chosen else {
            return Err(BtError::Avrcp(
                "all 16 AVCTP transaction labels are currently in use".into(),
            ));
        };

        self.next_tx_label
            .store(tx_label.wrapping_add(1) & 0x0F, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        pending.insert(tx_label, tx);
        if is_vol_notify {
            *vol_tx = Some(tx_label);
        }
        Ok((tx_label, rx))
    }

    async fn clear_vol_notify_tx(&self, tx_label: u8) {
        let mut tracked = self.outbound_vol_notify_tx.lock().await;
        if *tracked == Some(tx_label) {
            *tracked = None;
        }
    }

    async fn send_command_await_reply(&self, avc_payload: Vec<u8>) -> BtResult<ParsedAvrcpMessage> {
        let (tx_label, rx) = self.alloc_and_register_tx(false).await?;

        let frame = AvctpFrame {
            tx_label,
            is_response: false,
            ipid: false,
            pid: PID_AVRCP,
            avc_payload,
        };
        if let Err(e) = self.channel.send(&frame.to_bytes()).await {
            self.pending.lock().await.remove(&tx_label);
            return Err(e);
        }

        match tokio::time::timeout(AVRCP_TIMEOUT, rx).await {
            Ok(Ok(msg)) => Ok(msg),
            Ok(Err(_)) => Err(BtError::ChannelClosed(
                "AVRCP response channel closed".into(),
            )),
            Err(_) => {
                self.pending.lock().await.remove(&tx_label);
                Err(BtError::Timeout("AVRCP command timed out".into()))
            }
        }
    }
}

fn spawn_avrcp_loop(
    channel: Arc<L2capChannel>,
    pending: Arc<Mutex<HashMap<u8, oneshot::Sender<ParsedAvrcpMessage>>>>,
    outbound_vol_notify_tx: Arc<Mutex<Option<u8>>>,
    inbound_vol_notify: Arc<Mutex<Option<PendingNotification>>>,
    local_volume: Arc<AtomicU8>,
    events_tx: mpsc::Sender<AvrcpEvent>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(raw) = channel.recv().await {
            let frame = match AvctpFrame::from_bytes(&raw) {
                Ok(f) => f,
                Err(e) => {
                    warn!("ignoring malformed AVCTP frame: {e}");
                    continue;
                }
            };

            if frame.pid != PID_AVRCP {
                if !frame.is_response {
                    let reject = AvctpFrame {
                        tx_label: frame.tx_label,
                        is_response: true,
                        ipid: true,
                        pid: frame.pid,
                        avc_payload: vec![],
                    };
                    let _ = channel.send(&reject.to_bytes()).await;
                }
                continue;
            }

            if frame.is_response && frame.ipid {
                debug!(
                    tx_label = frame.tx_label,
                    pid = format_args!("0x{:04X}", frame.pid),
                    "received AVCTP IPID response; failing pending transaction"
                );
                let _ = pending.lock().await.remove(&frame.tx_label);
                let mut tracked = outbound_vol_notify_tx.lock().await;
                if *tracked == Some(frame.tx_label) {
                    *tracked = None;
                }
                continue;
            }

            let parsed = match parse_avc_payload(&frame.avc_payload) {
                Ok(m) => m,
                Err(e) => {
                    warn!("ignoring malformed AV/C payload: {e}");
                    continue;
                }
            };

            if frame.is_response {
                // Check for asynchronous `Changed` follow-up on our active `RegisterNotification(VolumeChanged)`.
                if let ParsedAvrcpMessage::VendorDependent {
                    ctype: c,
                    pdu_id: pdu::REGISTER_NOTIFICATION,
                    ref params,
                } = parsed
                {
                    if matches!(c, ctype::INTERIM | ctype::CHANGED)
                        && params.len() >= 2
                        && params[0] == event_id::VOLUME_CHANGED
                    {
                        let mut tracked = outbound_vol_notify_tx.lock().await;
                        if *tracked == Some(frame.tx_label) {
                            let vol = params[1] & 0x7F;
                            let interim = c == ctype::INTERIM;
                            let _ = events_tx.try_send(AvrcpEvent::VolumeChanged {
                                volume: vol,
                                normalized: avrcp_volume_to_normalized(vol),
                                interim,
                            });
                            if c == ctype::CHANGED {
                                // Per AVRCP spec, notification completes on CHANGED; clear tracked label.
                                *tracked = None;
                            }
                        }
                    }
                }

                if let Some(waiter) = pending.lock().await.remove(&frame.tx_label) {
                    let _ = waiter.send(parsed);
                }
            } else {
                // Incoming Command from peer (AirPods stem clicks, volume commands, or GetCapabilities).
                let rsp_avc = handle_incoming_avrcp_command(
                    frame.tx_label,
                    &parsed,
                    &inbound_vol_notify,
                    &local_volume,
                    &events_tx,
                )
                .await;
                let rsp_frame = AvctpFrame {
                    tx_label: frame.tx_label,
                    is_response: true,
                    ipid: false,
                    pid: PID_AVRCP,
                    avc_payload: rsp_avc,
                };
                if let Err(e) = channel.send(&rsp_frame.to_bytes()).await {
                    debug!("failed to send AVRCP response: {e}");
                    break;
                }
            }
        }
        pending.lock().await.clear();
        *outbound_vol_notify_tx.lock().await = None;
    })
}

async fn handle_incoming_avrcp_command(
    peer_tx_label: u8,
    msg: &ParsedAvrcpMessage,
    inbound_vol_notify: &Arc<Mutex<Option<PendingNotification>>>,
    local_volume: &Arc<AtomicU8>,
    events_tx: &mpsc::Sender<AvrcpEvent>,
) -> Vec<u8> {
    match msg {
        ParsedAvrcpMessage::PassThrough { op, state, .. } => {
            trace!(?op, ?state, "received AVRCP PassThrough key event");
            let _ = events_tx.try_send(AvrcpEvent::PassThrough {
                op: *op,
                state: *state,
            });
            encode_passthrough(ctype::ACCEPTED, *op, *state)
        }
        ParsedAvrcpMessage::VendorDependent {
            pdu_id: pdu::GET_CAPABILITIES,
            params,
            ..
        } => {
            let cap_id = params.first().copied().unwrap_or(0);
            match cap_id {
                // 0x02 = Company ID supported
                0x02 => encode_vendor_dependent(
                    ctype::STABLE,
                    pdu::GET_CAPABILITIES,
                    &[0x02, 0x01, 0x00, 0x19, 0x58],
                ),
                // 0x03 = Events Supported -> VolumeChanged (0x0D)
                0x03 => encode_vendor_dependent(
                    ctype::STABLE,
                    pdu::GET_CAPABILITIES,
                    &[0x03, 0x01, event_id::VOLUME_CHANGED],
                ),
                _ => encode_vendor_dependent(
                    ctype::REJECTED,
                    pdu::GET_CAPABILITIES,
                    &[0x01], // Invalid Parameter
                ),
            }
        }
        ParsedAvrcpMessage::VendorDependent {
            pdu_id: pdu::SET_ABSOLUTE_VOLUME,
            params,
            ..
        } => {
            if let Some(&raw_vol) = params.first() {
                let vol = raw_vol & 0x7F;
                local_volume.store(vol, Ordering::Relaxed);
                let _ = events_tx.try_send(AvrcpEvent::VolumeChanged {
                    volume: vol,
                    normalized: avrcp_volume_to_normalized(vol),
                    interim: false,
                });
                encode_vendor_dependent(ctype::ACCEPTED, pdu::SET_ABSOLUTE_VOLUME, &[vol])
            } else {
                encode_vendor_dependent(ctype::REJECTED, pdu::SET_ABSOLUTE_VOLUME, &[0x01])
            }
        }
        ParsedAvrcpMessage::VendorDependent {
            pdu_id: pdu::REGISTER_NOTIFICATION,
            params,
            ..
        } => {
            if params.first().copied() == Some(event_id::VOLUME_CHANGED) {
                *inbound_vol_notify.lock().await = Some(PendingNotification { peer_tx_label });
                let vol = local_volume.load(Ordering::Relaxed) & 0x7F;
                encode_vendor_dependent(
                    ctype::INTERIM,
                    pdu::REGISTER_NOTIFICATION,
                    &[event_id::VOLUME_CHANGED, vol],
                )
            } else {
                encode_vendor_dependent(ctype::NOT_IMPLEMENTED, pdu::REGISTER_NOTIFICATION, &[0x01])
            }
        }
        ParsedAvrcpMessage::VendorDependent { pdu_id, .. } => {
            encode_vendor_dependent(ctype::NOT_IMPLEMENTED, *pdu_id, &[0x00])
        }
        ParsedAvrcpMessage::Other { opcode, .. } => {
            vec![ctype::NOT_IMPLEMENTED, avc::SUBUNIT_PANEL, *opcode]
        }
    }
}
