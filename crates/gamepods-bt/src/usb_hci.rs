//! Pure-Rust USB Bluetooth HCI transport via `nusb` (Windows / Linux / macOS).
//!
//! Implements the Bluetooth Core Spec Vol 4 Part B USB Transport Layer:
//! - EP0 Class Control OUT (`bmRequestType=0x20`, `bRequest=0x00`) for HCI commands
//! - Interrupt IN endpoint (`0x81` typical) for HCI events, including the Barrot `33FA:0012`
//!   trailing-byte packet-boundary trim quirk
//! - Bulk IN (`0x82` typical) and Bulk OUT (`0x02` typical) for ACL data
//! - Best-effort USB device reset

use crate::error::{BtError, BtResult};
use crate::transport::{
    BoxFuture, HciAclPacket, HciCommand, HciEvent, HciRxPacket, HciTransport, TransportInfo,
};
use crate::usb_check::{
    needs_barrot_event_trim, UsbDeviceSnapshot, USB_CLASS_WIRELESS, USB_PROTOCOL_BLUETOOTH,
    USB_SUBCLASS_RF,
};
use nusb::descriptors::TransferType;
use nusb::transfer::{
    Buffer, Bulk, ControlOut, ControlType, Direction, In, Interrupt, Out, Recipient, TransferError,
};
use nusb::{Device, Endpoint, Interface};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

/// Default timeout for EP0 USB HCI command control transfers.
const CONTROL_OUT_TIMEOUT: Duration = Duration::from_secs(2);

/// Default timeout for USB Bulk OUT ACL transfers.
const BULK_OUT_TIMEOUT: Duration = Duration::from_secs(2);

/// Bounded wait when draining cancelled Bulk OUT transfers.
const BULK_OUT_CANCEL_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);

/// Maximum buffered byte length accepted by [`AclReassembler`] before resetting to recover from desync.
pub const MAX_ACL_REASSEMBLY_BYTES: usize = 16 * 1024;

/// Initial backoff delay after a non-stall USB IN transfer error.
const USB_IN_ERROR_BACKOFF_INITIAL: Duration = Duration::from_millis(10);

/// Maximum exponential backoff delay between USB IN transfer retries.
const USB_IN_ERROR_BACKOFF_MAX: Duration = Duration::from_millis(250);

/// Maximum consecutive non-stall USB IN transfer errors before exiting the reader loop.
const USB_IN_MAX_CONSECUTIVE_ERRORS: u32 = 32;

/// Reassembles HCI Event packets arriving over USB Interrupt IN transfers.
///
/// Handles both:
/// 1. Standard multi-packet events split across `wMaxPacketSize` (typically 16-byte) Interrupt IN chunks.
/// 2. The Barrot `33FA:0012` / `33FA:0010` firmware quirk where an Interrupt IN transfer carries
///    extra trailing garbage/padding bytes after `2 + param_len` in the final transfer chunk.
///    When `barrot_trim_quirk` is enabled, any trailing bytes past the completed event length
///    are trimmed at the USB transfer boundary so they cannot corrupt the next HCI event header.
#[derive(Debug, Clone)]
pub struct EventReassembler {
    barrot_trim_quirk: bool,
    buf: Vec<u8>,
    trimmed_bytes_total: u64,
    trimmed_packets_total: u64,
}

impl EventReassembler {
    /// Construct a new HCI event reassembler.
    pub fn new(barrot_trim_quirk: bool) -> Self {
        Self {
            barrot_trim_quirk,
            buf: Vec::with_capacity(260),
            trimmed_bytes_total: 0,
            trimmed_packets_total: 0,
        }
    }

    /// Returns whether Barrot trailing-byte trimming is active.
    pub const fn barrot_trim_enabled(&self) -> bool {
        self.barrot_trim_quirk
    }

    /// Cumulative number of trailing padding/garbage bytes discarded by the Barrot quirk.
    pub const fn trimmed_bytes_total(&self) -> u64 {
        self.trimmed_bytes_total
    }

    /// Cumulative number of USB transfers that required trailing-byte trimming.
    pub const fn trimmed_packets_total(&self) -> u64 {
        self.trimmed_packets_total
    }

    /// Discard any partially buffered event bytes (e.g. after a transport reset).
    pub fn clear(&mut self) {
        self.buf.clear();
    }

    /// Feed one completed USB Interrupt IN transfer payload and emit any completed HCI events.
    pub fn push_transfer(&mut self, chunk: &[u8]) -> Vec<HciEvent> {
        if chunk.is_empty() {
            return Vec::new();
        }
        self.buf.extend_from_slice(chunk);

        let mut events = Vec::new();
        while self.buf.len() >= 2 {
            let event_code = self.buf[0];
            let param_len = self.buf[1] as usize;
            let expected = 2 + param_len;

            if self.buf.len() < expected {
                // Multi-packet HCI event awaiting subsequent Interrupt IN chunk(s).
                break;
            }

            let params = self.buf[2..expected].to_vec();
            events.push(HciEvent { event_code, params });

            if self.barrot_trim_quirk {
                let trailing = self.buf.len() - expected;
                if trailing > 0 {
                    self.trimmed_bytes_total =
                        self.trimmed_bytes_total.saturating_add(trailing as u64);
                    self.trimmed_packets_total = self.trimmed_packets_total.saturating_add(1);
                    if self.trimmed_packets_total <= 10 {
                        warn!(
                            event_code = format_args!("0x{event_code:02X}"),
                            expected,
                            trailing,
                            trailing_bytes = format_args!(
                                "{:02X?}",
                                &self.buf[expected..self.buf.len().min(expected + 16)]
                            ),
                            "trimmed Barrot trailing bytes at USB Interrupt IN boundary"
                        );
                    } else {
                        trace!(
                            event_code = format_args!("0x{event_code:02X}"),
                            expected,
                            trailing,
                            "trimmed Barrot trailing bytes at USB Interrupt IN boundary"
                        );
                    }
                }
                // Discard trailing garbage at the USB transfer boundary.
                self.buf.clear();
                break;
            } else {
                self.buf.drain(..expected);
            }
        }

        events
    }
}

/// Reassembles HCI ACL Data packets arriving over USB Bulk IN transfers.
#[derive(Debug, Default, Clone)]
pub struct AclReassembler {
    buf: Vec<u8>,
}

impl AclReassembler {
    /// Create a new Bulk IN ACL reassembler.
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(2048),
        }
    }

    /// Clear any partial buffered ACL bytes.
    pub fn clear(&mut self) {
        self.buf.clear();
    }

    /// Feed one Bulk IN transfer payload and return all complete HCI ACL packets.
    pub fn push_transfer(&mut self, chunk: &[u8]) -> Vec<HciAclPacket> {
        if chunk.is_empty() {
            return Vec::new();
        }
        if self.buf.len().saturating_add(chunk.len()) > MAX_ACL_REASSEMBLY_BYTES {
            warn!(
                buffered = self.buf.len(),
                chunk_len = chunk.len(),
                limit = MAX_ACL_REASSEMBLY_BYTES,
                "USB ACL reassembler buffer exceeded limit; clearing desynced buffer"
            );
            self.buf.clear();
            if chunk.len() > MAX_ACL_REASSEMBLY_BYTES {
                return Vec::new();
            }
        }
        self.buf.extend_from_slice(chunk);

        let mut packets = Vec::new();
        while self.buf.len() >= 4 {
            let payload_len = u16::from_le_bytes([self.buf[2], self.buf[3]]) as usize;
            let total = 4 + payload_len;
            if total > MAX_ACL_REASSEMBLY_BYTES {
                warn!(
                    payload_len,
                    limit = MAX_ACL_REASSEMBLY_BYTES,
                    "USB ACL packet length exceeds reassembler limit; clearing buffer"
                );
                self.buf.clear();
                break;
            }
            if self.buf.len() < total {
                break;
            }
            if let Ok(pkt) = HciAclPacket::from_bytes(&self.buf[..total]) {
                packets.push(pkt);
            }
            self.buf.drain(..total);
        }

        packets
    }
}

/// Configuration for opening a [`UsbHciTransport`].
#[derive(Debug, Clone, Default)]
pub struct UsbHciConfig {
    /// Optional USB Vendor ID filter.
    pub vendor_id: Option<u16>,
    /// Optional USB Product ID filter.
    pub product_id: Option<u16>,
    /// Optional USB Serial Number filter.
    pub serial_number: Option<String>,
    /// Optional USB bus identifier filter (disambiguates identical VID:PID dongles without unique serials).
    pub bus_id: Option<String>,
    /// Optional USB device address filter on `bus_id`.
    pub device_address: Option<u8>,
    /// Override Barrot trailing-byte trim quirk (`None` = auto-detect from VID:PID).
    pub force_barrot_trim: Option<bool>,
    /// Optional explicit interface number (`None` = auto-detect `E0:01:01` or `0`).
    pub interface_number: Option<u8>,
}

struct UsbEndpoints {
    intr_in_addr: u8,
    bulk_in_addr: u8,
    bulk_out_addr: u8,
}

/// Pure-Rust cross-platform USB Bluetooth HCI transport powered by `nusb` + `tokio`.
pub struct UsbHciTransport {
    device: Device,
    interface: Mutex<Option<Interface>>,
    interface_number: u8,
    bulk_out: Mutex<Option<Endpoint<Bulk, Out>>>,
    rx: Mutex<mpsc::Receiver<HciRxPacket>>,
    reader_tasks: Mutex<Vec<JoinHandle<()>>>,
    info: TransportInfo,
}

impl UsbHciTransport {
    /// Discover and open the first matching USB Bluetooth HCI adapter.
    pub async fn open(config: UsbHciConfig) -> BtResult<Arc<Self>> {
        let candidates: Vec<_> = nusb::list_devices()
            .await
            .map_err(|e| BtError::Usb(format!("USB enumeration failed: {e}")))?
            .collect();

        let matched = candidates
            .into_iter()
            .find(|dev| matches_config(dev, &config))
            .ok_or_else(|| {
                BtError::Usb(format!(
                    "no matching USB Bluetooth HCI adapter found (filter: vid={:?}, pid={:?})",
                    config.vendor_id, config.product_id
                ))
            })?;

        Self::open_device_info(&matched, &config).await
    }

    /// Open a specific `nusb::DeviceInfo` as a USB Bluetooth HCI transport.
    pub async fn open_device_info(
        dev_info: &nusb::DeviceInfo,
        config: &UsbHciConfig,
    ) -> BtResult<Arc<Self>> {
        let snapshot = UsbDeviceSnapshot::from_nusb(dev_info);
        let vid = dev_info.vendor_id();
        let pid = dev_info.product_id();
        let barrot_trim = config
            .force_barrot_trim
            .unwrap_or_else(|| needs_barrot_event_trim(vid, pid));

        let device = dev_info
            .open()
            .await
            .map_err(|e| BtError::Usb(format!("failed to open USB {vid:04X}:{pid:04X}: {e}")))?;

        // On macOS/Linux, vendor-class devices may not have an active configuration yet.
        #[cfg(not(target_os = "windows"))]
        if device.active_configuration().is_err() {
            if let Err(e) = device.set_configuration(1).await {
                warn!("best-effort set_configuration(1) failed for {vid:04X}:{pid:04X}: {e}");
            }
        }

        let interface_number = config
            .interface_number
            .unwrap_or_else(|| snapshot.hci_interface_number());

        let interface = device
            .detach_and_claim_interface(interface_number)
            .await
            .map_err(|e| {
                BtError::Usb(format!(
                    "failed to claim HCI interface {interface_number} on {vid:04X}:{pid:04X}: {e}"
                ))
            })?;

        let eps = discover_hci_endpoints(&interface)?;

        let intr_in = interface
            .endpoint::<Interrupt, In>(eps.intr_in_addr)
            .map_err(|e| {
                BtError::Usb(format!("open Interrupt IN 0x{:02X}: {e}", eps.intr_in_addr))
            })?;
        let bulk_in = interface
            .endpoint::<Bulk, In>(eps.bulk_in_addr)
            .map_err(|e| BtError::Usb(format!("open Bulk IN 0x{:02X}: {e}", eps.bulk_in_addr)))?;
        let bulk_out = interface
            .endpoint::<Bulk, Out>(eps.bulk_out_addr)
            .map_err(|e| BtError::Usb(format!("open Bulk OUT 0x{:02X}: {e}", eps.bulk_out_addr)))?;

        let (rx_tx, rx_rx) = mpsc::channel::<HciRxPacket>(512);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let intr_task = spawn_interrupt_event_reader(
            intr_in,
            rx_tx.clone(),
            barrot_trim,
            shutdown_tx.clone(),
            shutdown_rx.clone(),
        );
        let bulk_task = spawn_bulk_acl_reader(bulk_in, rx_tx, shutdown_tx, shutdown_rx);

        let name = snapshot
            .product
            .clone()
            .unwrap_or_else(|| format!("USB Bluetooth HCI {vid:04X}:{pid:04X}"));

        debug!(
            vid = format_args!("{vid:04X}"),
            pid = format_args!("{pid:04X}"),
            iface = interface_number,
            intr_in = format_args!("0x{:02X}", eps.intr_in_addr),
            bulk_in = format_args!("0x{:02X}", eps.bulk_in_addr),
            bulk_out = format_args!("0x{:02X}", eps.bulk_out_addr),
            barrot_trim,
            "opened USB Bluetooth HCI transport"
        );

        Ok(Arc::new(Self {
            device,
            interface: Mutex::new(Some(interface)),
            interface_number,
            bulk_out: Mutex::new(Some(bulk_out)),
            rx: Mutex::new(rx_rx),
            reader_tasks: Mutex::new(vec![intr_task, bulk_task]),
            info: TransportInfo {
                name,
                vendor_id: Some(vid),
                product_id: Some(pid),
                barrot_trim_quirk: barrot_trim,
            },
        }))
    }
}

impl Drop for UsbHciTransport {
    fn drop(&mut self) {
        if let Ok(mut tasks) = self.reader_tasks.try_lock() {
            for handle in tasks.drain(..) {
                handle.abort();
            }
        }
    }
}

impl HciTransport for UsbHciTransport {
    fn send_command(&self, cmd: HciCommand) -> BoxFuture<'_, BtResult<()>> {
        Box::pin(async move {
            let wire = cmd.to_bytes()?;
            let iface = {
                let guard = self.interface.lock().await;
                guard
                    .as_ref()
                    .cloned()
                    .ok_or_else(|| BtError::Usb("USB HCI interface closed".into()))?
            };

            iface
                .control_out(
                    ControlOut {
                        control_type: ControlType::Class,
                        recipient: Recipient::Device,
                        request: 0x00,
                        value: 0x0000,
                        index: u16::from(self.interface_number),
                        data: &wire,
                    },
                    CONTROL_OUT_TIMEOUT,
                )
                .await
                .map_err(|e| {
                    BtError::Usb(format!(
                        "HCI command 0x{:04X} EP0 control OUT failed: {e}",
                        cmd.opcode
                    ))
                })
        })
    }

    fn send_acl(&self, acl: HciAclPacket) -> BoxFuture<'_, BtResult<()>> {
        Box::pin(async move {
            let wire = acl.to_bytes()?;
            let mut guard = self.bulk_out.lock().await;
            let ep = guard
                .as_mut()
                .ok_or_else(|| BtError::Usb("USB HCI Bulk OUT endpoint closed".into()))?;

            // Cancel and drain any leftover transfer from a previously cancelled `send_acl` future.
            drain_pending_bulk_out(ep).await?;

            ep.submit(Buffer::from(wire));
            let completion = match tokio::time::timeout(BULK_OUT_TIMEOUT, ep.next_complete()).await
            {
                Ok(c) => c,
                Err(_) => {
                    warn!("USB ACL Bulk OUT timed out after {BULK_OUT_TIMEOUT:?}; cancelling");
                    let _ = drain_pending_bulk_out(ep).await;
                    return Err(BtError::Timeout(format!(
                        "USB ACL Bulk OUT timed out after {BULK_OUT_TIMEOUT:?}"
                    )));
                }
            };
            match completion.status {
                Ok(()) => Ok(()),
                Err(TransferError::Stall) => {
                    warn!("USB ACL Bulk OUT stalled; clearing halt");
                    let _ = drain_pending_bulk_out(ep).await;
                    let _ = ep.clear_halt().await;
                    Err(BtError::Usb("ACL Bulk OUT endpoint stalled".into()))
                }
                Err(e) => Err(BtError::Usb(format!("ACL Bulk OUT transfer failed: {e}"))),
            }
        })
    }

    fn recv(&self) -> BoxFuture<'_, BtResult<HciRxPacket>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            rx.recv()
                .await
                .ok_or_else(|| BtError::ChannelClosed("USB HCI RX pipeline closed".into()))
        })
    }

    fn reset_device(&self) -> BoxFuture<'_, BtResult<()>> {
        Box::pin(async move {
            // Stop background reader tasks and await full termination so their Interrupt/Bulk IN
            // Endpoint handles are dropped before releasing the interface and issuing USB port reset.
            let handles: Vec<JoinHandle<()>> = {
                let mut tasks = self.reader_tasks.lock().await;
                tasks.drain(..).collect()
            };
            for handle in handles {
                handle.abort();
                let _ = handle.await;
            }
            {
                let mut bulk = self.bulk_out.lock().await;
                *bulk = None;
            }
            {
                let mut iface = self.interface.lock().await;
                if let Some(claimed) = iface.take() {
                    let _ = claimed.release().await;
                }
            }

            // Best-effort USB port reset (not supported on Windows WinUSB; tolerate gracefully).
            match self.device.reset().await {
                Ok(()) => {
                    debug!("USB Bluetooth adapter reset succeeded");
                    Ok(())
                }
                Err(e) => {
                    warn!("best-effort USB device reset returned error (continuing): {e}");
                    Ok(())
                }
            }
        })
    }

    fn info(&self) -> TransportInfo {
        self.info.clone()
    }
}

fn matches_config(dev: &nusb::DeviceInfo, cfg: &UsbHciConfig) -> bool {
    if let Some(vid) = cfg.vendor_id {
        if dev.vendor_id() != vid {
            return false;
        }
    }
    if let Some(pid) = cfg.product_id {
        if dev.product_id() != pid {
            return false;
        }
    }
    if let Some(ref serial) = cfg.serial_number {
        if dev.serial_number() != Some(serial.as_str()) {
            return false;
        }
    }
    if let Some(ref bus_id) = cfg.bus_id {
        if dev.bus_id() != bus_id.as_str() {
            return false;
        }
    }
    if let Some(addr) = cfg.device_address {
        if dev.device_address() != addr {
            return false;
        }
    }
    if cfg.vendor_id.is_some() && cfg.product_id.is_some() {
        return true;
    }

    let snapshot = UsbDeviceSnapshot::from_nusb(dev);
    snapshot.is_bluetooth_hci()
}

fn discover_hci_endpoints(interface: &Interface) -> BtResult<UsbEndpoints> {
    let desc = interface.descriptor().ok_or_else(|| {
        BtError::Usb("unable to read active interface descriptor for USB HCI".into())
    })?;

    let mut intr_in = None;
    let mut bulk_in = None;
    let mut bulk_out = None;

    for ep in desc.endpoints() {
        match (ep.transfer_type(), ep.direction()) {
            (TransferType::Interrupt, Direction::In) if intr_in.is_none() => {
                intr_in = Some(ep.address());
            }
            (TransferType::Bulk, Direction::In) if bulk_in.is_none() => {
                bulk_in = Some(ep.address());
            }
            (TransferType::Bulk, Direction::Out) if bulk_out.is_none() => {
                bulk_out = Some(ep.address());
            }
            _ => {}
        }
    }

    // Validate expected wireless/BT class only as a debug hint; endpoints are authoritative.
    if !(desc.class() == USB_CLASS_WIRELESS
        && desc.subclass() == USB_SUBCLASS_RF
        && desc.protocol() == USB_PROTOCOL_BLUETOOTH)
    {
        debug!(
            class = format_args!("0x{:02X}", desc.class()),
            subclass = format_args!("0x{:02X}", desc.subclass()),
            protocol = format_args!("0x{:02X}", desc.protocol()),
            "claimed non-standard Bluetooth HCI USB interface class"
        );
    }

    Ok(UsbEndpoints {
        intr_in_addr: intr_in
            .ok_or_else(|| BtError::Usb("missing Interrupt IN endpoint for HCI events".into()))?,
        bulk_in_addr: bulk_in
            .ok_or_else(|| BtError::Usb("missing Bulk IN endpoint for ACL RX".into()))?,
        bulk_out_addr: bulk_out
            .ok_or_else(|| BtError::Usb("missing Bulk OUT endpoint for ACL TX".into()))?,
    })
}

/// Cancel and drain any pending transfers on a Bulk OUT endpoint within a bounded timeout.
async fn drain_pending_bulk_out(ep: &mut Endpoint<Bulk, Out>) -> BtResult<()> {
    if ep.pending() == 0 {
        return Ok(());
    }
    ep.cancel_all();
    while ep.pending() > 0 {
        tokio::time::timeout(BULK_OUT_CANCEL_DRAIN_TIMEOUT, ep.next_complete())
            .await
            .map_err(|_| {
                BtError::Timeout("timed out draining cancelled USB ACL Bulk OUT transfer".into())
            })?;
    }
    Ok(())
}

/// Compute a valid `nusb` IN transfer request size (nonzero multiple of `max_packet_size`).
fn aligned_in_buffer_size(max_packet_size: usize, target: usize) -> usize {
    let mps = max_packet_size.max(1);
    let count = target.div_ceil(mps).max(1);
    count * mps
}

/// Compute the USB Interrupt IN transfer buffer size for HCI events.
///
/// Must hold a full 257-byte HCI event (e.g. `Extended Inquiry Result`, `0x2F`) plus any
/// Barrot trailing short-packet byte (`>= 272` bytes, aligned to `max_packet_size`).
/// Requesting only `max_packet_size` (16 bytes) causes Barrot's 17-byte events (16-byte event +
/// 1 trailing byte) to split into `[16]` + `[1 stray byte]`, permanently desynchronizing HCI
/// event parsing.
pub fn interrupt_in_buffer_size(max_packet_size: usize) -> usize {
    aligned_in_buffer_size(max_packet_size, 272)
}

fn spawn_interrupt_event_reader(
    mut ep: Endpoint<Interrupt, In>,
    tx: mpsc::Sender<HciRxPacket>,
    barrot_trim: bool,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let req_len = interrupt_in_buffer_size(ep.max_packet_size());
        let mut reassembler = EventReassembler::new(barrot_trim);
        let mut consecutive_errors: u32 = 0;

        while ep.pending() < 4 {
            ep.submit(Buffer::new(req_len));
        }

        loop {
            let completion = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        ep.cancel_all();
                        return;
                    }
                    continue;
                }
                c = ep.next_complete() => c,
            };
            match completion.status {
                Ok(()) => {
                    consecutive_errors = 0;
                    let bytes = &completion.buffer[..completion.actual_len];
                    for ev in reassembler.push_transfer(bytes) {
                        if tx.send(HciRxPacket::Event(ev)).await.is_err() {
                            let _ = shutdown_tx.send(true);
                            return;
                        }
                    }
                    let mut buf = completion.buffer;
                    buf.clear();
                    buf.set_requested_len(req_len);
                    ep.submit(buf);
                }
                Err(TransferError::Disconnected | TransferError::Cancelled) => {
                    debug!("USB HCI Interrupt IN reader stopping (disconnected/cancelled)");
                    let _ = shutdown_tx.send(true);
                    return;
                }
                Err(TransferError::Stall) => {
                    consecutive_errors = consecutive_errors.saturating_add(1);
                    reassembler.clear();
                    if consecutive_errors >= USB_IN_MAX_CONSECUTIVE_ERRORS {
                        warn!(
                            consecutive_errors,
                            "USB HCI Interrupt IN reached max consecutive stalls; stopping reader"
                        );
                        ep.cancel_all();
                        let _ = shutdown_tx.send(true);
                        return;
                    }
                    warn!(
                        consecutive_errors,
                        "USB HCI Interrupt IN stalled; clearing halt"
                    );
                    ep.cancel_all();
                    while ep.pending() > 0 {
                        if tokio::time::timeout(BULK_OUT_CANCEL_DRAIN_TIMEOUT, ep.next_complete())
                            .await
                            .is_err()
                        {
                            warn!("USB HCI Interrupt IN timed out draining cancelled transfers after stall");
                            let _ = shutdown_tx.send(true);
                            return;
                        }
                    }
                    if ep.clear_halt().await.is_err() {
                        let _ = shutdown_tx.send(true);
                        return;
                    }
                    let shift = (consecutive_errors - 1).min(5);
                    let backoff = USB_IN_ERROR_BACKOFF_INITIAL
                        .saturating_mul(1u32 << shift)
                        .min(USB_IN_ERROR_BACKOFF_MAX);
                    tokio::time::sleep(backoff).await;
                    while ep.pending() < 4 {
                        ep.submit(Buffer::new(req_len));
                    }
                }
                Err(e) => {
                    reassembler.clear();
                    consecutive_errors = consecutive_errors.saturating_add(1);
                    if consecutive_errors >= USB_IN_MAX_CONSECUTIVE_ERRORS {
                        warn!(
                            consecutive_errors,
                            "USB HCI Interrupt IN reached max consecutive errors ({e}); stopping reader"
                        );
                        ep.cancel_all();
                        let _ = shutdown_tx.send(true);
                        return;
                    }
                    let shift = (consecutive_errors - 1).min(5);
                    let backoff = USB_IN_ERROR_BACKOFF_INITIAL
                        .saturating_mul(1u32 << shift)
                        .min(USB_IN_ERROR_BACKOFF_MAX);
                    warn!(
                        consecutive_errors,
                        backoff_ms = backoff.as_millis() as u64,
                        "USB HCI Interrupt IN transfer error: {e}"
                    );
                    tokio::time::sleep(backoff).await;
                    let mut buf = completion.buffer;
                    buf.clear();
                    buf.set_requested_len(req_len);
                    ep.submit(buf);
                }
            }
        }
    })
}

fn spawn_bulk_acl_reader(
    mut ep: Endpoint<Bulk, In>,
    tx: mpsc::Sender<HciRxPacket>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let req_len = aligned_in_buffer_size(ep.max_packet_size(), 2048);
        let mut reassembler = AclReassembler::new();
        let mut consecutive_errors: u32 = 0;

        while ep.pending() < 4 {
            ep.submit(Buffer::new(req_len));
        }

        loop {
            let completion = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        ep.cancel_all();
                        return;
                    }
                    continue;
                }
                c = ep.next_complete() => c,
            };
            match completion.status {
                Ok(()) => {
                    consecutive_errors = 0;
                    let bytes = &completion.buffer[..completion.actual_len];
                    for acl in reassembler.push_transfer(bytes) {
                        if tx.send(HciRxPacket::Acl(acl)).await.is_err() {
                            let _ = shutdown_tx.send(true);
                            return;
                        }
                    }
                    let mut buf = completion.buffer;
                    buf.clear();
                    buf.set_requested_len(req_len);
                    ep.submit(buf);
                }
                Err(TransferError::Disconnected | TransferError::Cancelled) => {
                    debug!("USB HCI Bulk IN reader stopping (disconnected/cancelled)");
                    let _ = shutdown_tx.send(true);
                    return;
                }
                Err(TransferError::Stall) => {
                    consecutive_errors = consecutive_errors.saturating_add(1);
                    reassembler.clear();
                    if consecutive_errors >= USB_IN_MAX_CONSECUTIVE_ERRORS {
                        warn!(
                            consecutive_errors,
                            "USB HCI Bulk IN reached max consecutive stalls; stopping reader"
                        );
                        ep.cancel_all();
                        let _ = shutdown_tx.send(true);
                        return;
                    }
                    warn!(consecutive_errors, "USB HCI Bulk IN stalled; clearing halt");
                    ep.cancel_all();
                    while ep.pending() > 0 {
                        if tokio::time::timeout(BULK_OUT_CANCEL_DRAIN_TIMEOUT, ep.next_complete())
                            .await
                            .is_err()
                        {
                            warn!("USB HCI Bulk IN timed out draining cancelled transfers after stall");
                            let _ = shutdown_tx.send(true);
                            return;
                        }
                    }
                    if ep.clear_halt().await.is_err() {
                        let _ = shutdown_tx.send(true);
                        return;
                    }
                    let shift = (consecutive_errors - 1).min(5);
                    let backoff = USB_IN_ERROR_BACKOFF_INITIAL
                        .saturating_mul(1u32 << shift)
                        .min(USB_IN_ERROR_BACKOFF_MAX);
                    tokio::time::sleep(backoff).await;
                    while ep.pending() < 4 {
                        ep.submit(Buffer::new(req_len));
                    }
                }
                Err(e) => {
                    reassembler.clear();
                    consecutive_errors = consecutive_errors.saturating_add(1);
                    if consecutive_errors >= USB_IN_MAX_CONSECUTIVE_ERRORS {
                        warn!(
                            consecutive_errors,
                            "USB HCI Bulk IN reached max consecutive errors ({e}); stopping reader"
                        );
                        ep.cancel_all();
                        let _ = shutdown_tx.send(true);
                        return;
                    }
                    let shift = (consecutive_errors - 1).min(5);
                    let backoff = USB_IN_ERROR_BACKOFF_INITIAL
                        .saturating_mul(1u32 << shift)
                        .min(USB_IN_ERROR_BACKOFF_MAX);
                    warn!(
                        consecutive_errors,
                        backoff_ms = backoff.as_millis() as u64,
                        "USB HCI Bulk IN transfer error: {e}"
                    );
                    tokio::time::sleep(backoff).await;
                    let mut buf = completion.buffer;
                    buf.clear();
                    buf.set_requested_len(req_len);
                    ep.submit(buf);
                }
            }
        }
    })
}
