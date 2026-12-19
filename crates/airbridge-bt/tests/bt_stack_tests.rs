//! Comprehensive offline unit & integration tests for `airbridge-bt`.
//!
//! Covers:
//! - Barrot `33FA:0012` Interrupt IN trailing-byte packet-boundary trim quirk
//! - USB topology / USB 2.0 vs 3.x / Barrot-UGREEN-Pico adapter inspection
//! - HCI command/event dispatch, 5 s timeout, EIR inquiry, SSP Just Works + atomic JSON KeyStore
//! - Incoming Connection Request adoption & Link Policy active/Sniff settings
//! - Idle-only BLE passive scan gating & Extended -> Legacy fallback
//! - L2CAP Classic signaling, AirPods Flush Timeout (`0x02`) acceptance, ACL fragmentation/reassembly
//! - SDP server (`0x110A`, `0x110E`, `0x110C`) + continuation pagination
//! - AVDTP 1.3 lifecycle (`Discover -> GetAllCapabilities -> SetConfiguration -> Open -> Start -> DelayReport -> Suspend -> Start -> Close`)
//! - RTP framing for SBC, AAC, Apple AAC-ELD (`0x004C`/`0x0003`) & flushable vs non-flushable ACL flags
//! - AVRCP `SetAbsoluteVolume`, `RegisterNotification(VolumeChanged)`, and `PassThrough` stem clicks
//! - Rolling 250-packet `LinkMonitor` percentiles + RSSI / Link Quality / AFH health reader

use airbridge_bt::avdtp::{
    self, AudioCodec, AvdtpSession, AvdtpSignal, AvdtpStreamState, DelayReportInfo, EldRtpMode,
    MessageType, RtpFramer, SepInfo, ServiceCapability,
};
use airbridge_bt::avrcp::{
    self, AvctpFrame, AvrcpEvent, AvrcpSession, KeyState, PassThroughOp, PID_AVRCP,
};
use airbridge_bt::hci::{
    events, opcodes, parse_hci_event, BleScanMode, ClassicActivityState, HciHost,
    IncomingAdoptionPolicy, LinkPolicy, ParsedHciEvent,
};
use airbridge_bt::keystore::KeyStore;
use airbridge_bt::l2cap::{
    cfg_result, conn_result, fragment_l2cap_pdu, psm, sig_codes, L2capConfigOption, L2capManager,
    L2capReassembler, SignalingCommand, CID_SIGNALING, DEFAULT_L2CAP_MTU,
};
use airbridge_bt::link_monitor::{count_afh_active_channels, LinkMonitor, ACL_LATENCY_WINDOW_SIZE};
use airbridge_bt::sdp::{
    self, DataElement, SdpServer, HANDLE_A2DP_SOURCE, HANDLE_AVRCP_CONTROLLER, HANDLE_AVRCP_TARGET,
    MAX_SDP_DEPTH,
};
use airbridge_bt::transport::{
    BoxFuture, HciAclPacket, HciCommand, HciEvent, HciRxPacket, HciTransport, MemoryTransport,
    MockControllerEndpoint, MockHostTx, PacketBoundaryFlag,
};
use airbridge_bt::types::{BdAddr, LinkKey};
use airbridge_bt::usb_check::{
    analyze_usb_topology, needs_barrot_event_trim, AdapterKind, UsbBusSnapshot, UsbDeviceSnapshot,
    UsbHostController, UsbInterfaceSnapshot, UsbSpeed, UsbWarningKind, PID_BARROT_BT54,
    PID_PICO_PRIMARY, VID_BARROT, VID_PICO, VID_UGREEN,
};
use airbridge_bt::usb_hci::{AclReassembler, EventReassembler};
use airbridge_bt::BtError;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_keys_path(tag: &str) -> PathBuf {
    let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir()
        .join(format!(
            "airbridge_bt_test_{}_{}_{}",
            std::process::id(),
            tag,
            n
        ))
        .join("keys.json")
}

fn ev_command_complete(opcode: u16, ret_params: &[u8]) -> HciEvent {
    let mut p = Vec::with_capacity(3 + ret_params.len());
    p.push(1); // Num_HCI_Command_Packets
    p.extend_from_slice(&opcode.to_le_bytes());
    p.extend_from_slice(ret_params);
    HciEvent::new(events::COMMAND_COMPLETE, p)
}

fn ev_command_status(opcode: u16, status: u8) -> HciEvent {
    let mut p = Vec::with_capacity(4);
    p.push(status);
    p.push(1); // Num_HCI_Command_Packets
    p.extend_from_slice(&opcode.to_le_bytes());
    HciEvent::new(events::COMMAND_STATUS, p)
}

fn wrap_l2cap_acl(handle: u16, cid: u16, payload: &[u8]) -> HciAclPacket {
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    frame.extend_from_slice(&cid.to_le_bytes());
    frame.extend_from_slice(payload);
    HciAclPacket::new(handle, PacketBoundaryFlag::FirstNonFlushable, frame)
}

fn unwrap_l2cap_acl(acl: &HciAclPacket) -> (u16, Vec<u8>) {
    let len = u16::from_le_bytes([acl.payload[0], acl.payload[1]]) as usize;
    let cid = u16::from_le_bytes([acl.payload[2], acl.payload[3]]);
    (cid, acl.payload[4..4 + len].to_vec())
}

// ============================================================================
// 1. Barrot 33FA:0012 event trimming & USB topology inspection
// ============================================================================

#[test]
fn barrot_event_reassembler_trims_trailing_bytes_at_packet_boundary() {
    assert!(needs_barrot_event_trim(VID_BARROT, PID_BARROT_BT54));
    assert!(!needs_barrot_event_trim(VID_UGREEN, 0x8761));

    let mut reasm = EventReassembler::new(true);

    // Transfer 1: 6-byte Command Complete (Reset) padded to 16 bytes with stale Barrot garbage!
    let mut pkt1 = vec![0x0E, 0x04, 0x01, 0x03, 0x0C, 0x00];
    pkt1.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x04, 0xFF, 0x11, 0x22, 0x33, 0x44]);
    let evs1 = reasm.push_transfer(&pkt1);
    assert_eq!(evs1.len(), 1);
    assert_eq!(evs1[0].event_code, events::COMMAND_COMPLETE);
    assert_eq!(evs1[0].params, vec![0x01, 0x03, 0x0C, 0x00]);
    assert_eq!(reasm.trimmed_packets_total(), 1);
    assert_eq!(reasm.trimmed_bytes_total(), 10);

    // Transfer 2..4: Multi-packet 35-byte HCI event (2-byte header + 33-byte payload)
    // delivered across three 16-byte Interrupt IN chunks, with 13 trailing bytes in chunk 3.
    let mut full_payload = vec![0xAAu8; 33];
    full_payload[0] = 0x01;
    full_payload[32] = 0x55;
    let mut wire = Vec::new();
    wire.push(events::EXTENDED_INQUIRY_RESULT);
    wire.push(33);
    wire.extend_from_slice(&full_payload);
    wire.extend_from_slice(&[0x99u8; 13]); // Pad to 48 bytes (3 x 16)

    assert!(reasm.push_transfer(&wire[0..16]).is_empty());
    assert!(reasm.push_transfer(&wire[16..32]).is_empty());
    let evs2 = reasm.push_transfer(&wire[32..48]);
    assert_eq!(evs2.len(), 1);
    assert_eq!(evs2[0].event_code, events::EXTENDED_INQUIRY_RESULT);
    assert_eq!(evs2[0].params, full_payload);
    assert_eq!(reasm.trimmed_packets_total(), 2);
    assert_eq!(reasm.trimmed_bytes_total(), 23);

    // Transfer 5: Subsequent clean event must NOT be corrupted by previous trailing bytes.
    let evs3 = reasm.push_transfer(&[0x0F, 0x04, 0x00, 0x01, 0x05, 0x04]);
    assert_eq!(evs3.len(), 1);
    assert_eq!(evs3[0].event_code, events::COMMAND_STATUS);
    assert_eq!(evs3[0].params, vec![0x00, 0x01, 0x05, 0x04]);
}

#[test]
fn barrot_interrupt_buffer_holds_17_byte_pad_and_257_byte_eir_without_desync() {
    use airbridge_bt::usb_hci::interrupt_in_buffer_size;

    // 16-byte Interrupt IN endpoint must request 272 bytes (>= 257-byte EIR + 1 Barrot pad).
    assert_eq!(interrupt_in_buffer_size(16), 272);
    assert!(interrupt_in_buffer_size(64) >= 272);

    let mut reasm = EventReassembler::new(true);

    // 16-byte HCI event (param_len = 14) + 1 trailing Barrot short-packet byte = 17 bytes in one transfer.
    let mut ev16 = vec![0x0E, 14];
    ev16.extend_from_slice(&[
        0x01, 0x03, 0x10, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA,
    ]);
    ev16.push(0x00); // Barrot trailing dummy byte
    assert_eq!(ev16.len(), 17);
    let out1 = reasm.push_transfer(&ev16);
    assert_eq!(out1.len(), 1);
    assert_eq!(out1[0].event_code, events::COMMAND_COMPLETE);
    assert_eq!(out1[0].params.len(), 14);

    // Full 257-byte Extended Inquiry Result (0x2F, param_len = 255) + 1 trailing pad byte in one transfer.
    let mut eir = vec![events::EXTENDED_INQUIRY_RESULT, 255];
    eir.extend(std::iter::repeat_n(0x42, 255));
    eir.push(0xFF); // optional trailing pad
    assert!(eir.len() <= interrupt_in_buffer_size(16));
    let out2 = reasm.push_transfer(&eir);
    assert_eq!(out2.len(), 1);
    assert_eq!(out2[0].event_code, events::EXTENDED_INQUIRY_RESULT);
    assert_eq!(out2[0].params.len(), 255);

    // Inquiry Complete (0x01, param_len = 1, status = 0x00) immediately after must parse cleanly.
    let out3 = reasm.push_transfer(&[events::INQUIRY_COMPLETE, 0x01, 0x00]);
    assert_eq!(out3.len(), 1);
    assert_eq!(out3[0].event_code, events::INQUIRY_COMPLETE);
    assert_eq!(out3[0].params, vec![0x00]);
}

#[tokio::test]
async fn initialize_event_mask_enables_eir_and_ssp_events() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let hci = HciHost::with_timeout(transport, None, Duration::from_secs(2));

    let ctrl_task = tokio::spawn(async move {
        let mut seen_mask: Option<u64> = None;
        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            let ret = match cmd.opcode {
                opcodes::SET_EVENT_MASK => {
                    if cmd.params.len() == 8 {
                        seen_mask =
                            Some(u64::from_le_bytes(cmd.params.clone().try_into().unwrap()));
                    }
                    vec![0x00]
                }
                opcodes::READ_LOCAL_SUPPORTED_FEATURES => vec![0x00, 0, 0, 0, 0, 0, 0, 0, 0],
                opcodes::READ_BUFFER_SIZE => vec![0x00, 0xFD, 0x03, 0x40, 0x08, 0x00, 0x04, 0x00],
                opcodes::READ_BD_ADDR => vec![0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
                _ => vec![0x00],
            };
            ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                .unwrap();
            if cmd.opcode == opcodes::WRITE_SCAN_ENABLE {
                break;
            }
        }
        seen_mask
    });

    hci.initialize(Some("GamePods"))
        .await
        .expect("initialize must succeed");
    let mask = ctrl_task
        .await
        .unwrap()
        .expect("HCI_Set_Event_Mask must be sent during initialize");
    hci.shutdown().await;
    // Bit 46 = Extended Inquiry Result (0x2F)
    assert_ne!(
        mask & (1u64 << 46),
        0,
        "EIR bit 46 must be set in event mask"
    );
    // Bit 48 = IO Capability Request (0x31), 49 = IO Cap Resp (0x32), 50 = User Confirm (0x33), 53 = SSP Complete (0x36)
    assert_ne!(
        mask & (1u64 << 48),
        0,
        "IO Capability Request bit 48 must be set"
    );
    assert_ne!(
        mask & (1u64 << 49),
        0,
        "IO Capability Response bit 49 must be set"
    );
    assert_ne!(
        mask & (1u64 << 50),
        0,
        "User Confirmation Request bit 50 must be set"
    );
    assert_ne!(
        mask & (1u64 << 53),
        0,
        "Simple Pairing Complete bit 53 must be set"
    );
    // Bit 61 = LE Meta Event (0x3E)
    assert_ne!(mask & (1u64 << 61), 0, "LE Meta bit 61 must be set");
}

#[test]
fn standard_event_and_acl_reassemblers_handle_split_and_coalesced_chunks() {
    let mut ev_reasm = EventReassembler::new(false);
    // Two events coalesced in one transfer.
    let coalesced = vec![
        0x0E, 0x04, 0x01, 0x03, 0x0C, 0x00, // Reset complete
        0x10, 0x01, 0x2A, // HardwareError(0x2A)
    ];
    let evs = ev_reasm.push_transfer(&coalesced);
    assert_eq!(evs.len(), 2);
    assert_eq!(evs[0].event_code, events::COMMAND_COMPLETE);
    assert_eq!(evs[1].event_code, events::HARDWARE_ERROR);
    assert_eq!(evs[1].params, vec![0x2A]);

    // ACL Bulk IN reassembler split across arbitrary boundaries.
    let mut acl_reasm = AclReassembler::new();
    let pkt_a = HciAclPacket::new(
        0x0041,
        PacketBoundaryFlag::FirstNonFlushable,
        vec![1, 2, 3, 4, 5],
    );
    let pkt_b = HciAclPacket::new(0x0041, PacketBoundaryFlag::Continuing, vec![6, 7]);
    let mut stream = pkt_a.to_bytes().unwrap();
    stream.extend_from_slice(&pkt_b.to_bytes().unwrap());

    assert!(acl_reasm.push_transfer(&stream[0..5]).is_empty());
    let out = acl_reasm.push_transfer(&stream[5..]);
    assert_eq!(out, vec![pkt_a, pkt_b]);
}

#[test]
fn usb_topology_detects_barrot_ugreen_pico_and_usb3_warnings() {
    let buses = vec![
        UsbBusSnapshot {
            bus_id: "bus-xhci".into(),
            controller_type: UsbHostController::Xhci,
            system_name: Some("USB 3.2 xHCI Root Hub".into()),
            driver: None,
        },
        UsbBusSnapshot {
            bus_id: "bus-ehci".into(),
            controller_type: UsbHostController::Ehci,
            system_name: Some("USB 2.0 EHCI Root Hub".into()),
            driver: None,
        },
    ];

    let devices = vec![
        // Barrot BT 5.4 dongle behind hub on xHCI bus with non-WinUSB driver
        UsbDeviceSnapshot {
            bus_id: "bus-xhci".into(),
            device_address: 4,
            port_chain: vec![2, 3],
            vendor_id: VID_BARROT,
            product_id: PID_BARROT_BT54,
            usb_version: 0x0200,
            class: 0xE0,
            subclass: 0x01,
            protocol: 0x01,
            speed: UsbSpeed::Full,
            manufacturer: Some("Barrot".into()),
            product: Some("Barrot Bluetooth 5.4".into()),
            serial_number: None,
            driver: Some("BTHUSB".into()),
            interfaces: vec![UsbInterfaceSnapshot {
                interface_number: 0,
                class: 0xE0,
                subclass: 0x01,
                protocol: 0x01,
            }],
        },
        // Sibling SuperSpeed USB 3.x SSD on same xHCI bus -> 2.4 GHz RFI risk!
        UsbDeviceSnapshot {
            bus_id: "bus-xhci".into(),
            device_address: 5,
            port_chain: vec![1],
            vendor_id: 0x1234,
            product_id: 0x5678,
            usb_version: 0x0320,
            class: 0x08,
            subclass: 0x06,
            protocol: 0x50,
            speed: UsbSpeed::SuperPlus,
            manufacturer: None,
            product: Some("NVMe Enclosure".into()),
            serial_number: None,
            driver: None,
            interfaces: vec![],
        },
        // Clean UGREEN BT adapter directly on USB 2.0 EHCI with WinUSB
        UsbDeviceSnapshot {
            bus_id: "bus-ehci".into(),
            device_address: 2,
            port_chain: vec![1],
            vendor_id: VID_UGREEN,
            product_id: 0x8761,
            usb_version: 0x0200,
            class: 0xE0,
            subclass: 0x01,
            protocol: 0x01,
            speed: UsbSpeed::Full,
            manufacturer: Some("UGREEN".into()),
            product: Some("UGREEN BT 5.3".into()),
            serial_number: None,
            driver: Some("WinUSB".into()),
            interfaces: vec![],
        },
        // Pico 2 W hardware dongle (must be classified separately, NOT as raw HCI)
        UsbDeviceSnapshot {
            bus_id: "bus-ehci".into(),
            device_address: 3,
            port_chain: vec![2],
            vendor_id: VID_PICO,
            product_id: PID_PICO_PRIMARY,
            usb_version: 0x0200,
            class: 0xEF,
            subclass: 0x02,
            protocol: 0x01,
            speed: UsbSpeed::Full,
            manufacturer: Some("GamePods".into()),
            product: Some("GamePods Pico 2 W".into()),
            serial_number: Some("PICO01".into()),
            driver: None,
            interfaces: vec![],
        },
    ];

    let report = analyze_usb_topology(&devices, &buses);
    assert_eq!(report.bluetooth_adapters.len(), 2);
    assert_eq!(report.pico_dongles.len(), 1);
    assert_eq!(report.pico_dongles[0].kind, AdapterKind::PicoDongle);
    assert_eq!(report.total_usb3_devices, 1);

    let barrot = report
        .bluetooth_adapters
        .iter()
        .find(|a| a.kind == AdapterKind::Barrot)
        .unwrap();
    assert!(barrot.barrot_event_trim_quirk);
    assert!(barrot.usb3_controller);
    assert_eq!(barrot.usb3_siblings_on_bus, 1);
    assert!(barrot.behind_hub);

    let ugreen = report
        .bluetooth_adapters
        .iter()
        .find(|a| a.kind == AdapterKind::Ugreen)
        .unwrap();
    assert!(!ugreen.barrot_event_trim_quirk);
    assert!(!ugreen.usb3_controller);
    assert!(!ugreen.behind_hub);

    let warning_kinds: Vec<_> = report.warnings.iter().map(|w| w.kind).collect();
    assert!(warning_kinds.contains(&UsbWarningKind::BarrotEventTrimQuirk));
    assert!(warning_kinds.contains(&UsbWarningKind::Usb3InterferenceRisk));
    assert!(warning_kinds.contains(&UsbWarningKind::ExternalHubHop));
    assert!(warning_kinds.contains(&UsbWarningKind::WindowsDriverNotWinUsb));
}

// ============================================================================
// 2. KeyStore & SSP Just Works persistence
// ============================================================================

#[tokio::test]
async fn ssp_just_works_and_atomic_keystore_persistence() {
    let keys_path = temp_keys_path("ssp_persist");
    let local_addr: BdAddr = "AA:BB:CC:DD:EE:01".parse().unwrap();
    let peer_addr: BdAddr = "11:22:33:44:55:66".parse().unwrap();
    let generated_key = LinkKey::new([
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE,
        0x0F,
    ]);
    // Verify Debug redacts link-key material.
    let dbg = format!("{generated_key:?}");
    assert!(dbg.contains("REDACTED"));
    assert!(!dbg.contains("32435465"));

    let ks = KeyStore::open(&keys_path).unwrap();
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, Some(ks.clone()), Duration::from_secs(2));
    host.set_ssp_pairing_target(Some(peer_addr));

    let ctrl_task = tokio::spawn(async move {
        let mut saw_neg_reply = false;
        let mut saw_io_cap_reply = false;
        let mut saw_user_confirm_reply = false;
        let mut saw_pos_key_reply: Option<[u8; 16]> = None;

        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::READ_BD_ADDR => {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&local_addr.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                }
                opcodes::AUTHENTICATION_REQUESTED => {
                    ctrl.send_event(ev_command_status(cmd.opcode, 0x00))
                        .unwrap();
                    // Ask host for stored link key (first pairing -> none yet).
                    ctrl.send_event(HciEvent::new(
                        events::LINK_KEY_REQUEST,
                        peer_addr.to_le_bytes().to_vec(),
                    ))
                    .unwrap();
                }
                opcodes::LINK_KEY_REQUEST_NEGATIVE_REPLY => {
                    saw_neg_reply = true;
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&peer_addr.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                    // Trigger SSP Just Works handshake.
                    ctrl.send_event(HciEvent::new(
                        events::IO_CAPABILITY_REQUEST,
                        peer_addr.to_le_bytes().to_vec(),
                    ))
                    .unwrap();
                }
                opcodes::IO_CAPABILITY_REQUEST_REPLY => {
                    // Verify Just Works: NoInputNoOutput (0x03), OOB=0, AuthReq=0x04.
                    assert_eq!(&cmd.params[6..9], &[0x03, 0x00, 0x04]);
                    saw_io_cap_reply = true;
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&peer_addr.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                    // Trigger User Confirmation Request.
                    let mut uc = peer_addr.to_le_bytes().to_vec();
                    uc.extend_from_slice(&123_456u32.to_le_bytes());
                    ctrl.send_event(HciEvent::new(events::USER_CONFIRMATION_REQUEST, uc))
                        .unwrap();
                }
                opcodes::USER_CONFIRMATION_REQUEST_REPLY => {
                    saw_user_confirm_reply = true;
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&peer_addr.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                    // Emit LinkKeyNotification + AuthenticationComplete.
                    let mut lkn = peer_addr.to_le_bytes().to_vec();
                    lkn.extend_from_slice(generated_key.as_bytes());
                    lkn.push(0x04); // Unauthenticated Combination Key P-192
                    ctrl.send_event(HciEvent::new(events::LINK_KEY_NOTIFICATION, lkn))
                        .unwrap();
                    let mut auth = vec![0x00];
                    auth.extend_from_slice(&0x0040u16.to_le_bytes());
                    ctrl.send_event(HciEvent::new(events::AUTHENTICATION_COMPLETE, auth))
                        .unwrap();
                }
                opcodes::SET_CONNECTION_ENCRYPTION => {
                    ctrl.send_event(ev_command_status(cmd.opcode, 0x00))
                        .unwrap();
                    // Simulate reconnect LinkKeyRequest to prove persisted key is automatically supplied!
                    ctrl.send_event(HciEvent::new(
                        events::LINK_KEY_REQUEST,
                        peer_addr.to_le_bytes().to_vec(),
                    ))
                    .unwrap();
                }
                opcodes::LINK_KEY_REQUEST_REPLY => {
                    let mut k = [0u8; 16];
                    k.copy_from_slice(&cmd.params[6..22]);
                    saw_pos_key_reply = Some(k);
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&peer_addr.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                    let mut enc = vec![0x00];
                    enc.extend_from_slice(&0x0040u16.to_le_bytes());
                    enc.push(0x01);
                    ctrl.send_event(HciEvent::new(events::ENCRYPTION_CHANGE, enc))
                        .unwrap();
                }
                opcodes::READ_ENCRYPTION_KEY_SIZE => {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&0x0040u16.to_le_bytes());
                    ret.push(16); // 128-bit encryption key
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                    break;
                }
                _ => {}
            }
        }
        (
            saw_neg_reply,
            saw_io_cap_reply,
            saw_user_confirm_reply,
            saw_pos_key_reply,
        )
    });

    assert_eq!(host.read_bd_addr().await.unwrap(), local_addr);
    host.authenticate(0x0040, Duration::from_secs(2))
        .await
        .unwrap();
    let encrypted = host
        .set_connection_encryption(0x0040, true, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(encrypted);

    let (neg, io_cap, user_confirm, pos_key) = ctrl_task.await.unwrap();
    assert!(neg);
    assert!(io_cap);
    assert!(user_confirm);
    assert_eq!(pos_key, Some(*generated_key.as_bytes()));

    // Reload KeyStore from disk to verify atomic persistence & zero leftover temp files.
    let reloaded = KeyStore::open(&keys_path).unwrap();
    let rec = reloaded
        .get(local_addr, peer_addr)
        .expect("persisted link key");
    assert_eq!(rec.key, generated_key);
    assert_eq!(rec.key_type, 0x04);

    let parent = keys_path.parent().unwrap();
    let entries: Vec<_> = std::fs::read_dir(parent)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["keys.json".to_string()]);

    let _ = std::fs::remove_dir_all(parent);
    host.shutdown().await;
}

// ============================================================================
// 3. Idle-only BLE passive scan gating, Extended -> Legacy fallback & Classic paging stop
// ============================================================================

#[tokio::test]
async fn ble_passive_scan_gating_and_legacy_fallback() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let peer: BdAddr = "22:33:44:55:66:77".parse().unwrap();

    let recorded_opcodes = Arc::new(StdMutex::new(Vec::<u16>::new()));
    let rec_clone = recorded_opcodes.clone();

    let ctrl_task = tokio::spawn(async move {
        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            rec_clone.lock().unwrap().push(cmd.opcode);
            match cmd.opcode {
                // Reject Extended Scan to verify automatic Legacy fallback!
                opcodes::LE_SET_EXTENDED_SCAN_PARAMETERS => {
                    assert_eq!(cmd.params[2], 0x01); // 1M PHY
                    assert_eq!(cmd.params[3], 0x00); // Passive
                    assert_eq!(u16::from_le_bytes([cmd.params[4], cmd.params[5]]), 0x00A0); // 100ms
                    assert_eq!(u16::from_le_bytes([cmd.params[6], cmd.params[7]]), 0x0030); // 30ms
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x01])) // Unknown HCI Command
                        .unwrap();
                }
                opcodes::LE_SET_SCAN_PARAMETERS => {
                    assert_eq!(cmd.params[0], 0x00); // Passive
                    assert_eq!(u16::from_le_bytes([cmd.params[1], cmd.params[2]]), 0x00A0);
                    assert_eq!(u16::from_le_bytes([cmd.params[3], cmd.params[4]]), 0x0030);
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00]))
                        .unwrap();
                }
                opcodes::LE_SET_SCAN_ENABLE => {
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00]))
                        .unwrap();
                    if cmd.params[0] == 0x01 {
                        // Emit a legacy Apple 0x004C BLE advertising report!
                        let adv_data = vec![0x06, 0xFF, 0x4C, 0x00, 0x07, 0x19, 0x01];
                        let mut p = vec![events::LE_SUBEVENT_ADV_REPORT, 1, 0x00, 0x01];
                        p.extend_from_slice(&peer.to_le_bytes());
                        p.push(adv_data.len() as u8);
                        p.extend_from_slice(&adv_data);
                        p.push((-55i8) as u8);
                        ctrl.send_event(HciEvent::new(events::LE_META, p)).unwrap();
                    }
                }
                opcodes::CREATE_CONNECTION => {
                    ctrl.send_event(ev_command_status(cmd.opcode, 0x00))
                        .unwrap();
                    let mut cc = vec![0x00];
                    cc.extend_from_slice(&0x0042u16.to_le_bytes());
                    cc.extend_from_slice(&peer.to_le_bytes());
                    cc.push(0x01); // ACL
                    cc.push(0x00); // not encrypted yet
                    ctrl.send_event(HciEvent::new(events::CONNECTION_COMPLETE, cc))
                        .unwrap();
                }
                opcodes::WRITE_LINK_POLICY_SETTINGS => {
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00, 0x42, 0x00]))
                        .unwrap();
                }
                opcodes::DISCONNECT => {
                    ctrl.send_event(ev_command_status(cmd.opcode, 0x00))
                        .unwrap();
                    let mut dc = vec![0x00];
                    dc.extend_from_slice(&0x0042u16.to_le_bytes());
                    dc.push(0x13);
                    ctrl.send_event(HciEvent::new(events::DISCONNECTION_COMPLETE, dc))
                        .unwrap();
                    break;
                }
                _ => {
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00]))
                        .unwrap();
                }
            }
        }
    });

    let mut ble_rx = host.take_ble_adv_receiver().await.unwrap();

    // 1. Idle: starts BLE scan -> Extended rejected -> cleanly falls back to Legacy.
    let mode = host.start_ble_passive_scan().await.unwrap();
    assert_eq!(mode, BleScanMode::Legacy);
    assert_eq!(host.ble_scan_mode(), BleScanMode::Legacy);

    let report = tokio::time::timeout(Duration::from_secs(2), ble_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(report.rssi, -55);
    let mfg = report.manufacturer_data();
    assert_eq!(mfg, vec![(0x004C, vec![0x07, 0x19, 0x01])]);

    // 2. Initiating Classic CreateConnection MUST stop BLE scan BEFORE sending CREATE_CONNECTION!
    let conn = host
        .create_connection(peer, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(conn.handle, 0x0042);
    assert_eq!(host.ble_scan_mode(), BleScanMode::Stopped);
    assert_eq!(host.classic_state(), ClassicActivityState::Connected);

    // Verify exact ordering: LE_SET_SCAN_ENABLE(disable) occurred immediately before CREATE_CONNECTION.
    {
        let ops = recorded_opcodes.lock().unwrap();
        let pos_create = ops
            .iter()
            .position(|&o| o == opcodes::CREATE_CONNECTION)
            .unwrap();
        assert_eq!(ops[pos_create - 1], opcodes::LE_SET_SCAN_ENABLE);
    }

    // 3. While Connected (or Streaming), starting BLE passive scan MUST be strictly refused!
    let err = host.start_ble_passive_scan().await.unwrap_err();
    assert!(matches!(err, BtError::InvalidState(_)));
    host.set_streaming(true).await.unwrap();
    assert_eq!(host.classic_state(), ClassicActivityState::Streaming);
    assert!(matches!(
        host.start_ble_passive_scan().await,
        Err(BtError::InvalidState(_))
    ));

    // Link Policy toggle Active vs Sniff sleep.
    host.write_link_policy_settings(conn.handle, LinkPolicy::ACTIVE_AUDIO)
        .await
        .unwrap();
    host.write_link_policy_settings(conn.handle, LinkPolicy::SNIFF_SLEEP)
        .await
        .unwrap();

    // Disconnect -> returns to Idle!
    let mut ev_rx = host.subscribe_events();
    host.disconnect(conn.handle, 0x13).await.unwrap();
    loop {
        if matches!(
            ev_rx.recv().await,
            Ok(ParsedHciEvent::DisconnectionComplete { handle: 0x0042, .. })
        ) {
            break;
        }
    }
    assert_eq!(host.classic_state(), ClassicActivityState::Idle);

    ctrl_task.await.unwrap();
    host.shutdown().await;
}

#[tokio::test]
async fn hci_eir_inquiry_timeout_and_incoming_connection_adoption() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_millis(120));
    let airpods: BdAddr = "44:55:66:77:88:99".parse().unwrap();
    host.set_incoming_adoption_policy(IncomingAdoptionPolicy::AcceptAll);

    let ctrl_task = tokio::spawn(async move {
        let mut saw_cancel = false;
        let mut saw_accept = false;
        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::INQUIRY => {
                    ctrl.send_event(ev_command_status(cmd.opcode, 0x00))
                        .unwrap();
                    // Send Extended Inquiry Result with Complete Local Name + RSSI + CoD.
                    let name = b"Luke's AirPods Pro";
                    let mut p = vec![1u8]; // num_responses
                    p.extend_from_slice(&airpods.to_le_bytes());
                    p.push(0x01); // page_scan_rep
                    p.push(0x00); // reserved
                    p.extend_from_slice(&[0x18, 0x04, 0x24]); // CoD = 0x240418 (Headphones)
                    p.extend_from_slice(&0x1234u16.to_le_bytes());
                    p.push((-51i8) as u8);
                    p.push((1 + name.len()) as u8);
                    p.push(0x09); // Complete Local Name
                    p.extend_from_slice(name);
                    ctrl.send_event(HciEvent::new(events::EXTENDED_INQUIRY_RESULT, p))
                        .unwrap();
                    ctrl.send_event(HciEvent::new(events::INQUIRY_COMPLETE, vec![0x00]))
                        .unwrap();
                }
                opcodes::CREATE_CONNECTION => {
                    ctrl.send_event(ev_command_status(cmd.opcode, 0x00))
                        .unwrap();
                    // Simulate AirPods initiating an incoming ConnectionRequest during outbound page!
                    let mut cr = airpods.to_le_bytes().to_vec();
                    cr.extend_from_slice(&[0x18, 0x04, 0x24]);
                    cr.push(0x01); // ACL
                    ctrl.send_event(HciEvent::new(events::CONNECTION_REQUEST, cr))
                        .unwrap();
                }
                opcodes::CREATE_CONNECTION_CANCEL => {
                    saw_cancel = true;
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&airpods.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                }
                opcodes::ACCEPT_CONNECTION_REQUEST => {
                    saw_accept = true;
                    assert_eq!(cmd.params[6], 0x00); // Central role
                    ctrl.send_event(ev_command_status(cmd.opcode, 0x00))
                        .unwrap();
                    let mut cc = vec![0x00];
                    cc.extend_from_slice(&0x0055u16.to_le_bytes());
                    cc.extend_from_slice(&airpods.to_le_bytes());
                    cc.push(0x01);
                    cc.push(0x00);
                    ctrl.send_event(HciEvent::new(events::CONNECTION_COMPLETE, cc))
                        .unwrap();
                }
                opcodes::RESET => {
                    // Intentionally do NOT reply so we verify HCI command timeout!
                    break;
                }
                _ => {}
            }
        }
        (saw_cancel, saw_accept)
    });

    let devs = host.discover_devices(1).await.unwrap();
    assert_eq!(devs.len(), 1);
    assert_eq!(devs[0].addr, airpods);
    assert_eq!(devs[0].name.as_deref(), Some("Luke's AirPods Pro"));
    assert_eq!(devs[0].rssi, Some(-51));
    assert_eq!(devs[0].class_of_device, 0x24_04_18);

    let adopted = host
        .create_connection(airpods, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(adopted.handle, 0x0055);

    // Timeout check on unanswered RESET.
    let timeout_err = host.reset().await.unwrap_err();
    assert!(matches!(timeout_err, BtError::Timeout(_)));

    let (saw_cancel, saw_accept) = ctrl_task.await.unwrap();
    assert!(saw_cancel);
    assert!(saw_accept);
    host.shutdown().await;
}

// ============================================================================
// 4. L2CAP Flush Timeout (0x02) acceptance & ACL fragmentation/reassembly
// ============================================================================

#[test]
fn l2cap_fragmentation_and_reassembly_with_flushable_flag() {
    let payload: Vec<u8> = (0..300).map(|i| (i & 0xFF) as u8).collect();

    let flushable_frags = fragment_l2cap_pdu(0x0041, 0x0044, &payload, 64, true).unwrap();
    assert!(flushable_frags.len() >= 5);
    assert_eq!(
        flushable_frags[0].pb_flag,
        PacketBoundaryFlag::FirstFlushable
    );
    for f in &flushable_frags[1..] {
        assert_eq!(f.pb_flag, PacketBoundaryFlag::Continuing);
    }

    let non_flush_frags = fragment_l2cap_pdu(0x0041, 0x0044, &payload, 64, false).unwrap();
    assert_eq!(
        non_flush_frags[0].pb_flag,
        PacketBoundaryFlag::FirstNonFlushable
    );

    let mut reasm = L2capReassembler::new();
    let mut assembled = None;
    for f in flushable_frags {
        assembled = reasm.push(f);
    }
    let frame = assembled.expect("reassembled L2CAP frame");
    assert_eq!(frame.handle, 0x0041);
    assert_eq!(frame.cid, 0x0044);
    assert_eq!(frame.payload, payload);
}

#[tokio::test]
async fn l2cap_accepts_airpods_flush_timeout_option_without_rejecting() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let l2cap = L2capManager::start(host.clone()).await.unwrap();
    let handle = 0x0041u16;
    encrypt_mock_handle(&host, &mut ctrl, handle).await;

    let peer_task = tokio::spawn(async move {
        let peer_cid = 0x0077u16;
        let mut host_cid = 0u16;
        let mut accepted_flush_timeout = false;

        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Acl(acl) = msg else { continue };
            let (cid, body) = unwrap_l2cap_acl(&acl);
            if cid != CID_SIGNALING {
                continue;
            }
            for sig in SignalingCommand::decode_all(&body).unwrap() {
                match sig.code {
                    sig_codes::CONNECTION_REQUEST => {
                        let req_psm = u16::from_le_bytes([sig.data[0], sig.data[1]]);
                        assert_eq!(req_psm, psm::AACP);
                        host_cid = u16::from_le_bytes([sig.data[2], sig.data[3]]);

                        // Send ConnectionResponse(Success)
                        let mut rsp = Vec::new();
                        rsp.extend_from_slice(&peer_cid.to_le_bytes());
                        rsp.extend_from_slice(&host_cid.to_le_bytes());
                        rsp.extend_from_slice(&conn_result::SUCCESS.to_le_bytes());
                        rsp.extend_from_slice(&0u16.to_le_bytes());
                        ctrl.send_acl(wrap_l2cap_acl(
                            handle,
                            CID_SIGNALING,
                            &SignalingCommand::new(
                                sig_codes::CONNECTION_RESPONSE,
                                sig.identifier,
                                rsp,
                            )
                            .to_bytes(),
                        ))
                        .unwrap();

                        // Immediately send AirPods-style ConfigurationRequest containing Flush Timeout 0x02!
                        let opts = L2capConfigOption::encode_list(&[
                            L2capConfigOption::Mtu(895),
                            L2capConfigOption::FlushTimeout(0x0020),
                        ]);
                        let mut cfg_req = Vec::new();
                        cfg_req.extend_from_slice(&host_cid.to_le_bytes());
                        cfg_req.extend_from_slice(&0u16.to_le_bytes());
                        cfg_req.extend_from_slice(&opts);
                        ctrl.send_acl(wrap_l2cap_acl(
                            handle,
                            CID_SIGNALING,
                            &SignalingCommand::new(sig_codes::CONFIGURATION_REQUEST, 0x42, cfg_req)
                                .to_bytes(),
                        ))
                        .unwrap();
                    }
                    sig_codes::CONFIGURATION_REQUEST => {
                        // Accept host's ConfigRequest.
                        let mut rsp = Vec::new();
                        rsp.extend_from_slice(&host_cid.to_le_bytes());
                        rsp.extend_from_slice(&0u16.to_le_bytes());
                        rsp.extend_from_slice(&cfg_result::SUCCESS.to_le_bytes());
                        ctrl.send_acl(wrap_l2cap_acl(
                            handle,
                            CID_SIGNALING,
                            &SignalingCommand::new(
                                sig_codes::CONFIGURATION_RESPONSE,
                                sig.identifier,
                                rsp,
                            )
                            .to_bytes(),
                        ))
                        .unwrap();
                    }
                    sig_codes::CONFIGURATION_RESPONSE => {
                        // Verify host accepted our Flush Timeout (0x02) with Result = 0x0000 (Success)!
                        assert_eq!(sig.identifier, 0x42);
                        let result = u16::from_le_bytes([sig.data[4], sig.data[5]]);
                        assert_eq!(result, cfg_result::SUCCESS);
                        let echoed = L2capConfigOption::decode_list(&sig.data[6..]).unwrap();
                        assert!(echoed.contains(&L2capConfigOption::FlushTimeout(0x0020)));
                        assert!(echoed.contains(&L2capConfigOption::Mtu(895)));
                        accepted_flush_timeout = true;
                        return accepted_flush_timeout;
                    }
                    _ => {}
                }
            }
        }
        accepted_flush_timeout
    });

    let ch = l2cap
        .open_channel(handle, psm::AACP, DEFAULT_L2CAP_MTU)
        .await
        .unwrap();
    assert_eq!(ch.remote_mtu(), 895);
    assert_eq!(ch.peer_flush_timeout(), 0x0020);
    assert!(peer_task.await.unwrap());

    l2cap.shutdown().await;
    host.shutdown().await;
}

// ============================================================================
// 5. SDP Server responses (0x110A, 0x110E, 0x110C) + continuation pagination
// ============================================================================

#[test]
fn sdp_serves_three_airpods_records_and_supports_pagination() {
    let server = SdpServer::new();
    assert_eq!(server.records().len(), 3);

    // 1. ServiceSearchRequest for PublicBrowseRoot (0x1002) -> returns all 3 static handles.
    let pattern =
        DataElement::Sequence(vec![DataElement::Uuid16(sdp::uuids::PUBLIC_BROWSE_ROOT)]).encode();
    let mut search_params = pattern;
    search_params.extend_from_slice(&10u16.to_be_bytes()); // max record count
    search_params.push(0x00); // continuation len = 0

    let mut req = vec![sdp::pdu_id::SERVICE_SEARCH_REQUEST, 0x00, 0x01];
    req.extend_from_slice(&(search_params.len() as u16).to_be_bytes());
    req.extend_from_slice(&search_params);

    let rsp = server.handle_pdu(&req);
    assert_eq!(rsp[0], sdp::pdu_id::SERVICE_SEARCH_RESPONSE);
    let total_count = u16::from_be_bytes([rsp[5], rsp[6]]);
    let current_count = u16::from_be_bytes([rsp[7], rsp[8]]);
    assert_eq!(total_count, 3);
    assert_eq!(current_count, 3);
    let h1 = u32::from_be_bytes([rsp[9], rsp[10], rsp[11], rsp[12]]);
    let h2 = u32::from_be_bytes([rsp[13], rsp[14], rsp[15], rsp[16]]);
    let h3 = u32::from_be_bytes([rsp[17], rsp[18], rsp[19], rsp[20]]);
    assert_eq!(
        [h1, h2, h3],
        [
            HANDLE_A2DP_SOURCE,
            HANDLE_AVRCP_CONTROLLER,
            HANDLE_AVRCP_TARGET
        ]
    );

    // 2. ServiceSearchAttributeRequest for each of 0x110A, 0x110E, 0x110C with small page size (16 bytes)
    //    to exercise multi-page SDP Continuation State!
    for (uuid, expected_handle) in [
        (sdp::uuids::AUDIO_SOURCE, HANDLE_A2DP_SOURCE),
        (sdp::uuids::AV_REMOTE_CONTROL, HANDLE_AVRCP_CONTROLLER),
        (sdp::uuids::AV_REMOTE_CONTROL_TARGET, HANDLE_AVRCP_TARGET),
    ] {
        let mut combined = Vec::new();
        let mut cont: Vec<u8> = Vec::new();
        let mut pages = 0usize;
        loop {
            pages += 1;
            let mut params = DataElement::Sequence(vec![DataElement::Uuid16(uuid)]).encode();
            params.extend_from_slice(&16u16.to_be_bytes()); // tiny max_byte_count to force pagination
            params.extend_from_slice(
                &DataElement::Sequence(vec![DataElement::Uint32(0x0000_FFFF)]).encode(),
            );
            params.push(cont.len() as u8);
            params.extend_from_slice(&cont);

            let mut pdu = vec![
                sdp::pdu_id::SERVICE_SEARCH_ATTRIBUTE_REQUEST,
                0x00,
                pages as u8,
            ];
            pdu.extend_from_slice(&(params.len() as u16).to_be_bytes());
            pdu.extend_from_slice(&params);

            let r = server.handle_pdu(&pdu);
            assert_eq!(r[0], sdp::pdu_id::SERVICE_SEARCH_ATTRIBUTE_RESPONSE);
            let byte_cnt = u16::from_be_bytes([r[5], r[6]]) as usize;
            combined.extend_from_slice(&r[7..7 + byte_cnt]);
            let cont_len = r[7 + byte_cnt] as usize;
            if cont_len == 0 {
                break;
            }
            cont = r[8 + byte_cnt..8 + byte_cnt + cont_len].to_vec();
        }
        assert!(
            pages >= 2,
            "expected paginated SDP response for UUID 0x{uuid:04X}"
        );

        let (decoded, consumed) = DataElement::decode(&combined).unwrap();
        assert_eq!(consumed, combined.len());
        let DataElement::Sequence(records) = decoded else {
            panic!("expected outer sequence");
        };
        assert!(!records.is_empty());
        // Verify expected record handle appears in decoded attributes.
        let found_handle = records.iter().any(|rec| {
            if let DataElement::Sequence(kvs) = rec {
                kvs.windows(2).any(|w| {
                    w[0] == DataElement::Uint16(sdp::attrs::SERVICE_RECORD_HANDLE)
                        && w[1] == DataElement::Uint32(expected_handle)
                })
            } else {
                false
            }
        });
        assert!(
            found_handle,
            "expected handle 0x{expected_handle:08X} for UUID 0x{uuid:04X}"
        );
    }
}

// ============================================================================
// 6. AVDTP 1.3 Discover -> Configure -> Open -> Start -> DelayReport -> Suspend -> Close
//    + RTP framing & flushable ACL flags (SBC/AAC vs Apple AAC-ELD)
// ============================================================================

#[test]
fn rtp_framer_sbc_aac_and_apple_eld_headers() {
    let mut sbc = RtpFramer::new(AudioCodec::Sbc, 0x1122_3344);
    assert!(sbc.is_flushable());
    let (p1, fl1) = sbc.frame_auto(&[0x9C, 0x11, 0x22], 2, 256);
    assert!(fl1);
    assert_eq!(p1[0], 0x80);
    assert_eq!(p1[1], 96); // M=0, PT=96
    assert_eq!(u16::from_be_bytes([p1[2], p1[3]]), 0);
    assert_eq!(u32::from_be_bytes([p1[4], p1[5], p1[6], p1[7]]), 0);
    assert_eq!(
        u32::from_be_bytes([p1[8], p1[9], p1[10], p1[11]]),
        0x1122_3344
    );
    assert_eq!(p1[12], 0x02); // 2 SBC frames
    assert_eq!(&p1[13..], &[0x9C, 0x11, 0x22]);
    assert_eq!(sbc.sequence_number(), 1);
    assert_eq!(sbc.timestamp(), 256);

    let mut aac = RtpFramer::new(AudioCodec::Aac, 0xAABB_CCDD);
    assert!(aac.is_flushable());
    let (pa, fla) = aac.frame_auto(&[0x47, 0xFC, 0x01], 1, 1024);
    assert!(fla);
    assert_eq!(pa[1], 0x80 | 96); // M=1, PT=96
    assert_eq!(&pa[12..], &[0x47, 0xFC, 0x01]);

    // AAC-ELD media uses non-flushable ACL.
    let mut eld = RtpFramer::new(AudioCodec::AppleAacEld, 0x5566_7788)
        .with_eld_mode(EldRtpMode::Rfc3640AuHeader);
    assert!(!eld.is_flushable());
    let au = vec![0xAA; 200];
    let (pe, fle) = eld.frame_auto(&au, 1, 480);
    assert!(!fle);
    assert_eq!(pe[1], 0x80 | 96); // M=1, PT=96
                                  // RFC 3640 AU-headers-length = 16 bits (0x0010), AU-size = 200 << 3 = 1600 (0x0640)
    assert_eq!(&pe[12..16], &[0x00, 0x10, 0x06, 0x40]);
    assert_eq!(&pe[16..], &au[..]);
    assert_eq!(eld.timestamp(), 480);
}

#[test]
fn apple_eld_stereo_matches_documented_capability_and_media_bytes() {
    let mut advertised = ServiceCapability::apple_aac_eld_stereo(256_000);
    assert_eq!(
        advertised.data,
        [
            0x00, 0xFF, 0x4C, 0x00, 0x00, 0x00, 0x01, 0x80, 0x00, 0x80, 0x00, 0x84, 0x00, 0x83,
            0xE8, 0x00
        ]
    );
    // A headset can also advertise mono. The selected configuration stays stereo.
    advertised.data[11] = 0x8C;
    let parse = |advertised| {
        avdtp::SepCapabilities::parse(
            4,
            &ServiceCapability::encode_list(&[advertised, ServiceCapability::delay_reporting()]),
        )
        .unwrap()
    };
    assert_eq!(
        parse(advertised.clone()).apple_aac_eld_stereo_limit(),
        Some(256_000)
    );
    advertised.data[11] = 0x88;
    assert_eq!(parse(advertised.clone()).apple_aac_eld_stereo_limit(), None);
    advertised.data[6] = 0x03;
    advertised.data[7] = 0;
    assert_eq!(parse(advertised).codec, None);

    let mut rtp = RtpFramer::new(AudioCodec::AppleAacEld, 1);
    assert!(rtp.frame_apple_eld_stereo(&[]).is_err());
    let first = rtp.frame_apple_eld_stereo(&[0x85, 0x42]).unwrap();
    assert_eq!(&first[12..], &[0xB0, 1, 0x10, 2, 0x85, 0x42]);
    let next = rtp.frame_apple_eld_stereo(&[0x86]).unwrap();
    assert_eq!(&next[4..8], &480u32.to_be_bytes());
    assert_eq!(&next[12..], &[0xB0, 2, 0x10, 1, 0x86]);
    rtp.reset_eld_frames();
    assert_eq!(rtp.frame_apple_eld_stereo(&[0x86]).unwrap()[13], 1);
}

#[tokio::test]
async fn avdtp_discover_configure_open_start_delay_report_suspend_close_and_flushable_flags() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let l2cap = L2capManager::start(host.clone()).await.unwrap();
    let handle = 0x0044u16;
    encrypt_mock_handle(&host, &mut ctrl, handle).await;

    // Mock AirPods L2CAP + AVDTP 1.3 responder
    let observed_media_pb_flags = Arc::new(StdMutex::new(Vec::<PacketBoundaryFlag>::new()));
    let media_pb_clone = observed_media_pb_flags.clone();

    let mock_airpods = tokio::spawn(async move {
        let mut next_peer_cid = 0x0080u16;
        let mut sig_host_cid = 0u16;
        let mut sig_peer_cid = 0u16;
        let mut media_peer_cid = 0u16;
        let mut delay_report_accepted = false;

        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Acl(acl) = msg else { continue };
            let (dst_cid, body) = unwrap_l2cap_acl(&acl);

            if dst_cid == CID_SIGNALING {
                for sig in SignalingCommand::decode_all(&body).unwrap() {
                    match sig.code {
                        sig_codes::CONNECTION_REQUEST => {
                            let host_cid = u16::from_le_bytes([sig.data[2], sig.data[3]]);
                            let peer_cid = next_peer_cid;
                            next_peer_cid += 1;
                            if sig_peer_cid == 0 {
                                sig_peer_cid = peer_cid;
                                sig_host_cid = host_cid;
                            } else {
                                media_peer_cid = peer_cid;
                            }

                            let mut rsp = Vec::new();
                            rsp.extend_from_slice(&peer_cid.to_le_bytes());
                            rsp.extend_from_slice(&host_cid.to_le_bytes());
                            rsp.extend_from_slice(&conn_result::SUCCESS.to_le_bytes());
                            rsp.extend_from_slice(&0u16.to_le_bytes());
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::CONNECTION_RESPONSE,
                                    sig.identifier,
                                    rsp,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();

                            // Peer ConfigRequest with AirPods Flush Timeout 0x02
                            let opts = L2capConfigOption::encode_list(&[
                                L2capConfigOption::Mtu(895),
                                L2capConfigOption::FlushTimeout(0xFFFF),
                            ]);
                            let mut cfg_req = Vec::new();
                            cfg_req.extend_from_slice(&host_cid.to_le_bytes());
                            cfg_req.extend_from_slice(&0u16.to_le_bytes());
                            cfg_req.extend_from_slice(&opts);
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::CONFIGURATION_REQUEST,
                                    0x11,
                                    cfg_req,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();
                        }
                        sig_codes::CONFIGURATION_REQUEST => {
                            let target_cid = u16::from_le_bytes([sig.data[0], sig.data[1]]);
                            let host_cid = if target_cid == sig_peer_cid {
                                sig_host_cid
                            } else {
                                // Second channel's local CID
                                sig_host_cid + 1
                            };
                            let mut rsp = Vec::new();
                            rsp.extend_from_slice(&host_cid.to_le_bytes());
                            rsp.extend_from_slice(&0u16.to_le_bytes());
                            rsp.extend_from_slice(&cfg_result::SUCCESS.to_le_bytes());
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::CONFIGURATION_RESPONSE,
                                    sig.identifier,
                                    rsp,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();
                        }
                        sig_codes::DISCONNECTION_REQUEST => {
                            let mut rsp = Vec::new();
                            rsp.extend_from_slice(&sig.data[0..4]);
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::DISCONNECTION_RESPONSE,
                                    sig.identifier,
                                    rsp,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();
                        }
                        _ => {}
                    }
                }
            } else if dst_cid == sig_peer_cid {
                let s = AvdtpSignal::from_bytes(&body).unwrap();
                if s.msg_type == MessageType::ResponseAccept
                    && s.signal_id == avdtp::signals::DELAY_REPORT
                {
                    delay_report_accepted = true;
                    continue;
                }
                match s.signal_id {
                    avdtp::signals::DISCOVER => {
                        let seps = [
                            SepInfo {
                                seid: 1,
                                in_use: false,
                                media_type: 0,
                                is_sink: true,
                            },
                            SepInfo {
                                seid: 2,
                                in_use: false,
                                media_type: 0,
                                is_sink: true,
                            },
                        ];
                        let mut p = Vec::new();
                        for sep in seps {
                            p.extend_from_slice(&sep.to_bytes());
                        }
                        let rsp = AvdtpSignal::new(
                            s.tx_label,
                            MessageType::ResponseAccept,
                            avdtp::signals::DISCOVER,
                            p,
                        );
                        ctrl.send_acl(wrap_l2cap_acl(handle, sig_host_cid, &rsp.to_bytes()))
                            .unwrap();
                    }
                    avdtp::signals::GET_ALL_CAPABILITIES => {
                        let seid = (s.params[0] >> 2) & 0x3F;
                        let caps = if seid == 1 {
                            vec![
                                ServiceCapability::media_transport(),
                                ServiceCapability::apple_aac_eld_stereo(256_000),
                                ServiceCapability::delay_reporting(),
                            ]
                        } else {
                            vec![
                                ServiceCapability::media_transport(),
                                ServiceCapability::sbc_codec(2, 53),
                                ServiceCapability::delay_reporting(),
                            ]
                        };
                        let rsp = AvdtpSignal::new(
                            s.tx_label,
                            MessageType::ResponseAccept,
                            avdtp::signals::GET_ALL_CAPABILITIES,
                            ServiceCapability::encode_list(&caps),
                        );
                        ctrl.send_acl(wrap_l2cap_acl(handle, sig_host_cid, &rsp.to_bytes()))
                            .unwrap();
                    }
                    avdtp::signals::SET_CONFIGURATION => {
                        let rsp = AvdtpSignal::new(
                            s.tx_label,
                            MessageType::ResponseAccept,
                            avdtp::signals::SET_CONFIGURATION,
                            vec![],
                        );
                        ctrl.send_acl(wrap_l2cap_acl(handle, sig_host_cid, &rsp.to_bytes()))
                            .unwrap();
                    }
                    avdtp::signals::OPEN => {
                        let rsp = AvdtpSignal::new(
                            s.tx_label,
                            MessageType::ResponseAccept,
                            avdtp::signals::OPEN,
                            vec![],
                        );
                        ctrl.send_acl(wrap_l2cap_acl(handle, sig_host_cid, &rsp.to_bytes()))
                            .unwrap();
                    }
                    avdtp::signals::START => {
                        let rsp = AvdtpSignal::new(
                            s.tx_label,
                            MessageType::ResponseAccept,
                            avdtp::signals::START,
                            vec![],
                        );
                        ctrl.send_acl(wrap_l2cap_acl(handle, sig_host_cid, &rsp.to_bytes()))
                            .unwrap();

                        // AirPods immediately send DelayReport (1450 * 0.1 ms = 145.0 ms)!
                        let dr = AvdtpSignal::new(
                            0x0B,
                            MessageType::Command,
                            avdtp::signals::DELAY_REPORT,
                            vec![1 << 2, (1450u16 >> 8) as u8, (1450u16 & 0xFF) as u8],
                        );
                        ctrl.send_acl(wrap_l2cap_acl(handle, sig_host_cid, &dr.to_bytes()))
                            .unwrap();
                    }
                    avdtp::signals::SUSPEND => {
                        let rsp = AvdtpSignal::new(
                            s.tx_label,
                            MessageType::ResponseAccept,
                            avdtp::signals::SUSPEND,
                            vec![],
                        );
                        ctrl.send_acl(wrap_l2cap_acl(handle, sig_host_cid, &rsp.to_bytes()))
                            .unwrap();
                    }
                    avdtp::signals::CLOSE => {
                        let rsp = AvdtpSignal::new(
                            s.tx_label,
                            MessageType::ResponseAccept,
                            avdtp::signals::CLOSE,
                            vec![],
                        );
                        ctrl.send_acl(wrap_l2cap_acl(handle, sig_host_cid, &rsp.to_bytes()))
                            .unwrap();
                        break;
                    }
                    _ => {}
                }
            } else if dst_cid == media_peer_cid && media_peer_cid != 0 {
                media_pb_clone.lock().unwrap().push(acl.pb_flag);
            }
        }
        delay_report_accepted
    });

    let cb_seen = Arc::new(StdMutex::new(Vec::<DelayReportInfo>::new()));
    let cb_clone = cb_seen.clone();
    let avdtp = AvdtpSession::connect(
        &l2cap,
        handle,
        Some(Arc::new(move |info| {
            cb_clone.lock().unwrap().push(info);
        })),
    )
    .await
    .unwrap();
    let mut delay_rx = avdtp.take_delay_receiver().await.unwrap();

    // 1. Discover
    let seps = avdtp.discover().await.unwrap();
    assert_eq!(seps.len(), 2);
    assert_eq!(avdtp.state(), AvdtpStreamState::Discovered);

    // 2. GetAllCapabilities (finds Apple AAC-ELD 0x004C/0x8001 + DelayReporting)
    let caps = avdtp.get_all_capabilities(1).await.unwrap();
    assert_eq!(caps.codec, Some(AudioCodec::AppleAacEld));
    assert_eq!(caps.apple_aac_eld_stereo_limit(), Some(256_000));
    assert!(caps.supports_delay_reporting);

    // 3. SetConfiguration -> Open (+ Media L2CAP) -> Start
    avdtp
        .set_configuration(
            1,
            AudioCodec::AppleAacEld,
            ServiceCapability::apple_aac_eld_stereo(160_000),
            true,
        )
        .await
        .unwrap();
    assert_eq!(avdtp.state(), AvdtpStreamState::Configured);

    avdtp.open_with_media(&l2cap, 1, 895).await.unwrap();
    assert_eq!(avdtp.state(), AvdtpStreamState::Open);

    avdtp.start(1).await.unwrap();
    assert_eq!(avdtp.state(), AvdtpStreamState::Streaming);

    // 4. Verify DelayReport callback & latest delay (145.0 ms)
    let dr = tokio::time::timeout(Duration::from_secs(2), delay_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dr.delay_tenths_ms, 1450);
    assert!((dr.delay_ms - 145.0).abs() < 0.01);
    assert_eq!(avdtp.latest_delay(), Some(dr));
    assert_eq!(cb_seen.lock().unwrap().len(), 1);

    // 5. Verify ACL flushable flag: Apple AAC-ELD -> FirstNonFlushable; SBC -> FirstFlushable!
    let mut eld_framer = RtpFramer::new(AudioCodec::AppleAacEld, 0x1000);
    let eld_rtp = eld_framer
        .frame_apple_eld_stereo(&[0x11, 0x22, 0x33])
        .unwrap();
    avdtp
        .send_rtp_packet(&eld_rtp, AudioCodec::AppleAacEld)
        .await
        .unwrap();

    let mut sbc_framer = RtpFramer::new(AudioCodec::Sbc, 0x2000);
    let (sbc_rtp, _) = sbc_framer.frame_auto(&[0x9C, 0xAA, 0xBB], 1, 128);
    avdtp
        .send_rtp_packet(&sbc_rtp, AudioCodec::Sbc)
        .await
        .unwrap();

    // 6. Suspend -> Resume -> Close
    avdtp.suspend(1).await.unwrap();
    assert_eq!(avdtp.state(), AvdtpStreamState::Suspended);
    avdtp.start(1).await.unwrap();
    assert_eq!(avdtp.state(), AvdtpStreamState::Streaming);
    avdtp.close(1).await.unwrap();
    assert_eq!(avdtp.state(), AvdtpStreamState::Closed);

    let accepted = mock_airpods.await.unwrap();
    assert!(
        accepted,
        "host must reply ResponseAccept to AirPods DelayReport"
    );
    assert_eq!(
        *observed_media_pb_flags.lock().unwrap(),
        vec![
            PacketBoundaryFlag::FirstNonFlushable,
            PacketBoundaryFlag::FirstFlushable,
        ]
    );

    avdtp.shutdown().await;
    l2cap.shutdown().await;
    host.shutdown().await;
}

// ============================================================================
// 7. AVRCP SetAbsoluteVolume, RegisterNotification(VolumeChanged), PassThrough
// ============================================================================

#[tokio::test]
async fn avrcp_volume_notification_and_passthrough_stem_clicks() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let l2cap = L2capManager::start(host.clone()).await.unwrap();
    let handle = 0x0045u16;
    encrypt_mock_handle(&host, &mut ctrl, handle).await;

    let mock_airpods = tokio::spawn(async move {
        let peer_cid = 0x0090u16;
        let mut host_cid = 0u16;
        let mut passthrough_acks = 0usize;
        let mut peer_got_local_vol_changed = None;

        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Acl(acl) = msg else { continue };
            let (cid, body) = unwrap_l2cap_acl(&acl);

            if cid == CID_SIGNALING {
                for sig in SignalingCommand::decode_all(&body).unwrap() {
                    match sig.code {
                        sig_codes::CONNECTION_REQUEST => {
                            host_cid = u16::from_le_bytes([sig.data[2], sig.data[3]]);
                            let mut rsp = Vec::new();
                            rsp.extend_from_slice(&peer_cid.to_le_bytes());
                            rsp.extend_from_slice(&host_cid.to_le_bytes());
                            rsp.extend_from_slice(&conn_result::SUCCESS.to_le_bytes());
                            rsp.extend_from_slice(&0u16.to_le_bytes());
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::CONNECTION_RESPONSE,
                                    sig.identifier,
                                    rsp,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();

                            let mut cfg_req = Vec::new();
                            cfg_req.extend_from_slice(&host_cid.to_le_bytes());
                            cfg_req.extend_from_slice(&0u16.to_le_bytes());
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::CONFIGURATION_REQUEST,
                                    0x05,
                                    cfg_req,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();
                        }
                        sig_codes::CONFIGURATION_REQUEST => {
                            let mut rsp = Vec::new();
                            rsp.extend_from_slice(&host_cid.to_le_bytes());
                            rsp.extend_from_slice(&0u16.to_le_bytes());
                            rsp.extend_from_slice(&cfg_result::SUCCESS.to_le_bytes());
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::CONFIGURATION_RESPONSE,
                                    sig.identifier,
                                    rsp,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();
                        }
                        _ => {}
                    }
                }
            } else if cid == peer_cid {
                let f = AvctpFrame::from_bytes(&body).unwrap();
                let parsed = avrcp::parse_avc_payload(&f.avc_payload).unwrap();
                if !f.is_response {
                    match parsed {
                        avrcp::ParsedAvrcpMessage::VendorDependent {
                            pdu_id: avrcp::pdu::SET_ABSOLUTE_VOLUME,
                            params,
                            ..
                        } => {
                            let vol = params[0] & 0x7F;
                            let rsp = AvctpFrame {
                                tx_label: f.tx_label,
                                is_response: true,
                                ipid: false,
                                pid: PID_AVRCP,
                                avc_payload: avrcp::encode_vendor_dependent(
                                    avrcp::ctype::ACCEPTED,
                                    avrcp::pdu::SET_ABSOLUTE_VOLUME,
                                    &[vol],
                                ),
                            };
                            ctrl.send_acl(wrap_l2cap_acl(handle, host_cid, &rsp.to_bytes()))
                                .unwrap();
                        }
                        avrcp::ParsedAvrcpMessage::VendorDependent {
                            pdu_id: avrcp::pdu::REGISTER_NOTIFICATION,
                            ..
                        } => {
                            // Send Interim (0x50) followed by async Changed (0x64)!
                            for (ct, vol) in
                                [(avrcp::ctype::INTERIM, 0x50), (avrcp::ctype::CHANGED, 0x64)]
                            {
                                let rsp = AvctpFrame {
                                    tx_label: f.tx_label,
                                    is_response: true,
                                    ipid: false,
                                    pid: PID_AVRCP,
                                    avc_payload: avrcp::encode_vendor_dependent(
                                        ct,
                                        avrcp::pdu::REGISTER_NOTIFICATION,
                                        &[avrcp::event_id::VOLUME_CHANGED, vol],
                                    ),
                                };
                                ctrl.send_acl(wrap_l2cap_acl(handle, host_cid, &rsp.to_bytes()))
                                    .unwrap();
                            }

                            // Also send stem clicks (Pause pressed + released, Next pressed) to host!
                            for (lbl, op, st) in [
                                (0x0A, PassThroughOp::Pause, KeyState::Pressed),
                                (0x0B, PassThroughOp::Pause, KeyState::Released),
                                (0x0C, PassThroughOp::Next, KeyState::Pressed),
                            ] {
                                let cmd = AvctpFrame {
                                    tx_label: lbl,
                                    is_response: false,
                                    ipid: false,
                                    pid: PID_AVRCP,
                                    avc_payload: avrcp::encode_passthrough(
                                        avrcp::ctype::CONTROL,
                                        op,
                                        st,
                                    ),
                                };
                                ctrl.send_acl(wrap_l2cap_acl(handle, host_cid, &cmd.to_bytes()))
                                    .unwrap();
                            }

                            // Peer also registers for local host volume notifications!
                            let reg_cmd = AvctpFrame {
                                tx_label: 0x0D,
                                is_response: false,
                                ipid: false,
                                pid: PID_AVRCP,
                                avc_payload: avrcp::encode_register_volume_notification_cmd(),
                            };
                            ctrl.send_acl(wrap_l2cap_acl(handle, host_cid, &reg_cmd.to_bytes()))
                                .unwrap();
                        }
                        _ => {}
                    }
                } else {
                    // Responses from host to mock AirPods' commands
                    match parsed {
                        avrcp::ParsedAvrcpMessage::PassThrough {
                            ctype: avrcp::ctype::ACCEPTED,
                            ..
                        } => {
                            passthrough_acks += 1;
                        }
                        avrcp::ParsedAvrcpMessage::VendorDependent {
                            ctype: avrcp::ctype::CHANGED,
                            pdu_id: avrcp::pdu::REGISTER_NOTIFICATION,
                            params,
                        } => {
                            peer_got_local_vol_changed = Some(params[1]);
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }
        (passthrough_acks, peer_got_local_vol_changed)
    });

    let avrcp = AvrcpSession::connect(&l2cap, handle, 0x30).await.unwrap();
    let mut ev_rx = avrcp.take_event_receiver().await.unwrap();

    // 1. SetAbsoluteVolume
    assert_eq!(avrcp.set_absolute_volume(0x40).await.unwrap(), 0x40);

    // 2. RegisterNotification(VolumeChanged) -> Interim 0x50 + async Changed 0x64
    let interim = avrcp.register_volume_changed().await.unwrap();
    assert_eq!(interim, 0x50);

    // Collect emitted VolumeChanged + PassThrough events.
    let mut saw_changed_64 = false;
    let mut saw_pause_pressed = false;
    let mut saw_next_pressed = false;
    for _ in 0..5 {
        let ev = tokio::time::timeout(Duration::from_secs(2), ev_rx.recv())
            .await
            .unwrap()
            .unwrap();
        match ev {
            AvrcpEvent::VolumeChanged {
                volume: 0x64,
                interim: false,
                ..
            } => saw_changed_64 = true,
            AvrcpEvent::PassThrough {
                op: PassThroughOp::Pause,
                state: KeyState::Pressed,
            } => saw_pause_pressed = true,
            AvrcpEvent::PassThrough {
                op: PassThroughOp::Next,
                state: KeyState::Pressed,
            } => saw_next_pressed = true,
            _ => {}
        }
    }
    assert!(saw_changed_64);
    assert!(saw_pause_pressed);
    assert!(saw_next_pressed);

    // Push a local volume update to AirPods' registered notification.
    // Give RX loop a tiny moment to process AirPods' RegisterNotification command if still queued.
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(avrcp.notify_local_volume_changed(0x33).await.unwrap());

    let (acks, local_vol_pushed) = mock_airpods.await.unwrap();
    assert_eq!(acks, 3);
    assert_eq!(local_vol_pushed, Some(0x33));

    avrcp.shutdown().await;
    l2cap.shutdown().await;
    host.shutdown().await;
}

// ============================================================================
// 8. LinkMonitor rolling 250-packet latency tracker & RSSI/AFH/Link Quality reader
// ============================================================================

#[tokio::test]
async fn link_monitor_rolling_250_window_and_rf_health_reader() {
    let mon = LinkMonitor::new();
    assert_eq!(ACL_LATENCY_WINDOW_SIZE, 250);

    // Inject 50 stale 500 ms outliers, then 250 samples from 1.0 ms..=250.0 ms.
    for _ in 0..50 {
        mon.record_latency_sample_ms(500.0);
    }
    for i in 1..=250 {
        mon.record_latency_sample_ms(i as f64);
    }

    let stats = mon.stats();
    assert_eq!(stats.sample_count, 250);
    assert_eq!(stats.total_completed, 300);
    assert!((stats.min_ms - 1.0).abs() < 1e-6);
    assert!((stats.max_ms - 250.0).abs() < 1e-6);
    assert!((stats.p50_ms - 125.5).abs() < 1e-6);
    assert!((stats.p95_ms - 237.55).abs() < 1e-3);

    // Verify send-to-completed tracking with explicit Instants.
    mon.reset();
    let t0 = Instant::now();
    mon.record_acl_sent_at(0x0040, t0);
    mon.record_acl_sent_at(0x0040, t0 + Duration::from_millis(2));
    assert_eq!(mon.stats().inflight_packets, 2);
    mon.record_acl_completed_at(0x0040, 2, t0 + Duration::from_millis(12));
    let s2 = mon.stats();
    assert_eq!(s2.inflight_packets, 0);
    assert_eq!(s2.sample_count, 2);
    assert!((s2.max_ms - 12.0).abs() < 0.05);
    assert!((s2.min_ms - 10.0).abs() < 0.05);

    // Verify AFH 79-channel active bit counting (MSB bit 7 of byte 9 is reserved and ignored).
    let afh_all_active = [0xFFu8; 10];
    assert_eq!(count_afh_active_channels(&afh_all_active), 79);

    // End-to-end RF health reader via HciHost + NumberOfCompletedPackets.
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let handle = 0x0049u16;

    let ctrl_task = tokio::spawn(async move {
        while let Some(msg) = ctrl.recv().await {
            match msg {
                MockHostTx::Acl(acl) => {
                    // Complete ACL packet via NumberOfCompletedPackets event.
                    let mut p = vec![1u8];
                    p.extend_from_slice(&acl.handle.to_le_bytes());
                    p.extend_from_slice(&1u16.to_le_bytes());
                    ctrl.send_event(HciEvent::new(events::NUMBER_OF_COMPLETED_PACKETS, p))
                        .unwrap();
                }
                MockHostTx::Command(cmd) => match cmd.opcode {
                    opcodes::READ_RSSI => {
                        let mut ret = vec![0x00];
                        ret.extend_from_slice(&handle.to_le_bytes());
                        ret.push((-52i8) as u8);
                        ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                            .unwrap();
                    }
                    opcodes::READ_LINK_QUALITY => {
                        let mut ret = vec![0x00];
                        ret.extend_from_slice(&handle.to_le_bytes());
                        ret.push(248);
                        ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                            .unwrap();
                    }
                    opcodes::READ_AFH_CHANNEL_MAP => {
                        let mut ret = vec![0x00];
                        ret.extend_from_slice(&handle.to_le_bytes());
                        ret.push(0x01); // AFH enabled
                        ret.extend_from_slice(&[
                            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00,
                        ]); // 72 active channels
                        ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                            .unwrap();
                        break;
                    }
                    _ => {}
                },
            }
        }
    });

    host.send_acl(
        handle,
        PacketBoundaryFlag::FirstNonFlushable,
        vec![0x01, 0x02],
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    let health = host
        .link_monitor()
        .read_link_health(&host, handle)
        .await
        .unwrap();
    assert_eq!(health.rssi_dbm, Some(-52));
    assert_eq!(health.link_quality, Some(248));
    assert!(health.afh_enabled);
    assert_eq!(health.afh_active_channels, 72);
    assert_eq!(health.acl_latency.sample_count, 1);

    ctrl_task.await.unwrap();
    host.shutdown().await;
}

// ============================================================================
// 9. Full HciHost::initialize() + Extended BLE Scan + L2CAP SDP Server + KeyStore CRUD
// ============================================================================

#[tokio::test]
async fn hci_initialize_and_extended_ble_adv_report() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let local_addr: BdAddr = "D0:11:22:33:44:55".parse().unwrap();
    let ble_peer: BdAddr = "60:AA:BB:CC:DD:EE".parse().unwrap();

    let ctrl_task = tokio::spawn(async move {
        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::READ_LOCAL_SUPPORTED_FEATURES => {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&0xFFFF_FFFF_FFFF_FFFFu64.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                }
                opcodes::READ_BUFFER_SIZE => {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&1021u16.to_le_bytes());
                    ret.push(64);
                    ret.extend_from_slice(&8u16.to_le_bytes());
                    ret.extend_from_slice(&4u16.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                }
                opcodes::READ_BD_ADDR => {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&local_addr.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                }
                opcodes::LE_SET_EXTENDED_SCAN_ENABLE => {
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00]))
                        .unwrap();
                    if cmd.params[0] == 0x01 {
                        // Emit LE Extended Advertising Report (subevent 0x0D)
                        let adv = vec![0x05, 0xFF, 0x4C, 0x00, 0x07, 0x19];
                        let mut p = vec![events::LE_SUBEVENT_EXT_ADV_REPORT, 1];
                        p.extend_from_slice(&0x0013u16.to_le_bytes()); // event_type
                        p.push(0x01); // random addr
                        p.extend_from_slice(&ble_peer.to_le_bytes());
                        p.push(0x01); // primary PHY 1M
                        p.push(0x00); // secondary PHY
                        p.push(0xFF); // sid
                        p.push(0x7F); // tx_power N/A
                        p.push((-48i8) as u8); // RSSI
                        p.extend_from_slice(&0u16.to_le_bytes()); // periodic interval
                        p.push(0x00); // direct addr type
                        p.extend_from_slice(&[0u8; 6]); // direct addr
                        p.push(adv.len() as u8);
                        p.extend_from_slice(&adv);
                        ctrl.send_event(HciEvent::new(events::LE_META, p)).unwrap();
                    } else {
                        break;
                    }
                }
                _ => {
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00]))
                        .unwrap();
                }
            }
        }
    });

    let mut ble_rx = host.take_ble_adv_receiver().await.unwrap();
    let got_addr = host.initialize(Some("GamePods-PC")).await.unwrap();
    assert_eq!(got_addr, local_addr);
    assert_eq!(host.buffer_size().acl_data_packet_length, 1021);

    let mode = host.start_ble_passive_scan().await.unwrap();
    assert_eq!(mode, BleScanMode::Extended);

    let report = tokio::time::timeout(Duration::from_secs(2), ble_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(report.extended);
    assert_eq!(report.addr, ble_peer);
    assert_eq!(report.rssi, -48);
    assert_eq!(report.manufacturer_data(), vec![(0x004C, vec![0x07, 0x19])]);

    host.stop_ble_passive_scan().await.unwrap();
    assert_eq!(host.ble_scan_mode(), BleScanMode::Stopped);
    ctrl_task.await.unwrap();
    host.shutdown().await;
}

#[tokio::test]
async fn l2cap_inbound_sdp_server_and_information_echo_signaling() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let l2cap = L2capManager::start(host.clone()).await.unwrap();
    let mut sdp_incoming = l2cap.register_server(psm::SDP, DEFAULT_L2CAP_MTU).await;
    let handle = 0x0048u16;

    let sdp_task = tokio::spawn(async move {
        let server = SdpServer::new();
        if let Some(ch) = sdp_incoming.recv().await {
            server.serve_channel(ch).await;
        }
    });

    // 1. Peer sends L2CAP InformationRequest(ExtendedFeatures=0x0002) and EchoRequest
    let info_req = SignalingCommand::new(
        sig_codes::INFORMATION_REQUEST,
        0x01,
        0x0002u16.to_le_bytes().to_vec(),
    );
    ctrl.send_acl(wrap_l2cap_acl(handle, CID_SIGNALING, &info_req.to_bytes()))
        .unwrap();
    let echo_req = SignalingCommand::new(sig_codes::ECHO_REQUEST, 0x02, vec![0xCA, 0xFE]);
    ctrl.send_acl(wrap_l2cap_acl(handle, CID_SIGNALING, &echo_req.to_bytes()))
        .unwrap();

    // 2. Peer opens inbound L2CAP channel to PSM 0x0001 (SDP) with Flush Timeout 0x02!
    let peer_cid = 0x0055u16;
    let mut conn_req = Vec::new();
    conn_req.extend_from_slice(&psm::SDP.to_le_bytes());
    conn_req.extend_from_slice(&peer_cid.to_le_bytes());
    ctrl.send_acl(wrap_l2cap_acl(
        handle,
        CID_SIGNALING,
        &SignalingCommand::new(sig_codes::CONNECTION_REQUEST, 0x03, conn_req).to_bytes(),
    ))
    .unwrap();

    let mut saw_info_rsp = false;
    let mut saw_echo_rsp = false;
    let mut saw_sdp_rsp = false;
    let mut host_cid = 0u16;

    while let Some(msg) = tokio::time::timeout(Duration::from_secs(2), ctrl.recv())
        .await
        .unwrap()
    {
        let MockHostTx::Acl(acl) = msg else { continue };
        let (cid, body) = unwrap_l2cap_acl(&acl);
        if cid == CID_SIGNALING {
            for sig in SignalingCommand::decode_all(&body).unwrap() {
                match sig.code {
                    sig_codes::INFORMATION_RESPONSE => {
                        assert_eq!(u16::from_le_bytes([sig.data[2], sig.data[3]]), 0x0000);
                        saw_info_rsp = true;
                    }
                    sig_codes::ECHO_RESPONSE => {
                        assert_eq!(sig.data, vec![0xCA, 0xFE]);
                        saw_echo_rsp = true;
                    }
                    sig_codes::CONNECTION_RESPONSE => {
                        host_cid = u16::from_le_bytes([sig.data[0], sig.data[1]]);
                        assert_eq!(
                            u16::from_le_bytes([sig.data[4], sig.data[5]]),
                            conn_result::SUCCESS
                        );
                        // Send peer ConfigRequest with FlushTimeout(0x02)
                        let opts = L2capConfigOption::encode_list(&[
                            L2capConfigOption::Mtu(672),
                            L2capConfigOption::FlushTimeout(0xFFFF),
                        ]);
                        let mut cfg = host_cid.to_le_bytes().to_vec();
                        cfg.extend_from_slice(&0u16.to_le_bytes());
                        cfg.extend_from_slice(&opts);
                        ctrl.send_acl(wrap_l2cap_acl(
                            handle,
                            CID_SIGNALING,
                            &SignalingCommand::new(sig_codes::CONFIGURATION_REQUEST, 0x04, cfg)
                                .to_bytes(),
                        ))
                        .unwrap();
                    }
                    sig_codes::CONFIGURATION_REQUEST => {
                        let mut rsp = host_cid.to_le_bytes().to_vec();
                        rsp.extend_from_slice(&0u16.to_le_bytes());
                        rsp.extend_from_slice(&cfg_result::SUCCESS.to_le_bytes());
                        ctrl.send_acl(wrap_l2cap_acl(
                            handle,
                            CID_SIGNALING,
                            &SignalingCommand::new(
                                sig_codes::CONFIGURATION_RESPONSE,
                                sig.identifier,
                                rsp,
                            )
                            .to_bytes(),
                        ))
                        .unwrap();
                    }
                    sig_codes::CONFIGURATION_RESPONSE => {
                        assert_eq!(
                            u16::from_le_bytes([sig.data[4], sig.data[5]]),
                            cfg_result::SUCCESS
                        );
                        // Now query A2DP Source (0x110A) over the live SDP channel!
                        let mut sp = DataElement::Sequence(vec![DataElement::Uuid16(
                            sdp::uuids::AUDIO_SOURCE,
                        )])
                        .encode();
                        sp.extend_from_slice(&5u16.to_be_bytes());
                        sp.push(0x00);
                        let mut sdp_req = vec![sdp::pdu_id::SERVICE_SEARCH_REQUEST, 0x00, 0x09];
                        sdp_req.extend_from_slice(&(sp.len() as u16).to_be_bytes());
                        sdp_req.extend_from_slice(&sp);
                        ctrl.send_acl(wrap_l2cap_acl(handle, host_cid, &sdp_req))
                            .unwrap();
                    }
                    _ => {}
                }
            }
        } else if cid == peer_cid {
            assert_eq!(body[0], sdp::pdu_id::SERVICE_SEARCH_RESPONSE);
            let h = u32::from_be_bytes([body[9], body[10], body[11], body[12]]);
            assert_eq!(h, HANDLE_A2DP_SOURCE);
            saw_sdp_rsp = true;
            break;
        }
    }

    assert!(saw_info_rsp);
    assert!(saw_echo_rsp);
    assert!(saw_sdp_rsp);

    sdp_task.abort();
    l2cap.shutdown().await;
    host.shutdown().await;
}

#[test]
fn keystore_multi_adapter_isolation_and_removal() {
    let path = temp_keys_path("multi_adapter");
    let ks = KeyStore::open(&path).unwrap();
    let adapter_a: BdAddr = "AA:00:00:00:00:01".parse().unwrap();
    let adapter_b: BdAddr = "BB:00:00:00:00:02".parse().unwrap();
    let peer: BdAddr = "11:22:33:44:55:66".parse().unwrap();
    let key_a = LinkKey::new([0x11; 16]);
    let key_b = LinkKey::new([0x22; 16]);

    ks.put(adapter_a, peer, key_a, 0x04, Some("AirPods A".into()))
        .unwrap();
    ks.put(adapter_b, peer, key_b, 0x07, Some("AirPods B".into()))
        .unwrap();

    assert_eq!(ks.get(adapter_a, peer).unwrap().key, key_a);
    assert_eq!(ks.get(adapter_b, peer).unwrap().key, key_b);
    assert_eq!(ks.list_peers(adapter_a).len(), 1);

    assert!(ks.remove(adapter_a, peer).unwrap());
    assert!(ks.get(adapter_a, peer).is_none());
    assert_eq!(ks.get(adapter_b, peer).unwrap().key, key_b);

    let reloaded = KeyStore::open(&path).unwrap();
    assert!(reloaded.get(adapter_a, peer).is_none());
    assert_eq!(reloaded.get(adapter_b, peer).unwrap().key, key_b);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

// ============================================================================
// 10. Phase 2: IMU Stream Manager (PSM 0x1001), Multi-Headset KeyStore, RfHealthSnapshot
// ============================================================================

#[tokio::test]
async fn imu_stream_off_by_default_and_q15_devmotion6_over_mock_l2cap_1001() {
    use airbridge_bt::imu::{ImuConfig, ImuStreamManager};
    use airbridge_protocol::aacp::{
        AacpFrame, BatteryChargeStatus, BatteryComponent, BatteryEntry, DevMotion6Sample,
        HeadGestureNotification, NativeHeadGesture,
    };
    use airbridge_protocol::motion::{EulerAngles, Quaternion};

    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let l2cap = L2capManager::start(host.clone()).await.unwrap();
    let handle = 0x004Au16;
    encrypt_mock_handle(&host, &mut ctrl, handle).await;

    let expected_quat = Quaternion::from_euler_deg(EulerAngles {
        yaw_deg: 15.0,
        pitch_deg: -8.0,
        roll_deg: 12.0,
    });
    let expected_sample = DevMotion6Sample::from_imu(
        expected_quat,
        [0.05, -0.10, 0.99],
        [4.5, -12.0, 3.25],
        7,
        42_000,
    );

    let mock_airpods = tokio::spawn(async move {
        let peer_cid = 0x00A0u16;
        let mut host_cid = 0u16;
        let mut saw_imu_start_50 = false;
        let mut saw_gesture_enable = false;
        let mut saw_imu_stop = false;

        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Acl(acl) = msg else { continue };
            let (cid, body) = unwrap_l2cap_acl(&acl);

            if cid == CID_SIGNALING {
                for sig in SignalingCommand::decode_all(&body).unwrap() {
                    match sig.code {
                        sig_codes::CONNECTION_REQUEST => {
                            let req_psm = u16::from_le_bytes([sig.data[0], sig.data[1]]);
                            assert_eq!(req_psm, psm::AACP);
                            host_cid = u16::from_le_bytes([sig.data[2], sig.data[3]]);

                            let mut rsp = Vec::new();
                            rsp.extend_from_slice(&peer_cid.to_le_bytes());
                            rsp.extend_from_slice(&host_cid.to_le_bytes());
                            rsp.extend_from_slice(&conn_result::SUCCESS.to_le_bytes());
                            rsp.extend_from_slice(&0u16.to_le_bytes());
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::CONNECTION_RESPONSE,
                                    sig.identifier,
                                    rsp,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();

                            let opts = L2capConfigOption::encode_list(&[
                                L2capConfigOption::Mtu(672),
                                L2capConfigOption::FlushTimeout(0xFFFF),
                            ]);
                            let mut cfg_req = host_cid.to_le_bytes().to_vec();
                            cfg_req.extend_from_slice(&0u16.to_le_bytes());
                            cfg_req.extend_from_slice(&opts);
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::CONFIGURATION_REQUEST,
                                    0x21,
                                    cfg_req,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();
                        }
                        sig_codes::CONFIGURATION_REQUEST => {
                            let mut rsp = host_cid.to_le_bytes().to_vec();
                            rsp.extend_from_slice(&0u16.to_le_bytes());
                            rsp.extend_from_slice(&cfg_result::SUCCESS.to_le_bytes());
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::CONFIGURATION_RESPONSE,
                                    sig.identifier,
                                    rsp,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();
                        }
                        _ => {}
                    }
                }
            } else if cid == peer_cid {
                match AacpFrame::decode(&body).unwrap() {
                    AacpFrame::ImuControl {
                        enabled: true,
                        rate_hz: 50,
                    } => {
                        saw_imu_start_50 = true;
                        // Stream two Q15 devmotion6 frames + one non-IMU BatteryInfo frame.
                        for seq in [7u16, 8u16] {
                            let mut s = expected_sample;
                            s.sequence = seq;
                            let pdu = AacpFrame::imu_sample(&s).encode();
                            ctrl.send_acl(wrap_l2cap_acl(handle, host_cid, &pdu))
                                .unwrap();
                        }
                        let bat = AacpFrame::BatteryInfo(vec![BatteryEntry {
                            component: BatteryComponent::Left,
                            level: 88,
                            status: BatteryChargeStatus::Discharging,
                        }])
                        .encode();
                        ctrl.send_acl(wrap_l2cap_acl(handle, host_cid, &bat))
                            .unwrap();
                    }
                    AacpFrame::HeadGestureControl { enabled: true } => {
                        saw_gesture_enable = true;
                        let g = AacpFrame::HeadGestureEvent(HeadGestureNotification {
                            gesture: NativeHeadGesture::Nod,
                            confidence: 95,
                            sequence: 1,
                        })
                        .encode();
                        ctrl.send_acl(wrap_l2cap_acl(handle, host_cid, &g)).unwrap();
                    }
                    AacpFrame::ImuControl {
                        enabled: false,
                        rate_hz: 0,
                    } => {
                        saw_imu_stop = true;
                        break;
                    }
                    _ => {}
                }
            }
        }
        (saw_imu_start_50, saw_gesture_enable, saw_imu_stop)
    });

    let imu = ImuStreamManager::connect(&l2cap, handle, ImuConfig::default())
        .await
        .unwrap();

    // 1. Strictly OFF by default (zero bandwidth, ignores unsolicited IMU data).
    assert!(!imu.is_enabled());
    assert!(!imu.is_native_gestures_enabled());
    let init_stats = imu.stats();
    assert_eq!(init_stats.imu_hz, 0.0);
    assert_eq!(init_stats.acl_bytes_per_sec, 0.0);
    assert!(init_stats.within_budget);

    let mut sample_rx = imu.subscribe_samples();
    let mut gesture_rx = imu.subscribe_native_gestures();
    let mut other_rx = imu.take_other_aacp_receiver().await.unwrap();

    // Unsolicited IMU packet while disabled must NOT be broadcast or counted.
    let stray = AacpFrame::imu_sample(&expected_sample);
    assert!(imu.ingest_aacp_frame(&stray, 36));
    assert!(sample_rx.try_recv().is_err());
    assert_eq!(imu.stats().total_samples, 0);

    // 2. Enable at 50 Hz + native H2 gestures -> receive decoded Q15 sample, Nod gesture, & non-IMU battery frame.
    imu.enable(50).await.unwrap();
    assert!(imu.is_enabled());
    imu.set_native_head_gestures(true).await.unwrap();
    assert!(imu.is_native_gestures_enabled());

    let s1 = tokio::time::timeout(Duration::from_secs(2), sample_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s1.sequence, 7);
    assert_eq!(s1.timestamp_us, 42_000);
    assert!(s1.quaternion.angular_distance_deg(expected_quat) < 0.1);
    assert!((s1.accel_g[2] - 0.99).abs() < 0.01);
    assert!((s1.gyro_dps[1] - (-12.0)).abs() < 0.1);

    let s2 = tokio::time::timeout(Duration::from_secs(2), sample_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s2.sequence, 8);

    let gesture = tokio::time::timeout(Duration::from_secs(2), gesture_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(gesture, NativeHeadGesture::Nod);

    let other = tokio::time::timeout(Duration::from_secs(2), other_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(other, AacpFrame::BatteryInfo(_)));

    let live_stats = imu.stats();
    assert!(live_stats.enabled);
    assert_eq!(live_stats.target_rate_hz, 50);
    assert_eq!(live_stats.total_samples, 2);
    assert_eq!(live_stats.total_gestures, 1);
    assert!(live_stats.imu_hz >= 2.0);
    assert!(live_stats.acl_bytes_per_sec > 0.0);
    assert!(live_stats.within_budget);

    // 3. Disable -> stops stream cleanly and zeroes live rate/bandwidth.
    imu.disable().await.unwrap();
    assert!(!imu.is_enabled());
    let off_stats = imu.stats();
    assert_eq!(off_stats.imu_hz, 0.0);
    assert_eq!(off_stats.acl_bytes_per_sec, 0.0);

    let (started, gest_en, stopped) = mock_airpods.await.unwrap();
    assert!(started);
    assert!(gest_en);
    assert!(stopped);

    imu.shutdown().await;
    l2cap.shutdown().await;
    host.shutdown().await;
}

#[test]
fn keystore_multi_headset_enumeration_and_protocol_conversion() {
    let path = temp_keys_path("multi_headset");
    let ks = KeyStore::open(&path).unwrap();
    let adapter_a: BdAddr = "AA:00:00:00:00:01".parse().unwrap();
    let adapter_b: BdAddr = "BB:00:00:00:00:02".parse().unwrap();
    let pro3: BdAddr = "11:22:33:44:55:01".parse().unwrap();
    let max: BdAddr = "11:22:33:44:55:02".parse().unwrap();

    ks.put(
        adapter_a,
        pro3,
        LinkKey::new([0x11; 16]),
        0x07,
        Some("Luke's AirPods Pro 3".into()),
    )
    .unwrap();
    ks.put(
        adapter_a,
        max,
        LinkKey::new([0x22; 16]),
        0x07,
        Some("Luke's AirPods Max".into()),
    )
    .unwrap();
    // Same Pro 3 also paired on adapter B with an older timestamp -> global list should deduplicate keeping newest.
    ks.put(
        adapter_b,
        pro3,
        LinkKey::new([0x33; 16]),
        0x07,
        Some("Old Pro 3".into()),
    )
    .unwrap();

    assert!(ks
        .update_headset_metadata(
            adapter_a,
            pro3,
            None,
            Some("AirPods Pro 3".into()),
            Some(0x2027),
        )
        .unwrap());
    assert!(ks
        .update_headset_metadata(
            adapter_a,
            max,
            None,
            Some("AirPods Max".into()),
            Some(0x200A),
        )
        .unwrap());

    assert!(ks
        .touch_last_used_at(adapter_b, pro3, 1_700_000_000)
        .unwrap());
    assert!(ks
        .touch_last_used_at(adapter_a, pro3, 1_700_000_100)
        .unwrap());
    assert!(ks
        .touch_last_used_at(adapter_a, max, 1_700_000_200)
        .unwrap());

    // Adapter A list: ordered most-recently-used first (Max, then Pro 3).
    let list_a = ks.list_known_headsets(Some(adapter_a));
    assert_eq!(list_a.len(), 2);
    assert_eq!(list_a[0].address, max);
    assert_eq!(list_a[0].model.as_deref(), Some("AirPods Max"));
    assert_eq!(list_a[0].product_id, Some(0x200A));
    assert_eq!(list_a[1].address, pro3);
    assert_eq!(list_a[1].model.as_deref(), Some("AirPods Pro 3"));
    assert_eq!(list_a[1].product_id, Some(0x2027));

    // Across all adapters: deduplicated by peer MAC, keeping adapter_a's fresher Pro 3 record.
    let all = ks.list_known_headsets(None);
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].address, max);
    assert_eq!(all[1].adapter, adapter_a);
    assert_eq!(all[1].name.as_deref(), Some("Luke's AirPods Pro 3"));

    // Verify reload persistence.
    let reloaded = KeyStore::open(&path).unwrap();
    let reloaded_list = reloaded.list_known_headsets(Some(adapter_a));
    assert_eq!(reloaded_list, list_a);

    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[tokio::test]
async fn link_monitor_rf_health_snapshot_matches_rf_signal_coach() {
    use airbridge_protocol::controllers::{RfSeverity, RfSignalCoach, RfTipCode};

    let mon = LinkMonitor::new();
    for _ in 0..20 {
        mon.record_latency_sample_ms(8.0);
    }
    let clean = mon.build_rf_health_snapshot(0x0041, Some(-50), Some(250), true, Some(74), false);
    assert!(!clean.congested);
    assert_eq!(clean.afh_active_channels, Some(74));
    assert_eq!(clean.afh_total_channels, 79);
    assert_eq!(clean.assessment.severity, RfSeverity::Good);
    assert_eq!(clean.assessment.recommended_buffer_delta_ms, 0);
    assert_eq!(
        RfSignalCoach::assess(&clean.to_rf_health_input()),
        clean.assessment
    );

    // Degraded RF link via live HciHost::read_rf_health (high p95, weak RSSI, <40/79 AFH, USB 3.x RFI).
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let handle = 0x004Cu16;
    for _ in 0..20 {
        host.link_monitor().record_latency_sample_ms(28.0);
    }

    let ctrl_task = tokio::spawn(async move {
        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::READ_RSSI => {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&handle.to_le_bytes());
                    ret.push((-75i8) as u8);
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                }
                opcodes::READ_LINK_QUALITY => {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&handle.to_le_bytes());
                    ret.push(140);
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                }
                opcodes::READ_AFH_CHANNEL_MAP => {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&handle.to_le_bytes());
                    ret.push(0x01); // AFH enabled
                                    // 4 bytes of 0xFF = 32 active channels out of 79 (< 40 -> congested!)
                    ret.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0]);
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                    break;
                }
                _ => {}
            }
        }
    });

    let degraded = host
        .link_monitor()
        .read_rf_health(&host, handle, true)
        .await
        .unwrap();
    assert!(degraded.congested);
    assert_eq!(degraded.rssi_dbm, Some(-75));
    assert_eq!(degraded.link_quality, Some(140));
    assert_eq!(degraded.afh_active_channels, Some(32));
    assert_eq!(degraded.afh_total_channels, 79);
    assert!(degraded.acl_p95_ms.unwrap() >= 27.9);
    assert_eq!(degraded.assessment.recommended_buffer_delta_ms, 10);
    let codes: Vec<_> = degraded.assessment.tips.iter().map(|t| t.code).collect();
    assert!(codes.contains(&RfTipCode::HighAclJitter));
    assert!(codes.contains(&RfTipCode::WeakRssi));
    assert!(codes.contains(&RfTipCode::CongestedAfhSpectrum));
    assert!(codes.contains(&RfTipCode::Usb3Interference));

    ctrl_task.await.unwrap();
    host.shutdown().await;
}

#[tokio::test]
async fn link_key_request_replies_with_stored_key_even_when_ssp_auto_just_works_is_disabled() {
    let ks_path = std::env::temp_dir().join(format!(
        "airbridge-bt-linkkey-reconnect-{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&ks_path);
    let ks = KeyStore::open(&ks_path).unwrap();
    let local_addr = BdAddr::new([0x04, 0x7F, 0x0E, 0x00, 0xB8, 0x6D]);
    let peer_addr = BdAddr::new([0x74, 0x77, 0x86, 0x5C, 0x2D, 0xFE]);
    let stored_key = LinkKey::new([0x11; 16]);
    ks.put(
        local_addr,
        peer_addr,
        stored_key,
        0x04,
        Some("AirPods Pro 3".into()),
    )
    .unwrap();

    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, Some(ks), Duration::from_secs(2));
    host.set_ssp_auto_just_works(false);

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let ctrl_task = tokio::spawn(async move {
        let mut replied_with_stored_key = false;
        let mut ready_rx = Some(ready_rx);
        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::READ_BD_ADDR => {
                    let mut p = vec![0x00];
                    p.extend_from_slice(&local_addr.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &p))
                        .unwrap();
                    if let Some(rx) = ready_rx.take() {
                        let _ = rx.await;
                    }
                    // Simulate peer authentication asking host for its stored link key.
                    ctrl.send_event(HciEvent::new(
                        events::LINK_KEY_REQUEST,
                        peer_addr.to_le_bytes().to_vec(),
                    ))
                    .unwrap();
                }
                opcodes::LINK_KEY_REQUEST_REPLY => {
                    assert_eq!(cmd.params.len(), 22);
                    assert_eq!(&cmd.params[0..6], &peer_addr.to_le_bytes());
                    assert_eq!(&cmd.params[6..22], stored_key.as_bytes());
                    replied_with_stored_key = true;
                    let mut p = vec![0x00];
                    p.extend_from_slice(&peer_addr.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &p))
                        .unwrap();
                    break;
                }
                opcodes::LINK_KEY_REQUEST_NEGATIVE_REPLY => {
                    panic!("unexpected Link_Key_Request_Negative_Reply when stored key exists");
                }
                _ => {
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00]))
                        .unwrap();
                }
            }
        }
        assert!(
            replied_with_stored_key,
            "stored link key must reply during reconnect"
        );
    });

    let got = host.read_bd_addr().await.unwrap();
    assert_eq!(got, local_addr);
    let _ = ready_tx.send(());
    tokio::time::timeout(Duration::from_secs(2), ctrl_task)
        .await
        .expect("controller must receive Link_Key_Request_Reply")
        .unwrap();
    host.shutdown().await;
    let _ = std::fs::remove_file(&ks_path);
}

#[tokio::test]
async fn hci_initialize_enables_secure_connections_and_min_key_size() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let local_addr: BdAddr = "D0:11:22:33:44:99".parse().unwrap();

    let ctrl_task = tokio::spawn(async move {
        let mut saw_sc_host = false;
        let mut saw_min_key_size = None;
        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::READ_LOCAL_SUPPORTED_FEATURES => {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&0xFFFF_FFFF_FFFF_FFFFu64.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                }
                opcodes::READ_BUFFER_SIZE => {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&1021u16.to_le_bytes());
                    ret.push(64);
                    ret.extend_from_slice(&8u16.to_le_bytes());
                    ret.extend_from_slice(&4u16.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                }
                opcodes::READ_BD_ADDR => {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&local_addr.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                }
                opcodes::WRITE_SECURE_CONNECTIONS_HOST_SUPPORT => {
                    assert_eq!(cmd.params, vec![0x01]);
                    saw_sc_host = true;
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00]))
                        .unwrap();
                }
                opcodes::SET_MIN_ENCRYPTION_KEY_SIZE => {
                    saw_min_key_size = cmd.params.first().copied();
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00]))
                        .unwrap();
                }
                opcodes::WRITE_SCAN_ENABLE => {
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00]))
                        .unwrap();
                    break;
                }
                _ => {
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00]))
                        .unwrap();
                }
            }
        }
        (saw_sc_host, saw_min_key_size)
    });

    host.initialize(Some("GamePods")).await.unwrap();
    let (saw_sc, min_key) = ctrl_task.await.unwrap();
    assert!(
        saw_sc,
        "HciHost::initialize must enable Secure Connections Host Support (0x0C7A)"
    );
    assert_eq!(
        min_key,
        Some(16),
        "HciHost::initialize must request 16-byte min encryption key size (0x0C84)"
    );
    host.shutdown().await;
}

#[tokio::test]
async fn hci_initialize_disables_secure_connections_on_barrot_while_keeping_min_key_size_and_role_discovery(
) {
    let (transport, mut ctrl) = MemoryTransport::pair_with_info(airbridge_bt::TransportInfo {
        name: "UGREEN BT6.0 Adapter".to_string(),
        vendor_id: Some(0x33FA),
        product_id: Some(0x0012),
        barrot_trim_quirk: true,
    });
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let local_addr: BdAddr = "04:7F:0E:00:B8:6D".parse().unwrap();

    let ctrl_task = tokio::spawn(async move {
        let mut saw_sc_val = None;
        let mut saw_min_key_size = None;
        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::READ_LOCAL_SUPPORTED_FEATURES => {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&0xFFFF_FFFF_FFFF_FFFFu64.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                }
                opcodes::READ_BUFFER_SIZE => {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&679u16.to_le_bytes());
                    ret.push(64);
                    ret.extend_from_slice(&9u16.to_le_bytes());
                    ret.extend_from_slice(&4u16.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                }
                opcodes::READ_BD_ADDR => {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&local_addr.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                }
                opcodes::WRITE_SECURE_CONNECTIONS_HOST_SUPPORT => {
                    saw_sc_val = cmd.params.first().copied();
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00]))
                        .unwrap();
                }
                opcodes::SET_MIN_ENCRYPTION_KEY_SIZE => {
                    saw_min_key_size = cmd.params.first().copied();
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00]))
                        .unwrap();
                }
                opcodes::ROLE_DISCOVERY => {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&0x0081u16.to_le_bytes());
                    ret.push(0x00); // Central
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                    break;
                }
                _ => {
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00]))
                        .unwrap();
                }
            }
        }
        (saw_sc_val, saw_min_key_size)
    });

    host.initialize(Some("GamePods")).await.unwrap();
    let role = host.role_discovery(0x0081).await.unwrap();
    let (sc_val, min_key) = ctrl_task.await.unwrap();
    assert_eq!(
        sc_val,
        Some(0x00),
        "Barrot ROM controller must disable Secure Connections host support"
    );
    assert_eq!(
        min_key,
        Some(16),
        "Barrot ROM controller must still enforce 16-byte min encryption key size"
    );
    assert_eq!(role, 0x00);
    host.shutdown().await;
}

#[tokio::test]
async fn hci_enforces_encryption_key_size_rejects_disabled_and_tears_down_mid_session_disable() {
    // 1. KNOB defense: reject key_size == 7 (< 16) and disconnect handle.
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let handle = 0x0044u16;

    let knob_ctrl = tokio::spawn(async move {
        let mut saw_disconnect = false;
        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::SET_CONNECTION_ENCRYPTION => {
                    ctrl.send_event(ev_command_status(cmd.opcode, 0x00))
                        .unwrap();
                    let mut enc = vec![0x00];
                    enc.extend_from_slice(&handle.to_le_bytes());
                    enc.push(0x01);
                    ctrl.send_event(HciEvent::new(events::ENCRYPTION_CHANGE, enc))
                        .unwrap();
                }
                opcodes::READ_ENCRYPTION_KEY_SIZE => {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&handle.to_le_bytes());
                    ret.push(7); // Downgraded 56-bit key!
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                }
                opcodes::DISCONNECT => {
                    saw_disconnect = true;
                    ctrl.send_event(ev_command_status(cmd.opcode, 0x00))
                        .unwrap();
                    break;
                }
                _ => {}
            }
        }
        saw_disconnect
    });

    let err = host
        .set_connection_encryption(handle, true, Duration::from_secs(2))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("below required minimum"));
    assert!(
        knob_ctrl.await.unwrap(),
        "KNOB key-size violation must disconnect the ACL handle"
    );
    host.shutdown().await;

    // 2. Reject EncryptionChange { status: 0, enabled: 0 } when enabling encryption.
    let (transport2, mut ctrl2) = MemoryTransport::pair();
    let host2 = HciHost::with_timeout(transport2, None, Duration::from_secs(2));
    let disabled_ctrl = tokio::spawn(async move {
        let mut saw_disconnect = false;
        while let Some(msg) = ctrl2.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::SET_CONNECTION_ENCRYPTION => {
                    ctrl2
                        .send_event(ev_command_status(cmd.opcode, 0x00))
                        .unwrap();
                    let mut enc = vec![0x00];
                    enc.extend_from_slice(&handle.to_le_bytes());
                    enc.push(0x00); // Disabled!
                    ctrl2
                        .send_event(HciEvent::new(events::ENCRYPTION_CHANGE, enc))
                        .unwrap();
                }
                opcodes::DISCONNECT => {
                    saw_disconnect = true;
                    ctrl2
                        .send_event(ev_command_status(cmd.opcode, 0x00))
                        .unwrap();
                    break;
                }
                _ => {}
            }
        }
        saw_disconnect
    });
    let err2 = host2
        .set_connection_encryption(handle, true, Duration::from_secs(2))
        .await
        .unwrap_err();
    assert!(err2.to_string().contains("disabled"));
    assert!(disabled_ctrl.await.unwrap());
    host2.shutdown().await;

    // 3. Mid-session EncryptionChange(enabled = 0) on an encrypted handle triggers automatic HCI_Disconnect,
    //    and Debug Combination Key (key_type = 0x03) is never persisted to KeyStore.
    let ks_path = temp_keys_path("mid_session_enc");
    let ks = KeyStore::open(&ks_path).unwrap();
    let (transport3, mut ctrl3) = MemoryTransport::pair();
    let host3 = HciHost::with_timeout(transport3, Some(ks.clone()), Duration::from_secs(2));
    let peer: BdAddr = "AA:BB:CC:11:22:33".parse().unwrap();
    // Authorize SSP for `peer` so the test exercises the 0x03 Debug Combination Key check itself
    // rather than passing via the fail-closed unauthorized-peer guard.
    host3.set_ssp_pairing_target(Some(peer));

    let mid_ctrl = tokio::spawn(async move {
        // Send a Debug Combination Key (0x03) — must be ignored.
        let mut lkn = peer.to_le_bytes().to_vec();
        lkn.extend_from_slice(&[0x55u8; 16]);
        lkn.push(0x03);
        ctrl3
            .send_event(HciEvent::new(events::LINK_KEY_NOTIFICATION, lkn))
            .unwrap();

        // Mark handle encrypted, then disable encryption mid-session.
        let mut enc_on = vec![0x00];
        enc_on.extend_from_slice(&handle.to_le_bytes());
        enc_on.push(0x02); // AES-CCM
        ctrl3
            .send_event(HciEvent::new(events::ENCRYPTION_CHANGE, enc_on))
            .unwrap();

        let mut enc_off = vec![0x00];
        enc_off.extend_from_slice(&handle.to_le_bytes());
        enc_off.push(0x00);
        ctrl3
            .send_event(HciEvent::new(events::ENCRYPTION_CHANGE, enc_off))
            .unwrap();

        let mut disconnected_reason = None;
        while let Some(msg) = ctrl3.recv().await {
            if let MockHostTx::Command(cmd) = msg {
                if cmd.opcode == opcodes::DISCONNECT {
                    disconnected_reason = cmd.params.get(2).copied();
                    ctrl3
                        .send_event(ev_command_status(cmd.opcode, 0x00))
                        .unwrap();
                    break;
                }
            }
        }
        disconnected_reason
    });

    let reason = tokio::time::timeout(Duration::from_secs(2), mid_ctrl)
        .await
        .expect("mid-session EncryptionChange(enabled=0) must trigger HCI_Disconnect")
        .unwrap();
    assert_eq!(reason, Some(0x05));
    assert!(
        ks.get(BdAddr::ZERO, peer).is_none(),
        "Debug Combination Key 0x03 must never be persisted"
    );
    host3.shutdown().await;
    let _ = std::fs::remove_file(&ks_path);
}

#[test]
fn keystore_remove_peer_purges_forgotten_device_across_adapters() {
    let ks_path = temp_keys_path("remove_peer");
    let ks = KeyStore::open(&ks_path).unwrap();
    let local1: BdAddr = "11:22:33:44:55:01".parse().unwrap();
    let local2: BdAddr = "11:22:33:44:55:02".parse().unwrap();
    let peer: BdAddr = "AA:BB:CC:DD:EE:FF".parse().unwrap();
    let other: BdAddr = "AA:BB:CC:DD:EE:01".parse().unwrap();
    let key = LinkKey([0x42u8; 16]);

    ks.put(local1, peer, key, 0x04, Some("AirPods Pro 3".into()))
        .unwrap();
    ks.put(local2, peer, key, 0x07, Some("AirPods Pro 3".into()))
        .unwrap();
    ks.put(local1, other, key, 0x04, Some("AirPods Max".into()))
        .unwrap();

    let removed = ks.remove_peer(peer).unwrap();
    assert_eq!(removed, 2);
    let reloaded = KeyStore::open(&ks_path).unwrap();
    assert!(reloaded.get(local1, peer).is_none());
    assert!(reloaded.get(local2, peer).is_none());
    assert!(reloaded.get(local1, other).is_some());
    let _ = std::fs::remove_file(&ks_path);
}

// ============================================================================
// 11. Code-review regression tests (bt-protocol-001..013)
// ============================================================================

#[test]
fn bd_addr_and_link_key_reject_non_ascii_without_panicking() {
    // 12-byte non-ASCII UTF-8 string (3 four-byte emoji) must return Err, never panic.
    let non_ascii_addr = "\u{1F600}\u{1F600}\u{1F600}";
    assert_eq!(non_ascii_addr.len(), 12);
    assert!(non_ascii_addr.parse::<BdAddr>().is_err());

    // 32-byte non-ASCII UTF-8 string (8 four-byte emoji) must return Err, never panic.
    let non_ascii_key = "\u{1F600}".repeat(8);
    assert_eq!(non_ascii_key.len(), 32);
    assert!(LinkKey::from_hex(&non_ascii_key).is_err());

    // Valid compact ASCII forms still parse cleanly.
    let parsed: BdAddr = "AABBCCDDEEFF".parse().unwrap();
    assert_eq!(parsed, BdAddr::new([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]));
    let key = LinkKey::from_hex("00112233445566778899AABBCCDDEEFF").unwrap();
    assert_eq!(key.as_bytes()[0], 0x00);
    assert_eq!(key.as_bytes()[15], 0xFF);
}

#[test]
fn sdp_decode_rejects_deep_nesting_and_length_overflow() {
    // Nest MAX_SDP_DEPTH + 2 empty sequences (exceeding recursion limit).
    let depth = MAX_SDP_DEPTH + 2;
    let mut nested = vec![0x35u8, 0x00];
    for _ in 0..depth {
        let mut outer = Vec::with_capacity(2 + nested.len());
        outer.push(0x35);
        outer.push(nested.len() as u8);
        outer.extend_from_slice(&nested);
        nested = outer;
    }
    assert!(DataElement::decode(&nested).is_err());

    // SdpServer must convert deeply nested ServiceSearchRequest into ErrorResponse cleanly.
    let server = SdpServer::new();
    let mut pdu = vec![sdp::pdu_id::SERVICE_SEARCH_REQUEST, 0x00, 0x07];
    pdu.extend_from_slice(&(nested.len() as u16).to_be_bytes());
    pdu.extend_from_slice(&nested);
    let rsp = server.handle_pdu(&pdu);
    assert_eq!(rsp[0], sdp::pdu_id::ERROR_RESPONSE);

    // 4-byte length = 0xFFFF_FFFC must fail cleanly via checked_add (no wrap on 32-bit).
    let overflow_elem = [0x37u8, 0xFF, 0xFF, 0xFF, 0xFC];
    assert!(DataElement::decode(&overflow_elem).is_err());
}

#[test]
fn acl_reassembler_resets_on_oversize_packet_and_recovers() {
    let mut reasm = AclReassembler::new();
    // Bogus header claiming 65535-byte payload (> MAX_ACL_REASSEMBLY_BYTES) must reset immediately.
    let garbage = [0x41, 0x20, 0xFF, 0xFF, 0xDE, 0xAD];
    assert!(reasm.push_transfer(&garbage).is_empty());

    // Subsequent clean ACL packet decodes without corruption.
    let valid = HciAclPacket::new(
        0x0041,
        PacketBoundaryFlag::FirstNonFlushable,
        vec![1, 2, 3, 4],
    );
    let out = reasm.push_transfer(&valid.to_bytes().unwrap());
    assert_eq!(out, vec![valid]);
}

#[test]
fn parse_hci_event_decodes_multi_response_inquiry_column_arrays() {
    let addr1: BdAddr = "11:22:33:44:55:66".parse().unwrap();
    let addr2: BdAddr = "AA:BB:CC:DD:EE:FF".parse().unwrap();

    // §7.7.2 INQUIRY_RESULT (2 responses, parallel column arrays = 1 + 28 bytes).
    let mut p = vec![2u8];
    p.extend_from_slice(&addr1.to_le_bytes());
    p.extend_from_slice(&addr2.to_le_bytes());
    p.extend_from_slice(&[0x01, 0x02]); // Page_Scan_Repetition_Mode[0..2]
    p.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // Reserved (2 bytes * 2)
    p.extend_from_slice(&[0x18, 0x04, 0x24]); // CoD[0] = 0x240418
    p.extend_from_slice(&[0x04, 0x04, 0x20]); // CoD[1] = 0x200404
    p.extend_from_slice(&0x1122u16.to_le_bytes()); // Clock_Offset[0]
    p.extend_from_slice(&0x3344u16.to_le_bytes()); // Clock_Offset[1]

    let parsed = parse_hci_event(&HciEvent::new(events::INQUIRY_RESULT, p));
    let ParsedHciEvent::InquiryDevices(devs) = parsed else {
        panic!("expected InquiryDevices, got {parsed:?}");
    };
    assert_eq!(devs.len(), 2);
    assert_eq!(devs[0].addr, addr1);
    assert_eq!(devs[0].page_scan_rep_mode, 0x01);
    assert_eq!(devs[0].class_of_device, 0x24_04_18);
    assert_eq!(devs[0].clock_offset, 0x1122);
    assert_eq!(devs[0].rssi, None);
    assert_eq!(devs[1].addr, addr2);
    assert_eq!(devs[1].page_scan_rep_mode, 0x02);
    assert_eq!(devs[1].class_of_device, 0x20_04_04);
    assert_eq!(devs[1].clock_offset, 0x3344);
    assert_eq!(devs[1].rssi, None);

    // §7.7.33 INQUIRY_RESULT_WITH_RSSI (2 responses, parallel column arrays = 1 + 28 bytes).
    let mut pr = vec![2u8];
    pr.extend_from_slice(&addr1.to_le_bytes());
    pr.extend_from_slice(&addr2.to_le_bytes());
    pr.extend_from_slice(&[0x01, 0x02]); // Page_Scan_Repetition_Mode[0..2]
    pr.extend_from_slice(&[0x00, 0x00]); // Reserved (1 byte * 2)
    pr.extend_from_slice(&[0x18, 0x04, 0x24]); // CoD[0]
    pr.extend_from_slice(&[0x04, 0x04, 0x20]); // CoD[1]
    pr.extend_from_slice(&0x5566u16.to_le_bytes()); // Clock_Offset[0]
    pr.extend_from_slice(&0x7788u16.to_le_bytes()); // Clock_Offset[1]
    pr.extend_from_slice(&[(-45i8) as u8, (-72i8) as u8]); // RSSI[0..2]

    let parsed_rssi = parse_hci_event(&HciEvent::new(events::INQUIRY_RESULT_WITH_RSSI, pr));
    let ParsedHciEvent::InquiryDevices(devs_rssi) = parsed_rssi else {
        panic!("expected InquiryDevices, got {parsed_rssi:?}");
    };
    assert_eq!(devs_rssi.len(), 2);
    assert_eq!(devs_rssi[0].addr, addr1);
    assert_eq!(devs_rssi[0].rssi, Some(-45));
    assert_eq!(devs_rssi[0].clock_offset, 0x5566);
    assert_eq!(devs_rssi[1].addr, addr2);
    assert_eq!(devs_rssi[1].rssi, Some(-72));
    assert_eq!(devs_rssi[1].class_of_device, 0x20_04_04);
    assert_eq!(devs_rssi[1].clock_offset, 0x7788);
}

#[test]
fn keystore_preserves_memory_consistency_and_cleans_temp_file_on_persist_error() {
    let path = temp_keys_path("persist_rollback");
    let ks = KeyStore::open(&path).unwrap();
    let local: BdAddr = "AA:00:00:00:00:10".parse().unwrap();
    let peer: BdAddr = "11:22:33:44:55:99".parse().unwrap();
    let key = LinkKey::new([0x5A; 16]);

    ks.put(local, peer, key, 0x04, Some("AirPods".into()))
        .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Replace target file with a directory so fs::rename fails atomically.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();

    assert!(ks.remove(local, peer).is_err());
    // In-memory state must remain consistent (unmutated) after failed persistence.
    assert_eq!(ks.get(local, peer).expect("record preserved").key, key);

    // No temp files may be left behind on error.
    let parent = path.parent().unwrap();
    let leftover_tmp: Vec<_> = std::fs::read_dir(parent)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp."))
        .collect();
    assert!(
        leftover_tmp.is_empty(),
        "leftover temp files: {leftover_tmp:?}"
    );

    let _ = std::fs::remove_dir_all(parent);
}

#[tokio::test]
async fn hci_and_l2cap_rx_dispatchers_do_not_deadlock_on_full_queues() {
    // 1. HCI dispatcher: flood >512 ACL packets without draining acl_rx; HCI commands must still complete.
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(1));
    let local_addr: BdAddr = "D1:22:33:44:55:66".parse().unwrap();

    for _ in 0..600 {
        ctrl.send_acl(HciAclPacket::new(
            0x0041,
            PacketBoundaryFlag::FirstNonFlushable,
            vec![0, 0, 0x40, 0x00],
        ))
        .unwrap();
    }

    let ctrl_task = tokio::spawn(async move {
        while let Some(msg) = ctrl.recv().await {
            if let MockHostTx::Command(cmd) = msg {
                if cmd.opcode == opcodes::READ_BD_ADDR {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&local_addr.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                    break;
                }
            }
        }
    });

    assert_eq!(host.read_bd_addr().await.unwrap(), local_addr);
    ctrl_task.await.unwrap();
    host.shutdown().await;

    // 2. L2CAP dispatcher: flood >256 data PDUs on an unread channel; CID_SIGNALING Echo must still reply.
    let (transport2, mut ctrl2) = MemoryTransport::pair();
    let host2 = HciHost::with_timeout(transport2, None, Duration::from_secs(1));
    let l2cap = L2capManager::start(host2.clone()).await.unwrap();
    let mut server_rx = l2cap.register_server(psm::SDP, DEFAULT_L2CAP_MTU).await;
    let handle = 0x0042u16;
    let peer_cid = 0x0060u16;

    // Open inbound channel on PSM SDP.
    let mut conn_req = psm::SDP.to_le_bytes().to_vec();
    conn_req.extend_from_slice(&peer_cid.to_le_bytes());
    ctrl2
        .send_acl(wrap_l2cap_acl(
            handle,
            CID_SIGNALING,
            &SignalingCommand::new(sig_codes::CONNECTION_REQUEST, 0x01, conn_req).to_bytes(),
        ))
        .unwrap();

    let mut host_cid = 0u16;
    let mut cfg_done = false;
    while !cfg_done {
        let MockHostTx::Acl(acl) = tokio::time::timeout(Duration::from_secs(1), ctrl2.recv())
            .await
            .unwrap()
            .unwrap()
        else {
            continue;
        };
        let (_, body) = unwrap_l2cap_acl(&acl);
        for sig in SignalingCommand::decode_all(&body).unwrap() {
            match sig.code {
                sig_codes::CONNECTION_RESPONSE => {
                    host_cid = u16::from_le_bytes([sig.data[0], sig.data[1]]);
                    let mut cfg = host_cid.to_le_bytes().to_vec();
                    cfg.extend_from_slice(&0u16.to_le_bytes());
                    ctrl2
                        .send_acl(wrap_l2cap_acl(
                            handle,
                            CID_SIGNALING,
                            &SignalingCommand::new(sig_codes::CONFIGURATION_REQUEST, 0x02, cfg)
                                .to_bytes(),
                        ))
                        .unwrap();
                }
                sig_codes::CONFIGURATION_REQUEST => {
                    let mut rsp = host_cid.to_le_bytes().to_vec();
                    rsp.extend_from_slice(&0u16.to_le_bytes());
                    rsp.extend_from_slice(&cfg_result::SUCCESS.to_le_bytes());
                    ctrl2
                        .send_acl(wrap_l2cap_acl(
                            handle,
                            CID_SIGNALING,
                            &SignalingCommand::new(
                                sig_codes::CONFIGURATION_RESPONSE,
                                sig.identifier,
                                rsp,
                            )
                            .to_bytes(),
                        ))
                        .unwrap();
                }
                sig_codes::CONFIGURATION_RESPONSE => {
                    cfg_done = true;
                }
                _ => {}
            }
        }
    }

    // Hold channel open without calling recv(), then flood >300 PDUs + an EchoRequest.
    let _unread_ch = tokio::time::timeout(Duration::from_secs(1), server_rx.recv())
        .await
        .unwrap()
        .unwrap();
    for _ in 0..320 {
        ctrl2
            .send_acl(wrap_l2cap_acl(handle, host_cid, &[0xAB, 0xCD]))
            .unwrap();
    }
    ctrl2
        .send_acl(wrap_l2cap_acl(
            handle,
            CID_SIGNALING,
            &SignalingCommand::new(sig_codes::ECHO_REQUEST, 0x77, vec![0x42, 0x43]).to_bytes(),
        ))
        .unwrap();

    let mut saw_echo = false;
    let deadline = tokio::time::timeout(Duration::from_secs(1), async {
        while let Some(msg) = ctrl2.recv().await {
            let MockHostTx::Acl(acl) = msg else { continue };
            let (cid, body) = unwrap_l2cap_acl(&acl);
            if cid == CID_SIGNALING {
                for sig in SignalingCommand::decode_all(&body).unwrap() {
                    if sig.code == sig_codes::ECHO_RESPONSE && sig.identifier == 0x77 {
                        assert_eq!(sig.data, vec![0x42, 0x43]);
                        saw_echo = true;
                        return;
                    }
                }
            }
        }
    })
    .await;
    assert!(
        deadline.is_ok() && saw_echo,
        "L2CAP signaling must remain responsive when a channel RX queue is full"
    );

    l2cap.shutdown().await;
    host2.shutdown().await;
}

#[tokio::test]
async fn l2cap_cleans_up_channels_on_acl_disconnect_and_config_reject() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(1));
    let l2cap = L2capManager::start(host.clone()).await.unwrap();
    let handle = 0x0051u16;
    encrypt_mock_handle(&host, &mut ctrl, handle).await;

    // 1. Open channel, buffer a partial ACL start packet, then disconnect ACL -> ch.recv() returns None.
    let peer_task = tokio::spawn(async move {
        let peer_cid = 0x0071u16;
        let mut host_cid = 0u16;
        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Acl(acl) = msg else { continue };
            let (cid, body) = unwrap_l2cap_acl(&acl);
            if cid != CID_SIGNALING {
                continue;
            }
            for sig in SignalingCommand::decode_all(&body).unwrap() {
                match sig.code {
                    sig_codes::CONNECTION_REQUEST => {
                        host_cid = u16::from_le_bytes([sig.data[2], sig.data[3]]);
                        let mut rsp = peer_cid.to_le_bytes().to_vec();
                        rsp.extend_from_slice(&host_cid.to_le_bytes());
                        rsp.extend_from_slice(&conn_result::SUCCESS.to_le_bytes());
                        rsp.extend_from_slice(&0u16.to_le_bytes());
                        ctrl.send_acl(wrap_l2cap_acl(
                            handle,
                            CID_SIGNALING,
                            &SignalingCommand::new(
                                sig_codes::CONNECTION_RESPONSE,
                                sig.identifier,
                                rsp,
                            )
                            .to_bytes(),
                        ))
                        .unwrap();

                        let mut cfg_req = host_cid.to_le_bytes().to_vec();
                        cfg_req.extend_from_slice(&0u16.to_le_bytes());
                        ctrl.send_acl(wrap_l2cap_acl(
                            handle,
                            CID_SIGNALING,
                            &SignalingCommand::new(sig_codes::CONFIGURATION_REQUEST, 0x09, cfg_req)
                                .to_bytes(),
                        ))
                        .unwrap();
                    }
                    sig_codes::CONFIGURATION_REQUEST => {
                        let mut rsp = host_cid.to_le_bytes().to_vec();
                        rsp.extend_from_slice(&0u16.to_le_bytes());
                        rsp.extend_from_slice(&cfg_result::SUCCESS.to_le_bytes());
                        ctrl.send_acl(wrap_l2cap_acl(
                            handle,
                            CID_SIGNALING,
                            &SignalingCommand::new(
                                sig_codes::CONFIGURATION_RESPONSE,
                                sig.identifier,
                                rsp,
                            )
                            .to_bytes(),
                        ))
                        .unwrap();
                    }
                    sig_codes::CONFIGURATION_RESPONSE => {
                        return ctrl;
                    }
                    _ => {}
                }
            }
        }
        ctrl
    });

    let ch = l2cap
        .open_channel(handle, psm::AACP, DEFAULT_L2CAP_MTU)
        .await
        .unwrap();
    let ctrl = peer_task.await.unwrap();

    // Inject an incomplete L2CAP start fragment (claims 20 bytes, sends 2) then DisconnectionComplete.
    let mut partial = 20u16.to_le_bytes().to_vec();
    partial.extend_from_slice(&ch.local_cid().to_le_bytes());
    partial.extend_from_slice(&[0x11, 0x22]);
    ctrl.send_acl(HciAclPacket::new(
        handle,
        PacketBoundaryFlag::FirstNonFlushable,
        partial,
    ))
    .unwrap();

    let mut dc = vec![0x00];
    dc.extend_from_slice(&handle.to_le_bytes());
    dc.push(0x13);
    ctrl.send_event(HciEvent::new(events::DISCONNECTION_COMPLETE, dc))
        .unwrap();

    let closed = tokio::time::timeout(Duration::from_secs(1), ch.recv())
        .await
        .expect("channel.recv() must wake on ACL DisconnectionComplete");
    assert!(closed.is_none());

    l2cap.shutdown().await;
    host.shutdown().await;

    // 2. Rejected ConfigurationResponse removes channel and fails open_channel immediately.
    let (transport2, mut ctrl2) = MemoryTransport::pair();
    let host2 = HciHost::with_timeout(transport2, None, Duration::from_secs(1));
    let l2cap2 = L2capManager::start(host2.clone()).await.unwrap();
    encrypt_mock_handle(&host2, &mut ctrl2, handle).await;
    let reject_task = tokio::spawn(async move {
        let peer_cid = 0x0081u16;
        let mut host_cid = 0u16;
        while let Some(msg) = ctrl2.recv().await {
            let MockHostTx::Acl(acl) = msg else { continue };
            let (cid, body) = unwrap_l2cap_acl(&acl);
            if cid != CID_SIGNALING {
                continue;
            }
            for sig in SignalingCommand::decode_all(&body).unwrap() {
                match sig.code {
                    sig_codes::CONNECTION_REQUEST => {
                        host_cid = u16::from_le_bytes([sig.data[2], sig.data[3]]);
                        let mut rsp = peer_cid.to_le_bytes().to_vec();
                        rsp.extend_from_slice(&host_cid.to_le_bytes());
                        rsp.extend_from_slice(&conn_result::SUCCESS.to_le_bytes());
                        rsp.extend_from_slice(&0u16.to_le_bytes());
                        ctrl2
                            .send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::CONNECTION_RESPONSE,
                                    sig.identifier,
                                    rsp,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();
                    }
                    sig_codes::CONFIGURATION_REQUEST => {
                        let mut rsp = host_cid.to_le_bytes().to_vec();
                        rsp.extend_from_slice(&0u16.to_le_bytes());
                        rsp.extend_from_slice(&cfg_result::UNACCEPTABLE_PARAMETERS.to_le_bytes());
                        ctrl2
                            .send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::CONFIGURATION_RESPONSE,
                                    sig.identifier,
                                    rsp,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();
                        return;
                    }
                    _ => {}
                }
            }
        }
    });

    let err = l2cap2
        .open_channel(handle, psm::AVDTP, DEFAULT_L2CAP_MTU)
        .await
        .err()
        .expect("rejected ConfigResponse must return Err");
    assert!(matches!(err, BtError::L2cap(_)));
    reject_task.await.unwrap();

    l2cap2.shutdown().await;
    host2.shutdown().await;
}

#[tokio::test]
async fn hci_verifies_peer_initiated_encryption_key_size_and_connection_complete_encryption() {
    let peer: BdAddr = "11:22:33:AA:BB:CC".parse().unwrap();

    // A. ConnectionComplete { encryption_enabled: true } with downgraded key_size (7) triggers disconnect 0x05.
    let (t1, mut c1) = MemoryTransport::pair();
    let h1 = HciHost::with_timeout(t1, None, Duration::from_secs(1));
    let task1 = tokio::spawn(async move {
        let handle = 0x0061u16;
        let mut cc = vec![0x00];
        cc.extend_from_slice(&handle.to_le_bytes());
        cc.extend_from_slice(&peer.to_le_bytes());
        cc.push(0x01);
        cc.push(0x01); // encryption_enabled = true
        c1.send_event(HciEvent::new(events::CONNECTION_COMPLETE, cc))
            .unwrap();

        let mut disconnected_reason = None;
        while let Some(msg) = c1.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::READ_ENCRYPTION_KEY_SIZE => {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&handle.to_le_bytes());
                    ret.push(7); // Weak 56-bit key
                    c1.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                }
                opcodes::DISCONNECT => {
                    disconnected_reason = cmd.params.get(2).copied();
                    c1.send_event(ev_command_status(cmd.opcode, 0x00)).unwrap();
                    break;
                }
                _ => {}
            }
        }
        disconnected_reason
    });
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), task1)
            .await
            .unwrap()
            .unwrap(),
        Some(0x05)
    );
    h1.shutdown().await;

    // B. ConnectionComplete { encryption_enabled: true } with strong key (16) then EncryptionChange(0) triggers disconnect 0x05.
    let (t2, mut c2) = MemoryTransport::pair();
    let h2 = HciHost::with_timeout(t2, None, Duration::from_secs(1));
    let task2 = tokio::spawn(async move {
        let handle = 0x0062u16;
        let mut cc = vec![0x00];
        cc.extend_from_slice(&handle.to_le_bytes());
        cc.extend_from_slice(&peer.to_le_bytes());
        cc.push(0x01);
        cc.push(0x01); // encryption_enabled = true
        c2.send_event(HciEvent::new(events::CONNECTION_COMPLETE, cc))
            .unwrap();

        let mut disconnected_reason = None;
        while let Some(msg) = c2.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::READ_ENCRYPTION_KEY_SIZE => {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&handle.to_le_bytes());
                    ret.push(16); // Valid 128-bit key
                    c2.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();

                    // Now disable encryption mid-session -> must disconnect!
                    let mut enc_off = vec![0x00];
                    enc_off.extend_from_slice(&handle.to_le_bytes());
                    enc_off.push(0x00);
                    c2.send_event(HciEvent::new(events::ENCRYPTION_CHANGE, enc_off))
                        .unwrap();
                }
                opcodes::DISCONNECT => {
                    disconnected_reason = cmd.params.get(2).copied();
                    c2.send_event(ev_command_status(cmd.opcode, 0x00)).unwrap();
                    break;
                }
                _ => {}
            }
        }
        disconnected_reason
    });
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), task2)
            .await
            .unwrap()
            .unwrap(),
        Some(0x05)
    );
    h2.shutdown().await;

    // C. Peer-initiated EncryptionChange(enabled = 1) with downgraded key_size (7) triggers disconnect 0x05.
    let (t3, mut c3) = MemoryTransport::pair();
    let h3 = HciHost::with_timeout(t3, None, Duration::from_secs(1));
    let task3 = tokio::spawn(async move {
        let handle = 0x0063u16;
        let mut enc_on = vec![0x00];
        enc_on.extend_from_slice(&handle.to_le_bytes());
        enc_on.push(0x01);
        c3.send_event(HciEvent::new(events::ENCRYPTION_CHANGE, enc_on))
            .unwrap();

        let mut disconnected_reason = None;
        while let Some(msg) = c3.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::READ_ENCRYPTION_KEY_SIZE => {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&handle.to_le_bytes());
                    ret.push(7);
                    c3.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                }
                opcodes::DISCONNECT => {
                    disconnected_reason = cmd.params.get(2).copied();
                    c3.send_event(ev_command_status(cmd.opcode, 0x00)).unwrap();
                    break;
                }
                _ => {}
            }
        }
        disconnected_reason
    });
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), task3)
            .await
            .unwrap()
            .unwrap(),
        Some(0x05)
    );
    h3.shutdown().await;
}

#[tokio::test]
async fn hci_restores_classic_state_when_incoming_accept_or_connection_complete_fails() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(1));
    host.set_incoming_adoption_policy(IncomingAdoptionPolicy::AcceptAll);
    let mut ev_rx = host.subscribe_events();
    let peer1: BdAddr = "22:11:33:44:55:66".parse().unwrap();
    let peer2: BdAddr = "22:11:33:44:55:77".parse().unwrap();

    let (accept1_failed_tx, accept1_failed_rx) = tokio::sync::oneshot::channel::<()>();
    let (phase2_tx, phase2_rx) = tokio::sync::oneshot::channel::<()>();

    let ctrl_task = tokio::spawn(async move {
        let mut accept1_failed_tx = Some(accept1_failed_tx);
        let mut phase2_rx = Some(phase2_rx);
        // 1. Incoming ConnectionRequest while Idle; reject ACCEPT_CONNECTION_REQUEST with 0x0C.
        let mut cr1 = peer1.to_le_bytes().to_vec();
        cr1.extend_from_slice(&[0x18, 0x04, 0x24, 0x01]);
        ctrl.send_event(HciEvent::new(events::CONNECTION_REQUEST, cr1))
            .unwrap();

        let mut accept_count = 0usize;
        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::ACCEPT_CONNECTION_REQUEST => {
                    accept_count += 1;
                    if accept_count == 1 {
                        ctrl.send_event(ev_command_status(cmd.opcode, 0x0C))
                            .unwrap();
                        if let Some(tx) = accept1_failed_tx.take() {
                            let _ = tx.send(());
                        }
                    } else {
                        ctrl.send_event(ev_command_status(cmd.opcode, 0x00))
                            .unwrap();
                        // Emit non-zero ConnectionComplete while handle 0x0071 is still active.
                        let mut fail_cc = vec![0x04]; // Page Timeout
                        fail_cc.extend_from_slice(&0x0000u16.to_le_bytes());
                        fail_cc.extend_from_slice(&peer2.to_le_bytes());
                        fail_cc.push(0x01);
                        fail_cc.push(0x00);
                        ctrl.send_event(HciEvent::new(events::CONNECTION_COMPLETE, fail_cc))
                            .unwrap();
                        break;
                    }
                }
                opcodes::LE_SET_EXTENDED_SCAN_PARAMETERS | opcodes::LE_SET_EXTENDED_SCAN_ENABLE => {
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00]))
                        .unwrap();
                    if cmd.opcode == opcodes::LE_SET_EXTENDED_SCAN_ENABLE && cmd.params[0] == 0x01 {
                        if let Some(rx) = phase2_rx.take() {
                            let _ = rx.await;
                        }
                        // Now bring up handle 0x0071 and then send a second incoming ConnectionRequest that fails.
                        let mut ok_cc = vec![0x00];
                        ok_cc.extend_from_slice(&0x0071u16.to_le_bytes());
                        ok_cc.extend_from_slice(&peer1.to_le_bytes());
                        ok_cc.push(0x01);
                        ok_cc.push(0x00);
                        ctrl.send_event(HciEvent::new(events::CONNECTION_COMPLETE, ok_cc))
                            .unwrap();

                        let mut cr2 = peer2.to_le_bytes().to_vec();
                        cr2.extend_from_slice(&[0x18, 0x04, 0x24, 0x01]);
                        ctrl.send_event(HciEvent::new(events::CONNECTION_REQUEST, cr2))
                            .unwrap();
                    }
                }
                _ => {
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00]))
                        .unwrap();
                }
            }
        }
    });

    // Wait until ACCEPT_CONNECTION_REQUEST(peer1) has been rejected with 0x0C,
    // then confirm classic_state recovers to Idle so BLE scan succeeds.
    tokio::time::timeout(Duration::from_secs(1), accept1_failed_rx)
        .await
        .unwrap()
        .unwrap();
    let mut scan_mode = BleScanMode::Stopped;
    for _ in 0..50 {
        if host.classic_state() == ClassicActivityState::Idle {
            if let Ok(mode) = host.start_ble_passive_scan().await {
                scan_mode = mode;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(scan_mode, BleScanMode::Extended);
    assert_eq!(host.ble_scan_mode(), BleScanMode::Extended);

    // Proceed to phase 2: establish handle 0x0071 and fail incoming ConnectionComplete for peer2.
    let _ = phase2_tx.send(());

    // Wait for the failed ConnectionComplete on peer2; state must be Connected (not stuck in Paging).
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if matches!(
                ev_rx.recv().await,
                Ok(ParsedHciEvent::ConnectionComplete { status: 0x04, .. })
            ) {
                break;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(host.classic_state(), ClassicActivityState::Connected);

    ctrl_task.await.unwrap();
    host.shutdown().await;
}

#[tokio::test]
async fn avrcp_skips_active_volume_notification_tx_label_across_wraparound() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let l2cap = L2capManager::start(host.clone()).await.unwrap();
    let handle = 0x0058u16;
    encrypt_mock_handle(&host, &mut ctrl, handle).await;

    let mock_peer = tokio::spawn(async move {
        let peer_cid = 0x0095u16;
        let mut host_cid = 0u16;
        let mut vol_notify_label: Option<u8> = None;
        let mut set_vol_labels = Vec::<u8>::new();

        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Acl(acl) = msg else { continue };
            let (cid, body) = unwrap_l2cap_acl(&acl);
            if cid == CID_SIGNALING {
                for sig in SignalingCommand::decode_all(&body).unwrap() {
                    match sig.code {
                        sig_codes::CONNECTION_REQUEST => {
                            host_cid = u16::from_le_bytes([sig.data[2], sig.data[3]]);
                            let mut rsp = peer_cid.to_le_bytes().to_vec();
                            rsp.extend_from_slice(&host_cid.to_le_bytes());
                            rsp.extend_from_slice(&conn_result::SUCCESS.to_le_bytes());
                            rsp.extend_from_slice(&0u16.to_le_bytes());
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::CONNECTION_RESPONSE,
                                    sig.identifier,
                                    rsp,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();

                            let mut cfg_req = host_cid.to_le_bytes().to_vec();
                            cfg_req.extend_from_slice(&0u16.to_le_bytes());
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::CONFIGURATION_REQUEST,
                                    0x05,
                                    cfg_req,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();
                        }
                        sig_codes::CONFIGURATION_REQUEST => {
                            let mut rsp = host_cid.to_le_bytes().to_vec();
                            rsp.extend_from_slice(&0u16.to_le_bytes());
                            rsp.extend_from_slice(&cfg_result::SUCCESS.to_le_bytes());
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::CONFIGURATION_RESPONSE,
                                    sig.identifier,
                                    rsp,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();
                        }
                        _ => {}
                    }
                }
            } else if cid == peer_cid {
                let f = AvctpFrame::from_bytes(&body).unwrap();
                let parsed = avrcp::parse_avc_payload(&f.avc_payload).unwrap();
                if !f.is_response {
                    match parsed {
                        avrcp::ParsedAvrcpMessage::VendorDependent {
                            pdu_id: avrcp::pdu::REGISTER_NOTIFICATION,
                            ..
                        } => {
                            vol_notify_label = Some(f.tx_label);
                            let interim = AvctpFrame {
                                tx_label: f.tx_label,
                                is_response: true,
                                ipid: false,
                                pid: PID_AVRCP,
                                avc_payload: avrcp::encode_vendor_dependent(
                                    avrcp::ctype::INTERIM,
                                    avrcp::pdu::REGISTER_NOTIFICATION,
                                    &[avrcp::event_id::VOLUME_CHANGED, 0x30],
                                ),
                            };
                            ctrl.send_acl(wrap_l2cap_acl(handle, host_cid, &interim.to_bytes()))
                                .unwrap();
                        }
                        avrcp::ParsedAvrcpMessage::VendorDependent {
                            pdu_id: avrcp::pdu::SET_ABSOLUTE_VOLUME,
                            params,
                            ..
                        } => {
                            set_vol_labels.push(f.tx_label);
                            let vol = params[0] & 0x7F;
                            let rsp = AvctpFrame {
                                tx_label: f.tx_label,
                                is_response: true,
                                ipid: false,
                                pid: PID_AVRCP,
                                avc_payload: avrcp::encode_vendor_dependent(
                                    avrcp::ctype::ACCEPTED,
                                    avrcp::pdu::SET_ABSOLUTE_VOLUME,
                                    &[vol],
                                ),
                            };
                            ctrl.send_acl(wrap_l2cap_acl(handle, host_cid, &rsp.to_bytes()))
                                .unwrap();

                            if set_vol_labels.len() == 20 {
                                // Now emit async CHANGED on the reserved RegisterNotification label!
                                let changed = AvctpFrame {
                                    tx_label: vol_notify_label.unwrap(),
                                    is_response: true,
                                    ipid: false,
                                    pid: PID_AVRCP,
                                    avc_payload: avrcp::encode_vendor_dependent(
                                        avrcp::ctype::CHANGED,
                                        avrcp::pdu::REGISTER_NOTIFICATION,
                                        &[avrcp::event_id::VOLUME_CHANGED, 0x55],
                                    ),
                                };
                                ctrl.send_acl(wrap_l2cap_acl(
                                    handle,
                                    host_cid,
                                    &changed.to_bytes(),
                                ))
                                .unwrap();
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        (vol_notify_label.unwrap(), set_vol_labels)
    });

    let avrcp = AvrcpSession::connect(&l2cap, handle, 0x30).await.unwrap();
    let mut ev_rx = avrcp.take_event_receiver().await.unwrap();

    assert_eq!(avrcp.register_volume_changed().await.unwrap(), 0x30);
    for i in 0..20u8 {
        assert_eq!(avrcp.set_absolute_volume(0x10 + i).await.unwrap(), 0x10 + i);
    }

    let (reserved_label, used_labels) = mock_peer.await.unwrap();
    assert_eq!(used_labels.len(), 20);
    assert!(
        !used_labels.contains(&reserved_label),
        "active RegisterNotification tx_label {reserved_label} must never be reused by other commands"
    );

    // Drain Interim + assert async Changed(0x55) arrived cleanly.
    let mut saw_changed = false;
    for _ in 0..2 {
        let ev = tokio::time::timeout(Duration::from_secs(1), ev_rx.recv())
            .await
            .unwrap()
            .unwrap();
        if matches!(
            ev,
            AvrcpEvent::VolumeChanged {
                volume: 0x55,
                interim: false,
                ..
            }
        ) {
            saw_changed = true;
        }
    }
    assert!(saw_changed);

    avrcp.shutdown().await;
    l2cap.shutdown().await;
    host.shutdown().await;
}

// ============================================================================
// Targeted regression tests for BT-01..BT-11
// ============================================================================

struct YieldingAclTransport {
    inner: Arc<MemoryTransport>,
}

impl HciTransport for YieldingAclTransport {
    fn send_command(&self, cmd: HciCommand) -> BoxFuture<'_, airbridge_bt::BtResult<()>> {
        self.inner.send_command(cmd)
    }

    fn send_acl(&self, acl: HciAclPacket) -> BoxFuture<'_, airbridge_bt::BtResult<()>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            tokio::task::yield_now().await;
            inner.send_acl(acl).await
        })
    }

    fn recv(&self) -> BoxFuture<'_, airbridge_bt::BtResult<HciRxPacket>> {
        self.inner.recv()
    }
}

struct FailFirstAclTransport {
    inner: Arc<MemoryTransport>,
    fail_once: std::sync::atomic::AtomicBool,
}

impl HciTransport for FailFirstAclTransport {
    fn send_command(&self, cmd: HciCommand) -> BoxFuture<'_, airbridge_bt::BtResult<()>> {
        self.inner.send_command(cmd)
    }

    fn send_acl(&self, acl: HciAclPacket) -> BoxFuture<'_, airbridge_bt::BtResult<()>> {
        if self.fail_once.swap(false, Ordering::AcqRel) {
            return Box::pin(async { Err(BtError::Usb("simulated bulk out stall".into())) });
        }
        self.inner.send_acl(acl)
    }

    fn recv(&self) -> BoxFuture<'_, airbridge_bt::BtResult<HciRxPacket>> {
        self.inner.recv()
    }
}

#[tokio::test]
async fn bt01_l2cap_concurrent_multi_fragment_send_sdu_is_serialized_per_handle() {
    let (inner, mut ctrl) = MemoryTransport::pair();
    let transport: Arc<dyn HciTransport> = Arc::new(YieldingAclTransport { inner });
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));

    // Set controller ACL MTU to 48 bytes so 200-byte SDUs fragment into 5 ACL packets each.
    let init_ctrl = tokio::spawn(async move {
        while let Some(msg) = ctrl.recv().await {
            if let MockHostTx::Command(cmd) = msg {
                if cmd.opcode == opcodes::READ_BUFFER_SIZE {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&48u16.to_le_bytes()); // acl_len = 48
                    ret.push(64); // sco_len
                    ret.extend_from_slice(&8u16.to_le_bytes()); // total_acl
                    ret.extend_from_slice(&0u16.to_le_bytes()); // total_sco
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                    break;
                }
            }
        }
        let mut reassembler = L2capReassembler::new();
        let mut frames = Vec::new();
        while frames.len() < 40 {
            let Some(msg) = ctrl.recv().await else { break };
            if let MockHostTx::Acl(acl) = msg {
                if let Some(frame) = reassembler.push(acl) {
                    frames.push(frame);
                }
            }
        }
        frames
    });

    host.read_buffer_size().await.unwrap();
    let l2cap = L2capManager::start(host.clone()).await.unwrap();

    let l1 = l2cap.clone();
    let l2 = l2cap.clone();
    let t1 = tokio::spawn(async move {
        for i in 0..20u8 {
            let payload = vec![0xA0u8.wrapping_add(i); 200];
            l1.send_sdu(0x0041, 0x0050, &payload, true).await.unwrap();
        }
    });
    let t2 = tokio::spawn(async move {
        for i in 0..20u8 {
            let payload = vec![0x50u8.wrapping_add(i); 200];
            l2.send_sdu(0x0041, 0x0060, &payload, false).await.unwrap();
        }
    });
    t1.await.unwrap();
    t2.await.unwrap();

    let frames = tokio::time::timeout(Duration::from_secs(3), init_ctrl)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(frames.len(), 40);
    let mut cid50 = 0usize;
    let mut cid60 = 0usize;
    for f in frames {
        assert_eq!(f.payload.len(), 200);
        let first = f.payload[0];
        assert!(
            f.payload.iter().all(|&b| b == first),
            "interleaved ACL fragments corrupted L2CAP SDU payload on cid 0x{:04X}",
            f.cid
        );
        match f.cid {
            0x0050 => cid50 += 1,
            0x0060 => cid60 += 1,
            other => panic!("unexpected CID 0x{other:04X}"),
        }
    }
    assert_eq!(cid50, 20);
    assert_eq!(cid60, 20);

    l2cap.shutdown().await;
    host.shutdown().await;
}

#[tokio::test]
async fn bt02_peer_encryption_key_size_check_fails_closed_on_short_reply_and_error() {
    // A. Short ReadEncryptionKeySize response (<4 bytes) must disconnect with 0x05.
    let (t1, mut c1) = MemoryTransport::pair();
    let h1 = HciHost::with_timeout(t1, None, Duration::from_secs(1));
    let task1 = tokio::spawn(async move {
        let handle = 0x0071u16;
        let mut enc = vec![0x00];
        enc.extend_from_slice(&handle.to_le_bytes());
        enc.push(0x01);
        c1.send_event(HciEvent::new(events::ENCRYPTION_CHANGE, enc))
            .unwrap();

        let mut reason = None;
        while let Some(msg) = c1.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::READ_ENCRYPTION_KEY_SIZE => {
                    // Truncated 2-byte response (missing key size byte).
                    c1.send_event(ev_command_complete(cmd.opcode, &[0x00, 0x71]))
                        .unwrap();
                }
                opcodes::DISCONNECT => {
                    reason = cmd.params.get(2).copied();
                    c1.send_event(ev_command_status(cmd.opcode, 0x00)).unwrap();
                    break;
                }
                _ => {}
            }
        }
        reason
    });
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), task1)
            .await
            .unwrap()
            .unwrap(),
        Some(0x05)
    );
    h1.shutdown().await;

    // B. HCI error from ReadEncryptionKeySize (e.g. 0x01 Unknown HCI Command) must fail closed.
    let (t2, mut c2) = MemoryTransport::pair();
    let h2 = HciHost::with_timeout(t2, None, Duration::from_secs(1));
    let task2 = tokio::spawn(async move {
        let handle = 0x0072u16;
        let peer: BdAddr = "11:22:33:44:55:66".parse().unwrap();
        let mut cc = vec![0x00];
        cc.extend_from_slice(&handle.to_le_bytes());
        cc.extend_from_slice(&peer.to_le_bytes());
        cc.push(0x01);
        cc.push(0x01); // encryption_enabled = true
        c2.send_event(HciEvent::new(events::CONNECTION_COMPLETE, cc))
            .unwrap();

        let mut reason = None;
        while let Some(msg) = c2.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::READ_ENCRYPTION_KEY_SIZE => {
                    c2.send_event(ev_command_complete(cmd.opcode, &[0x01]))
                        .unwrap();
                }
                opcodes::DISCONNECT => {
                    reason = cmd.params.get(2).copied();
                    c2.send_event(ev_command_status(cmd.opcode, 0x00)).unwrap();
                    break;
                }
                _ => {}
            }
        }
        reason
    });
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), task2)
            .await
            .unwrap()
            .unwrap(),
        Some(0x05)
    );
    h2.shutdown().await;
}

#[tokio::test]
async fn bt03_send_raw_cancellation_preserves_hci_command_serialization_and_reply_matching() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let handle = 0x0081u16;

    let (first_read_seen_tx, first_read_seen_rx) = tokio::sync::oneshot::channel::<()>();
    let (host_enc_started_tx, host_enc_started_rx) = tokio::sync::oneshot::channel::<()>();

    let ctrl_task = tokio::spawn(async move {
        // Trigger peer-initiated encryption verification (`READ_ENCRYPTION_KEY_SIZE`).
        let mut enc_on = vec![0x00];
        enc_on.extend_from_slice(&handle.to_le_bytes());
        enc_on.push(0x01);
        ctrl.send_event(HciEvent::new(events::ENCRYPTION_CHANGE, enc_on))
            .unwrap();

        // Receive the peer-check READ_ENCRYPTION_KEY_SIZE and hold it unanswered.
        let first = ctrl.recv().await.unwrap();
        let MockHostTx::Command(cmd1) = first else {
            panic!("expected Command");
        };
        assert_eq!(cmd1.opcode, opcodes::READ_ENCRYPTION_KEY_SIZE);
        let _ = first_read_seen_tx.send(());

        // Wait until host calls set_connection_encryption (which cancels the peer-check select!).
        let _ = host_enc_started_rx.await;

        // No second command may arrive while cmd1 is still unanswered on the controller!
        assert!(
            tokio::time::timeout(Duration::from_millis(60), ctrl.recv())
                .await
                .is_err(),
            "dropping send_raw mid-flight must NOT release cmd_lock while an HCI command is in flight"
        );

        // Now reply to the cancelled first READ_ENCRYPTION_KEY_SIZE with a WEAK key (7 bytes).
        // The cancelled peer check must ignore it, and host's later verify_encryption_strength
        // must NOT consume this stale 7-byte reply!
        let mut weak_ret = vec![0x00];
        weak_ret.extend_from_slice(&handle.to_le_bytes());
        weak_ret.push(7);
        ctrl.send_event(ev_command_complete(
            opcodes::READ_ENCRYPTION_KEY_SIZE,
            &weak_ret,
        ))
        .unwrap();

        // Next command must now be SET_CONNECTION_ENCRYPTION.
        let MockHostTx::Command(cmd2) = ctrl.recv().await.unwrap() else {
            panic!("expected SET_CONNECTION_ENCRYPTION");
        };
        assert_eq!(cmd2.opcode, opcodes::SET_CONNECTION_ENCRYPTION);
        ctrl.send_event(ev_command_status(cmd2.opcode, 0x00))
            .unwrap();
        let mut enc2 = vec![0x00];
        enc2.extend_from_slice(&handle.to_le_bytes());
        enc2.push(0x01);
        ctrl.send_event(HciEvent::new(events::ENCRYPTION_CHANGE, enc2))
            .unwrap();

        // Finally, host's verify_encryption_strength issues a fresh READ_ENCRYPTION_KEY_SIZE.
        let MockHostTx::Command(cmd3) = ctrl.recv().await.unwrap() else {
            panic!("expected second READ_ENCRYPTION_KEY_SIZE");
        };
        assert_eq!(cmd3.opcode, opcodes::READ_ENCRYPTION_KEY_SIZE);
        let mut strong_ret = vec![0x00];
        strong_ret.extend_from_slice(&handle.to_le_bytes());
        strong_ret.push(16);
        ctrl.send_event(ev_command_complete(cmd3.opcode, &strong_ret))
            .unwrap();
    });

    first_read_seen_rx.await.unwrap();
    let enc_fut = host.set_connection_encryption(handle, true, Duration::from_secs(2));
    tokio::pin!(enc_fut);
    // Poll once so set_connection_encryption fires cancel_rx and blocks on cmd_lock.
    let _ = tokio::time::timeout(Duration::from_millis(15), &mut enc_fut).await;
    let _ = host_enc_started_tx.send(());

    let enabled = enc_fut.await.unwrap();
    assert!(enabled);
    ctrl_task.await.unwrap();
    host.shutdown().await;
}

#[tokio::test]
async fn bt04_ble_passive_scan_toctou_cannot_leave_scan_running_during_classic_activity() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let peer: BdAddr = "AA:BB:CC:DD:EE:04".parse().unwrap();

    let (params_seen_tx, params_seen_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_params_tx, release_params_rx) = tokio::sync::oneshot::channel::<()>();

    let ctrl_task = tokio::spawn(async move {
        let mut ble_enabled_on_radio = false;
        let mut params_seen_tx = Some(params_seen_tx);
        let mut release_params_rx = Some(release_params_rx);
        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::LE_SET_EXTENDED_SCAN_PARAMETERS => {
                    if let Some(tx) = params_seen_tx.take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = release_params_rx.take() {
                        let _ = rx.await;
                    }
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00]))
                        .unwrap();
                }
                opcodes::LE_SET_EXTENDED_SCAN_ENABLE => {
                    ble_enabled_on_radio = cmd.params.first().copied().unwrap_or(0) != 0;
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00]))
                        .unwrap();
                    // Simulate an async incoming ConnectionComplete while enable was in flight!
                    if ble_enabled_on_radio {
                        let mut cc = vec![0x00];
                        cc.extend_from_slice(&0x0084u16.to_le_bytes());
                        cc.extend_from_slice(&peer.to_le_bytes());
                        cc.push(0x01);
                        cc.push(0x00);
                        ctrl.send_event(HciEvent::new(events::CONNECTION_COMPLETE, cc))
                            .unwrap();
                    }
                }
                _ => {
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00]))
                        .unwrap();
                }
            }
            if !ble_enabled_on_radio && params_seen_tx.is_none() {
                // Got the corrective disable after async ConnectionComplete!
                break;
            }
        }
        ble_enabled_on_radio
    });

    let h_scan = host.clone();
    let scan_task = tokio::spawn(async move { h_scan.start_ble_passive_scan().await });

    // Wait until start_ble_passive_scan is mid-flight awaiting LE_SET_EXTENDED_SCAN_PARAMETERS.
    params_seen_rx.await.unwrap();

    // Concurrently transition Classic into Streaming while start_ble_passive_scan is mid-await.
    let h_stream = host.clone();
    let stream_task = tokio::spawn(async move { h_stream.set_streaming(true).await });
    tokio::time::sleep(Duration::from_millis(15)).await;
    let _ = release_params_tx.send(());

    let scan_res = scan_task.await.unwrap();
    stream_task.await.unwrap().unwrap();
    let radio_ble_enabled = tokio::time::timeout(Duration::from_secs(2), ctrl_task)
        .await
        .unwrap()
        .unwrap();

    assert!(
        scan_res.is_err(),
        "BLE scan must abort when Classic became active mid-flight"
    );
    assert_eq!(host.ble_scan_mode(), BleScanMode::Stopped);
    assert!(
        !radio_ble_enabled,
        "controller BLE scan must be disabled when Classic is active"
    );
    assert_eq!(host.classic_state(), ClassicActivityState::Streaming);
    host.shutdown().await;
}

#[tokio::test]
async fn bt06_simultaneous_connection_request_adoption_survives_cancel_connection_complete() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let peer: BdAddr = "AA:BB:CC:DD:EE:06".parse().unwrap();

    let ctrl_task = tokio::spawn(async move {
        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::CREATE_CONNECTION => {
                    ctrl.send_event(ev_command_status(cmd.opcode, 0x00))
                        .unwrap();
                    // Peer simultaneously connects inbound while host is paging.
                    let mut cr = peer.to_le_bytes().to_vec();
                    cr.extend_from_slice(&[0x18, 0x04, 0x24, 0x01]);
                    ctrl.send_event(HciEvent::new(events::CONNECTION_REQUEST, cr))
                        .unwrap();
                }
                opcodes::CREATE_CONNECTION_CANCEL => {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&peer.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                    // Per Core Spec Vol 4 Part E §7.1.7, cancelled CreateConnection emits
                    // a non-zero ConnectionComplete (0x04 Page Timeout / 0x16 Host Terminated)
                    // BEFORE the accepted incoming link emits ConnectionComplete(0x00).
                    let mut cancel_cc = vec![0x16];
                    cancel_cc.extend_from_slice(&0x0000u16.to_le_bytes());
                    cancel_cc.extend_from_slice(&peer.to_le_bytes());
                    cancel_cc.push(0x01);
                    cancel_cc.push(0x00);
                    ctrl.send_event(HciEvent::new(events::CONNECTION_COMPLETE, cancel_cc))
                        .unwrap();
                }
                opcodes::ACCEPT_CONNECTION_REQUEST => {
                    ctrl.send_event(ev_command_status(cmd.opcode, 0x00))
                        .unwrap();
                    let mut ok_cc = vec![0x00];
                    ok_cc.extend_from_slice(&0x0077u16.to_le_bytes());
                    ok_cc.extend_from_slice(&peer.to_le_bytes());
                    ok_cc.push(0x01);
                    ok_cc.push(0x00);
                    ctrl.send_event(HciEvent::new(events::CONNECTION_COMPLETE, ok_cc))
                        .unwrap();
                    break;
                }
                _ => {}
            }
        }
    });

    let conn = host
        .create_connection(peer, Duration::from_secs(2))
        .await
        .expect("create_connection must survive cancel ConnectionComplete and adopt incoming link");
    assert_eq!(conn.handle, 0x0077);
    assert_eq!(conn.addr, peer);
    assert_eq!(host.classic_state(), ClassicActivityState::Connected);
    ctrl_task.await.unwrap();
    host.shutdown().await;
}

#[tokio::test]
async fn bt06b_create_connection_adopts_link_the_peer_opened_on_its_own() {
    // AirPods page their last host by themselves. With the peer on the allow-list the host
    // accepts that link while no create_connection is waiting; a later create_connection must
    // take it over instead of paging, which the controller rejects with 0x0B until the link drops.
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let peer: BdAddr = "AA:BB:CC:DD:EE:6B".parse().unwrap();
    host.set_incoming_adoption_policy(IncomingAdoptionPolicy::AllowList(
        [peer].into_iter().collect(),
    ));

    let mut cr = peer.to_le_bytes().to_vec();
    cr.extend_from_slice(&[0x18, 0x04, 0x24, 0x01]);
    ctrl.send_event(HciEvent::new(events::CONNECTION_REQUEST, cr))
        .unwrap();
    let paged = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let paged_ctrl = paged.clone();
    let ctrl_task = tokio::spawn(async move {
        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::ACCEPT_CONNECTION_REQUEST => {
                    ctrl.send_event(ev_command_status(cmd.opcode, 0x00))
                        .unwrap();
                    let mut cc = vec![0x00];
                    cc.extend_from_slice(&0x0055u16.to_le_bytes());
                    cc.extend_from_slice(&peer.to_le_bytes());
                    cc.push(0x01);
                    cc.push(0x01);
                    ctrl.send_event(HciEvent::new(events::CONNECTION_COMPLETE, cc))
                        .unwrap();
                }
                opcodes::CREATE_CONNECTION => {
                    paged_ctrl.store(true, std::sync::atomic::Ordering::SeqCst);
                    ctrl.send_event(ev_command_status(cmd.opcode, 0x0B))
                        .unwrap();
                }
                _ => {}
            }
        }
        ctrl
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let conn = host
        .create_connection(peer, Duration::from_secs(2))
        .await
        .expect("an existing link to the peer must be adopted");
    assert_eq!(conn.handle, 0x0055);
    assert!(conn.encryption_enabled);
    assert!(
        !paged.load(std::sync::atomic::Ordering::SeqCst),
        "must not page a peer that is already linked"
    );
    assert!(host.existing_connection(peer).is_some());
    host.shutdown().await;
    ctrl_task.abort();
}

#[tokio::test]
async fn bt07_failed_send_acl_rolls_back_link_monitor_timestamp() {
    let (inner, mut ctrl) = MemoryTransport::pair();
    let transport: Arc<dyn HciTransport> = Arc::new(FailFirstAclTransport {
        inner,
        fail_once: std::sync::atomic::AtomicBool::new(true),
    });
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let monitor = host.link_monitor();
    let handle = 0x0041u16;

    // First send fails on transport -> must not leave orphaned inflight timestamp.
    assert!(host
        .send_acl(handle, PacketBoundaryFlag::FirstNonFlushable, vec![1, 2, 3])
        .await
        .is_err());
    assert_eq!(monitor.stats().inflight_packets, 0);

    tokio::time::sleep(Duration::from_millis(25)).await;

    // Second send succeeds and completes immediately -> latency should be small (<20 ms),
    // not poisoned by the earlier failed send's timestamp (>25 ms).
    host.send_acl(handle, PacketBoundaryFlag::FirstNonFlushable, vec![4, 5, 6])
        .await
        .unwrap();
    let _ = ctrl.recv().await.unwrap();
    let mut nocp = vec![1u8];
    nocp.extend_from_slice(&handle.to_le_bytes());
    nocp.extend_from_slice(&1u16.to_le_bytes());
    ctrl.send_event(HciEvent::new(events::NUMBER_OF_COMPLETED_PACKETS, nocp))
        .unwrap();

    tokio::time::sleep(Duration::from_millis(15)).await;
    let stats = monitor.stats();
    assert_eq!(stats.sample_count, 1);
    assert_eq!(stats.inflight_packets, 0);
    assert!(
        stats.max_ms < 20.0,
        "latency was poisoned by failed ACL send: {:.2} ms",
        stats.max_ms
    );
    host.shutdown().await;
}

#[tokio::test]
async fn bt08_l2cap_ignores_unsolicited_connection_response_and_premature_config_req() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let l2cap = L2capManager::start(host.clone()).await.unwrap();
    let handle = 0x0041u16;
    encrypt_mock_handle(&host, &mut ctrl, handle).await;
    let peer_cid = 0x0090u16;

    let mut sdp_server = l2cap.register_server(psm::SDP, DEFAULT_L2CAP_MTU).await;

    let ctrl_task = tokio::spawn(async move {
        // Open an inbound SDP channel.
        let mut req = Vec::new();
        req.extend_from_slice(&psm::SDP.to_le_bytes());
        req.extend_from_slice(&peer_cid.to_le_bytes());
        let conn_req = SignalingCommand::new(sig_codes::CONNECTION_REQUEST, 1, req);
        ctrl.send_acl(wrap_l2cap_acl(handle, CID_SIGNALING, &conn_req.to_bytes()))
            .unwrap();

        let mut reassembler = L2capReassembler::new();
        let mut host_cid = 0u16;
        while let Some(msg) = ctrl.recv().await {
            if let MockHostTx::Acl(acl) = msg {
                if let Some(frame) = reassembler.push(acl) {
                    if frame.cid == CID_SIGNALING {
                        for cmd in SignalingCommand::decode_all(&frame.payload).unwrap() {
                            match cmd.code {
                                sig_codes::CONNECTION_RESPONSE => {
                                    host_cid = u16::from_le_bytes([cmd.data[0], cmd.data[1]]);
                                }
                                sig_codes::CONFIGURATION_REQUEST => {
                                    // Accept host's config and send peer's config.
                                    let mut rsp = Vec::new();
                                    rsp.extend_from_slice(&host_cid.to_le_bytes());
                                    rsp.extend_from_slice(&0u16.to_le_bytes());
                                    rsp.extend_from_slice(&cfg_result::SUCCESS.to_le_bytes());
                                    ctrl.send_acl(wrap_l2cap_acl(
                                        handle,
                                        CID_SIGNALING,
                                        &SignalingCommand::new(
                                            sig_codes::CONFIGURATION_RESPONSE,
                                            cmd.identifier,
                                            rsp,
                                        )
                                        .to_bytes(),
                                    ))
                                    .unwrap();

                                    let mut cfg_req = Vec::new();
                                    cfg_req.extend_from_slice(&host_cid.to_le_bytes());
                                    cfg_req.extend_from_slice(&0u16.to_le_bytes());
                                    ctrl.send_acl(wrap_l2cap_acl(
                                        handle,
                                        CID_SIGNALING,
                                        &SignalingCommand::new(
                                            sig_codes::CONFIGURATION_REQUEST,
                                            2,
                                            cfg_req,
                                        )
                                        .to_bytes(),
                                    ))
                                    .unwrap();
                                }
                                sig_codes::CONFIGURATION_RESPONSE => {
                                    // Inject unsolicited ConnectionResponse(REJECTED) targeting host_cid!
                                    let mut spoof = Vec::new();
                                    spoof.extend_from_slice(&peer_cid.to_le_bytes());
                                    spoof.extend_from_slice(&host_cid.to_le_bytes());
                                    spoof.extend_from_slice(
                                        &conn_result::NO_RESOURCES.to_le_bytes(),
                                    );
                                    spoof.extend_from_slice(&0u16.to_le_bytes());
                                    ctrl.send_acl(wrap_l2cap_acl(
                                        handle,
                                        CID_SIGNALING,
                                        &SignalingCommand::new(
                                            sig_codes::CONNECTION_RESPONSE,
                                            0x7F,
                                            spoof,
                                        )
                                        .to_bytes(),
                                    ))
                                    .unwrap();

                                    // Channel must still be alive and deliver subsequent data!
                                    ctrl.send_acl(wrap_l2cap_acl(handle, host_cid, b"still-alive"))
                                        .unwrap();
                                    return;
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    });

    let ch = tokio::time::timeout(Duration::from_secs(2), sdp_server.recv())
        .await
        .unwrap()
        .unwrap();
    let payload = tokio::time::timeout(Duration::from_secs(2), ch.recv())
        .await
        .unwrap()
        .expect("unsolicited ConnectionResponse must not delete open L2CAP channel");
    assert_eq!(payload, b"still-alive");

    ctrl_task.await.unwrap();
    l2cap.shutdown().await;
    host.shutdown().await;
}

#[tokio::test]
async fn bt09_avdtp_shutdown_wakes_waiters_and_incoming_close_clears_media_state() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let l2cap = L2capManager::start(host.clone()).await.unwrap();
    let handle = 0x0041u16;
    encrypt_mock_handle(&host, &mut ctrl, handle).await;

    // Peer opens signaling + media channels via mock responder.
    let mut sig_server = l2cap.register_server(psm::AVDTP, DEFAULT_L2CAP_MTU).await;
    let peer_task = tokio::spawn(async move {
        let mut reassembler = L2capReassembler::new();
        let mut cids = Vec::new();
        for seq in 0..2u16 {
            let pcid = 0x00A0 + seq;
            let mut req = Vec::new();
            req.extend_from_slice(&psm::AVDTP.to_le_bytes());
            req.extend_from_slice(&pcid.to_le_bytes());
            ctrl.send_acl(wrap_l2cap_acl(
                handle,
                CID_SIGNALING,
                &SignalingCommand::new(sig_codes::CONNECTION_REQUEST, (seq + 1) as u8, req)
                    .to_bytes(),
            ))
            .unwrap();
            let mut hcid = 0u16;
            while let Some(msg) = ctrl.recv().await {
                if let MockHostTx::Acl(acl) = msg {
                    if let Some(frame) = reassembler.push(acl) {
                        if frame.cid == CID_SIGNALING {
                            for cmd in SignalingCommand::decode_all(&frame.payload).unwrap() {
                                match cmd.code {
                                    sig_codes::CONNECTION_RESPONSE => {
                                        hcid = u16::from_le_bytes([cmd.data[0], cmd.data[1]]);
                                    }
                                    sig_codes::CONFIGURATION_REQUEST => {
                                        let mut rsp = Vec::new();
                                        rsp.extend_from_slice(&hcid.to_le_bytes());
                                        rsp.extend_from_slice(&0u16.to_le_bytes());
                                        rsp.extend_from_slice(&cfg_result::SUCCESS.to_le_bytes());
                                        ctrl.send_acl(wrap_l2cap_acl(
                                            handle,
                                            CID_SIGNALING,
                                            &SignalingCommand::new(
                                                sig_codes::CONFIGURATION_RESPONSE,
                                                cmd.identifier,
                                                rsp,
                                            )
                                            .to_bytes(),
                                        ))
                                        .unwrap();

                                        let mut cfg = Vec::new();
                                        cfg.extend_from_slice(&hcid.to_le_bytes());
                                        cfg.extend_from_slice(&0u16.to_le_bytes());
                                        ctrl.send_acl(wrap_l2cap_acl(
                                            handle,
                                            CID_SIGNALING,
                                            &SignalingCommand::new(
                                                sig_codes::CONFIGURATION_REQUEST,
                                                (seq + 10) as u8,
                                                cfg,
                                            )
                                            .to_bytes(),
                                        ))
                                        .unwrap();
                                    }
                                    sig_codes::CONFIGURATION_RESPONSE => {
                                        cids.push(hcid);
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                            if cids.len() == (seq as usize) + 1 {
                                break;
                            }
                        }
                    }
                }
            }
        }
        (ctrl, cids[0])
    });

    let sig_ch = sig_server.recv().await.unwrap();
    let media_ch = sig_server.recv().await.unwrap();
    let (ctrl, sig_hcid) = peer_task.await.unwrap();

    let session = AvdtpSession::new(sig_ch, None);
    session.attach_media_channel(media_ch).await;

    // 1. Incoming peer CLOSE must clear media_channel so send_rtp_packet fails immediately.
    let close_cmd = AvdtpSignal::new(3, MessageType::Command, avdtp::signals::CLOSE, vec![1 << 2]);
    ctrl.send_acl(wrap_l2cap_acl(handle, sig_hcid, &close_cmd.to_bytes()))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(session.state(), AvdtpStreamState::Closed);
    assert!(matches!(
        session
            .send_rtp_packet(&[0x80, 0x60], AudioCodec::Sbc)
            .await,
        Err(BtError::InvalidState(_))
    ));

    // 2. Calling shutdown() while discover() is pending must wake it immediately (<500 ms),
    //    not stall for the 5-second AVDTP_SIGNAL_TIMEOUT.
    let s2 = session.clone();
    let discover_task = tokio::spawn(async move { s2.discover().await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    session.shutdown().await;
    let res = tokio::time::timeout(Duration::from_millis(500), discover_task)
        .await
        .expect("shutdown() must wake pending AVDTP waiters immediately")
        .unwrap();
    assert!(matches!(res, Err(BtError::ChannelClosed(_))));

    l2cap.shutdown().await;
    host.shutdown().await;
}

#[tokio::test]
async fn bt10_avrcp_rejected_register_notification_does_not_emit_volume_changed() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let l2cap = L2capManager::start(host.clone()).await.unwrap();
    let handle = 0x0041u16;
    encrypt_mock_handle(&host, &mut ctrl, handle).await;
    let peer_cid = 0x00B0u16;

    let peer_task = tokio::spawn(async move {
        let mut reassembler = L2capReassembler::new();
        let mut host_cid = 0u16;
        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Acl(acl) = msg else { continue };
            let Some(frame) = reassembler.push(acl) else {
                continue;
            };
            if frame.cid == CID_SIGNALING {
                for cmd in SignalingCommand::decode_all(&frame.payload).unwrap() {
                    match cmd.code {
                        sig_codes::CONNECTION_REQUEST => {
                            host_cid = u16::from_le_bytes([cmd.data[2], cmd.data[3]]);
                            let mut rsp = Vec::new();
                            rsp.extend_from_slice(&peer_cid.to_le_bytes());
                            rsp.extend_from_slice(&host_cid.to_le_bytes());
                            rsp.extend_from_slice(&conn_result::SUCCESS.to_le_bytes());
                            rsp.extend_from_slice(&0u16.to_le_bytes());
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::CONNECTION_RESPONSE,
                                    cmd.identifier,
                                    rsp,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();
                        }
                        sig_codes::CONFIGURATION_REQUEST => {
                            let mut rsp = Vec::new();
                            rsp.extend_from_slice(&host_cid.to_le_bytes());
                            rsp.extend_from_slice(&0u16.to_le_bytes());
                            rsp.extend_from_slice(&cfg_result::SUCCESS.to_le_bytes());
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::CONFIGURATION_RESPONSE,
                                    cmd.identifier,
                                    rsp,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();
                            let mut cfg = Vec::new();
                            cfg.extend_from_slice(&host_cid.to_le_bytes());
                            cfg.extend_from_slice(&0u16.to_le_bytes());
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(sig_codes::CONFIGURATION_REQUEST, 1, cfg)
                                    .to_bytes(),
                            ))
                            .unwrap();
                        }
                        _ => {}
                    }
                }
            } else if frame.cid == peer_cid {
                let f = AvctpFrame::from_bytes(&frame.payload).unwrap();
                let rsp = AvctpFrame {
                    tx_label: f.tx_label,
                    is_response: true,
                    ipid: false,
                    pid: PID_AVRCP,
                    avc_payload: avrcp::encode_vendor_dependent(
                        avrcp::ctype::REJECTED,
                        avrcp::pdu::REGISTER_NOTIFICATION,
                        &[avrcp::event_id::VOLUME_CHANGED, 0x03],
                    ),
                };
                ctrl.send_acl(wrap_l2cap_acl(handle, host_cid, &rsp.to_bytes()))
                    .unwrap();
                break;
            }
        }
    });

    let avrcp = AvrcpSession::connect(&l2cap, handle, 0x40).await.unwrap();
    let mut ev_rx = avrcp.take_event_receiver().await.unwrap();
    assert!(avrcp.register_volume_changed().await.is_err());
    peer_task.await.unwrap();
    assert!(
        ev_rx.try_recv().is_err(),
        "REJECTED RegisterNotification must NOT emit VolumeChanged"
    );

    avrcp.shutdown().await;
    l2cap.shutdown().await;
    host.shutdown().await;
}

#[tokio::test]
async fn bt11_imu_stream_manager_bounded_other_queue_and_drop_breaks_arc_cycle() {
    use airbridge_bt::imu::{ImuConfig, ImuStreamManager};
    use airbridge_protocol::aacp::AacpFrame;

    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let l2cap = L2capManager::start(host.clone()).await.unwrap();
    let handle = 0x0041u16;
    encrypt_mock_handle(&host, &mut ctrl, handle).await;
    let peer_cid = 0x00C0u16;
    let mut aacp_server = l2cap.register_server(psm::AACP, DEFAULT_L2CAP_MTU).await;

    let open_peer = tokio::spawn(async move {
        let mut req = Vec::new();
        req.extend_from_slice(&psm::AACP.to_le_bytes());
        req.extend_from_slice(&peer_cid.to_le_bytes());
        ctrl.send_acl(wrap_l2cap_acl(
            handle,
            CID_SIGNALING,
            &SignalingCommand::new(sig_codes::CONNECTION_REQUEST, 1, req).to_bytes(),
        ))
        .unwrap();
        let mut reassembler = L2capReassembler::new();
        let mut host_cid = 0u16;
        while let Some(msg) = ctrl.recv().await {
            if let MockHostTx::Acl(acl) = msg {
                if let Some(frame) = reassembler.push(acl) {
                    if frame.cid == CID_SIGNALING {
                        for cmd in SignalingCommand::decode_all(&frame.payload).unwrap() {
                            match cmd.code {
                                sig_codes::CONNECTION_RESPONSE => {
                                    host_cid = u16::from_le_bytes([cmd.data[0], cmd.data[1]]);
                                }
                                sig_codes::CONFIGURATION_REQUEST => {
                                    let mut rsp = Vec::new();
                                    rsp.extend_from_slice(&host_cid.to_le_bytes());
                                    rsp.extend_from_slice(&0u16.to_le_bytes());
                                    rsp.extend_from_slice(&cfg_result::SUCCESS.to_le_bytes());
                                    ctrl.send_acl(wrap_l2cap_acl(
                                        handle,
                                        CID_SIGNALING,
                                        &SignalingCommand::new(
                                            sig_codes::CONFIGURATION_RESPONSE,
                                            cmd.identifier,
                                            rsp,
                                        )
                                        .to_bytes(),
                                    ))
                                    .unwrap();
                                    let mut cfg = Vec::new();
                                    cfg.extend_from_slice(&host_cid.to_le_bytes());
                                    cfg.extend_from_slice(&0u16.to_le_bytes());
                                    ctrl.send_acl(wrap_l2cap_acl(
                                        handle,
                                        CID_SIGNALING,
                                        &SignalingCommand::new(
                                            sig_codes::CONFIGURATION_REQUEST,
                                            2,
                                            cfg,
                                        )
                                        .to_bytes(),
                                    ))
                                    .unwrap();
                                }
                                sig_codes::CONFIGURATION_RESPONSE => return (ctrl, host_cid),
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
        panic!("AACP channel did not open");
    });

    let ch = aacp_server.recv().await.unwrap();
    let (ctrl, host_cid) = open_peer.await.unwrap();
    let imu = ImuStreamManager::new(ch, ImuConfig::default());
    let weak_imu = Arc::downgrade(&imu);

    // Flood 100 non-IMU frames without taking other_aacp_rx: queue must stay bounded at 64.
    let non_imu = AacpFrame::handshake().encode();
    for _ in 0..100 {
        ctrl.send_acl(wrap_l2cap_acl(handle, host_cid, &non_imu))
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut other_rx = imu.take_other_aacp_receiver().await.unwrap();
    let mut count = 0usize;
    while other_rx.try_recv().is_ok() {
        count += 1;
    }
    assert!(
        count > 0 && count <= 64,
        "other_aacp_rx must be bounded <= 64, got {count}"
    );

    // Dropping external Arc<ImuStreamManager> without shutdown() must drop cleanly (no Arc cycle).
    drop(imu);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        weak_imu.upgrade().is_none(),
        "ImuStreamManager leaked via strong Arc cycle in rx_task"
    );

    let weak_l2cap = Arc::downgrade(&l2cap);
    drop(aacp_server);
    drop(l2cap);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        weak_l2cap.upgrade().is_none(),
        "L2capManager leaked via strong Arc cycle in rx_task"
    );

    host.shutdown().await;
}

#[tokio::test]
async fn rnr_timeout_cancels_remote_name_request_before_returning() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let peer: BdAddr = "AA:BB:CC:DD:EE:19".parse().unwrap();

    let saw_cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_cancel_ctrl = saw_cancel.clone();
    let ctrl_task = tokio::spawn(async move {
        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::REMOTE_NAME_REQUEST => {
                    // Accept RNR but never send a RemoteNameRequestComplete so host times out.
                    ctrl.send_event(ev_command_status(cmd.opcode, 0x00))
                        .unwrap();
                }
                opcodes::REMOTE_NAME_REQUEST_CANCEL => {
                    saw_cancel_ctrl.store(true, std::sync::atomic::Ordering::SeqCst);
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&peer.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                    // Per Core Spec Vol 4 Part E §7.1.20, successful cancel emits
                    // Remote_Name_Request_Complete with status 0x44 (Operation Cancelled by Host).
                    let mut ev = vec![0x44];
                    ev.extend_from_slice(&peer.to_le_bytes());
                    ctrl.send_event(HciEvent::new(events::REMOTE_NAME_REQUEST_COMPLETE, ev))
                        .unwrap();
                    break;
                }
                _ => {}
            }
        }
    });

    let name = host
        .remote_name_request(peer, 0x01, 0x0000, Duration::from_millis(60))
        .await
        .expect("RNR timeout must return Ok(None) cleanly after cancelling");
    assert_eq!(name, None);
    assert!(
        saw_cancel.load(std::sync::atomic::Ordering::SeqCst),
        "remote_name_request must send HCI_Remote_Name_Request_Cancel (0x041A) on timeout"
    );
    ctrl_task.await.unwrap();
    host.shutdown().await;
}

#[tokio::test]
async fn inquiry_cancel_unblocks_discover_devices_without_inquiry_complete_event() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));

    let ctrl_task = tokio::spawn(async move {
        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::INQUIRY => {
                    ctrl.send_event(ev_command_status(cmd.opcode, 0x00))
                        .unwrap();
                }
                opcodes::INQUIRY_CANCEL => {
                    // Per Core Spec Vol 4 Part E §7.1.2, Inquiry_Cancel returns CommandComplete
                    // and does NOT emit an Inquiry_Complete event.
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00]))
                        .unwrap();
                    break;
                }
                _ => {}
            }
        }
    });

    let host_scan = host.clone();
    let scan_task = tokio::spawn(async move { host_scan.discover_devices(8).await });
    tokio::time::sleep(Duration::from_millis(40)).await;
    host.inquiry_cancel().await.unwrap();

    let found = tokio::time::timeout(Duration::from_millis(500), scan_task)
        .await
        .expect("discover_devices must unblock immediately on inquiry_cancel")
        .unwrap()
        .unwrap();
    assert!(found.is_empty());
    ctrl_task.await.unwrap();
    host.shutdown().await;
}

#[tokio::test]
async fn create_connection_recovers_from_0x0c_command_disallowed_by_cancelling_and_retrying() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let peer: BdAddr = "AA:BB:CC:DD:EE:0C".parse().unwrap();

    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let saw_inquiry_cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let attempts_ctrl = attempts.clone();
    let saw_cancel_ctrl = saw_inquiry_cancel.clone();

    let ctrl_task = tokio::spawn(async move {
        let mut inquiry_active = true;
        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Command(cmd) = msg else {
                continue;
            };
            match cmd.opcode {
                opcodes::CREATE_CONNECTION => {
                    let n = attempts_ctrl.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if n == 0 || inquiry_active {
                        ctrl.send_event(ev_command_status(cmd.opcode, 0x0C))
                            .unwrap();
                    } else {
                        ctrl.send_event(ev_command_status(cmd.opcode, 0x00))
                            .unwrap();
                        let mut cc = vec![0x00];
                        cc.extend_from_slice(&0x0088u16.to_le_bytes());
                        cc.extend_from_slice(&peer.to_le_bytes());
                        cc.push(0x01);
                        cc.push(0x00);
                        ctrl.send_event(HciEvent::new(events::CONNECTION_COMPLETE, cc))
                            .unwrap();
                        break;
                    }
                }
                opcodes::INQUIRY_CANCEL => {
                    inquiry_active = false;
                    saw_cancel_ctrl.store(true, std::sync::atomic::Ordering::SeqCst);
                    ctrl.send_event(ev_command_complete(cmd.opcode, &[0x00]))
                        .unwrap();
                }
                _ => {}
            }
        }
    });

    let conn = host
        .create_connection(peer, Duration::from_secs(2))
        .await
        .expect("create_connection must cancel lingering discovery and retry after 0x0C");
    assert_eq!(conn.handle, 0x0088);
    assert_eq!(conn.addr, peer);
    assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert!(saw_inquiry_cancel.load(std::sync::atomic::Ordering::SeqCst));
    ctrl_task.await.unwrap();
    host.shutdown().await;
}

/// Runs a real `HCI_Set_Connection_Encryption` -> `EncryptionChange` -> `HCI_Read_Encryption_Key_Size(16)`
/// handshake over `MemoryTransport` so `host` marks `handle` as verified-encrypted (Security Mode 4)
/// for L2CAP/AVDTP/AVRCP/IMU tests.
async fn encrypt_mock_handle(host: &Arc<HciHost>, ctrl: &mut MockControllerEndpoint, handle: u16) {
    let enc_fut = host.set_connection_encryption(handle, true, Duration::from_secs(2));
    let reply_fut = async {
        while let Some(msg) = ctrl.recv().await {
            if let MockHostTx::Command(cmd) = msg {
                match cmd.opcode {
                    opcodes::SET_CONNECTION_ENCRYPTION => {
                        ctrl.send_event(ev_command_status(cmd.opcode, 0x00))
                            .unwrap();
                        let mut enc = vec![0x00];
                        enc.extend_from_slice(&handle.to_le_bytes());
                        enc.push(0x01);
                        ctrl.send_event(HciEvent::new(events::ENCRYPTION_CHANGE, enc))
                            .unwrap();
                    }
                    opcodes::READ_ENCRYPTION_KEY_SIZE => {
                        let mut ret = vec![0x00];
                        ret.extend_from_slice(&handle.to_le_bytes());
                        ret.push(16);
                        ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                            .unwrap();
                        break;
                    }
                    _ => {}
                }
            }
        }
    };
    let (res, ()) = tokio::join!(enc_fut, reply_fut);
    assert!(res.unwrap());
    assert!(host.is_link_encrypted(handle));
}

#[tokio::test]
async fn l2cap_security_mode_4_blocks_unencrypted_non_sdp_and_allows_sdp() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let l2cap = L2capManager::start(host.clone()).await.unwrap();
    let handle = 0x0062u16;

    let mut avctp_rx = l2cap.register_server(psm::AVCTP, DEFAULT_L2CAP_MTU).await;
    let sdp_rx = l2cap.register_server(psm::SDP, DEFAULT_L2CAP_MTU).await;

    // 1. Outbound non-SDP channel on unencrypted handle must be refused before transmitting.
    assert!(!host.is_link_encrypted(handle));
    let out_err = l2cap
        .open_channel(handle, psm::AVDTP, DEFAULT_L2CAP_MTU)
        .await
        .err()
        .expect("outbound AVDTP on unencrypted link must fail");
    assert!(out_err.to_string().contains("Security Mode 4"));

    // 2. Incoming non-SDP (AVCTP) on unencrypted handle must receive SECURITY_BLOCK (0x0003).
    let mut avctp_req = Vec::new();
    avctp_req.extend_from_slice(&psm::AVCTP.to_le_bytes());
    avctp_req.extend_from_slice(&0x00C1u16.to_le_bytes());
    ctrl.send_acl(wrap_l2cap_acl(
        handle,
        CID_SIGNALING,
        &SignalingCommand::new(sig_codes::CONNECTION_REQUEST, 0x11, avctp_req).to_bytes(),
    ))
    .unwrap();

    let rsp_acl = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Some(MockHostTx::Acl(acl)) = ctrl.recv().await {
                return acl;
            }
        }
    })
    .await
    .expect("expected SECURITY_BLOCK ConnectionResponse");
    let (cid, body) = unwrap_l2cap_acl(&rsp_acl);
    assert_eq!(cid, CID_SIGNALING);
    let sigs = SignalingCommand::decode_all(&body).unwrap();
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].code, sig_codes::CONNECTION_RESPONSE);
    assert_eq!(sigs[0].identifier, 0x11);
    let result = u16::from_le_bytes([sigs[0].data[4], sigs[0].data[5]]);
    assert_eq!(result, conn_result::SECURITY_BLOCK);
    assert!(avctp_rx.try_recv().is_err());

    // 3. Incoming SDP on the same unencrypted handle MUST still succeed per Core Spec Vol 3 Part C §5.2.2.
    let mut sdp_req = Vec::new();
    sdp_req.extend_from_slice(&psm::SDP.to_le_bytes());
    sdp_req.extend_from_slice(&0x00C2u16.to_le_bytes());
    ctrl.send_acl(wrap_l2cap_acl(
        handle,
        CID_SIGNALING,
        &SignalingCommand::new(sig_codes::CONNECTION_REQUEST, 0x12, sdp_req).to_bytes(),
    ))
    .unwrap();
    let sdp_rsp_acl = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Some(MockHostTx::Acl(acl)) = ctrl.recv().await {
                return acl;
            }
        }
    })
    .await
    .expect("expected SDP ConnectionResponse(Success)");
    let (_, sdp_body) = unwrap_l2cap_acl(&sdp_rsp_acl);
    let sdp_sigs = SignalingCommand::decode_all(&sdp_body).unwrap();
    assert_eq!(sdp_sigs[0].code, sig_codes::CONNECTION_RESPONSE);
    assert_eq!(
        u16::from_le_bytes([sdp_sigs[0].data[4], sdp_sigs[0].data[5]]),
        conn_result::SUCCESS
    );
    drop(sdp_rx);

    // 4. Peer-initiated EncryptionChange(enabled=1) MUST NOT mark handle encrypted until
    //    ReadEncryptionKeySize confirms >= 16 octets (no TOCTOU window).
    let mut enc_ev = vec![0x00];
    enc_ev.extend_from_slice(&handle.to_le_bytes());
    enc_ev.push(0x01);
    ctrl.send_event(HciEvent::new(events::ENCRYPTION_CHANGE, enc_ev))
        .unwrap();

    // Receive the host's ReadEncryptionKeySize command before replying — handle must still be unverified.
    let ks_cmd = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Some(MockHostTx::Command(cmd)) = ctrl.recv().await {
                if cmd.opcode == opcodes::READ_ENCRYPTION_KEY_SIZE {
                    return cmd;
                }
            }
        }
    })
    .await
    .expect("expected ReadEncryptionKeySize command");
    assert!(
        !host.is_link_encrypted(handle),
        "handle must not be considered encrypted before key size is verified"
    );

    // Reply with 16-octet key size -> handle becomes verified-encrypted and AVCTP succeeds.
    let mut ret = vec![0x00];
    ret.extend_from_slice(&handle.to_le_bytes());
    ret.push(16);
    ctrl.send_event(ev_command_complete(ks_cmd.opcode, &ret))
        .unwrap();

    tokio::time::timeout(Duration::from_secs(1), async {
        while !host.is_link_encrypted(handle) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("handle should become verified-encrypted after 16-byte key size");

    let mut avctp_req2 = Vec::new();
    avctp_req2.extend_from_slice(&psm::AVCTP.to_le_bytes());
    avctp_req2.extend_from_slice(&0x00C3u16.to_le_bytes());
    ctrl.send_acl(wrap_l2cap_acl(
        handle,
        CID_SIGNALING,
        &SignalingCommand::new(sig_codes::CONNECTION_REQUEST, 0x13, avctp_req2).to_bytes(),
    ))
    .unwrap();
    let avctp_rsp2 = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Some(MockHostTx::Acl(acl)) = ctrl.recv().await {
                return acl;
            }
        }
    })
    .await
    .expect("expected AVCTP ConnectionResponse(Success) once encrypted");
    let (_, avctp_body2) = unwrap_l2cap_acl(&avctp_rsp2);
    let avctp_sigs2 = SignalingCommand::decode_all(&avctp_body2).unwrap();
    assert_eq!(avctp_sigs2[0].code, sig_codes::CONNECTION_RESPONSE);
    assert_eq!(
        u16::from_le_bytes([avctp_sigs2[0].data[4], avctp_sigs2[0].data[5]]),
        conn_result::SUCCESS
    );

    l2cap.shutdown().await;
    host.shutdown().await;
}

#[tokio::test]
async fn hci_ssp_defaults_disabled_rejects_unsolicited_ssp_and_protects_existing_link_keys() {
    let keys_path = temp_keys_path("ssp_scoped_security");
    let local_addr: BdAddr = "AA:BB:CC:DD:EE:01".parse().unwrap();
    let peer_a: BdAddr = "11:22:33:44:55:AA".parse().unwrap();
    let peer_b: BdAddr = "11:22:33:44:55:BB".parse().unwrap();
    let real_key_a = LinkKey::new([0xA1; 16]);
    let attacker_key = LinkKey::new([0xDE; 16]);
    let real_key_b = LinkKey::new([0xB2; 16]);

    let ks = KeyStore::open(&keys_path).unwrap();
    ks.put(
        local_addr,
        peer_a,
        real_key_a,
        0x04,
        Some("AirPods A".into()),
    )
    .unwrap();

    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, Some(ks.clone()), Duration::from_secs(2));

    // Read local BD_ADDR so KeyStore lookups match `local_addr`.
    let read_fut = host.read_bd_addr();
    let reply_fut = async {
        while let Some(msg) = ctrl.recv().await {
            if let MockHostTx::Command(cmd) = msg {
                if cmd.opcode == opcodes::READ_BD_ADDR {
                    let mut ret = vec![0x00];
                    ret.extend_from_slice(&local_addr.to_le_bytes());
                    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
                        .unwrap();
                    break;
                }
            }
        }
    };
    let (addr_res, ()) = tokio::join!(read_fut, reply_fut);
    assert_eq!(addr_res.unwrap(), local_addr);

    // 1. By default (no pairing target armed), unsolicited SSP requests for peer_a MUST get
    //    negative replies and LinkKeyNotification MUST NOT overwrite peer_a's stored key.
    ctrl.send_event(HciEvent::new(
        events::IO_CAPABILITY_REQUEST,
        peer_a.to_le_bytes().to_vec(),
    ))
    .unwrap();
    let io_neg = tokio::time::timeout(Duration::from_secs(1), ctrl.recv())
        .await
        .unwrap()
        .unwrap();
    let MockHostTx::Command(cmd) = io_neg else {
        panic!("expected IO_CAPABILITY_REQUEST_NEGATIVE_REPLY command");
    };
    assert_eq!(cmd.opcode, opcodes::IO_CAPABILITY_REQUEST_NEGATIVE_REPLY);
    let mut ret = vec![0x00];
    ret.extend_from_slice(&peer_a.to_le_bytes());
    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
        .unwrap();

    let mut uc_params = peer_a.to_le_bytes().to_vec();
    uc_params.extend_from_slice(&123_456u32.to_le_bytes());
    ctrl.send_event(HciEvent::new(events::USER_CONFIRMATION_REQUEST, uc_params))
        .unwrap();
    let uc_neg = tokio::time::timeout(Duration::from_secs(1), ctrl.recv())
        .await
        .unwrap()
        .unwrap();
    let MockHostTx::Command(cmd) = uc_neg else {
        panic!("expected USER_CONFIRMATION_REQUEST_NEGATIVE_REPLY command");
    };
    assert_eq!(
        cmd.opcode,
        opcodes::USER_CONFIRMATION_REQUEST_NEGATIVE_REPLY
    );
    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
        .unwrap();

    let mut lk_notif = peer_a.to_le_bytes().to_vec();
    lk_notif.extend_from_slice(attacker_key.as_bytes());
    lk_notif.push(0x04);
    ctrl.send_event(HciEvent::new(
        events::LINK_KEY_NOTIFICATION,
        lk_notif.clone(),
    ))
    .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(ks.get(local_addr, peer_a).unwrap().key, real_key_a);

    // 2. While pairing is explicitly scoped to peer_b, unsolicited SSP / LinkKeyNotification for
    //    peer_a MUST STILL be rejected, while peer_b is accepted and persisted.
    host.set_ssp_pairing_target(Some(peer_b));

    ctrl.send_event(HciEvent::new(
        events::IO_CAPABILITY_REQUEST,
        peer_a.to_le_bytes().to_vec(),
    ))
    .unwrap();
    let io_neg_a = tokio::time::timeout(Duration::from_secs(1), ctrl.recv())
        .await
        .unwrap()
        .unwrap();
    let MockHostTx::Command(cmd) = io_neg_a else {
        panic!("expected negative reply for peer_a while pairing peer_b");
    };
    assert_eq!(cmd.opcode, opcodes::IO_CAPABILITY_REQUEST_NEGATIVE_REPLY);
    ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
        .unwrap();

    ctrl.send_event(HciEvent::new(events::LINK_KEY_NOTIFICATION, lk_notif))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(ks.get(local_addr, peer_a).unwrap().key, real_key_a);

    // Authorized peer_b succeeds:
    ctrl.send_event(HciEvent::new(
        events::IO_CAPABILITY_REQUEST,
        peer_b.to_le_bytes().to_vec(),
    ))
    .unwrap();
    let io_pos_b = tokio::time::timeout(Duration::from_secs(1), ctrl.recv())
        .await
        .unwrap()
        .unwrap();
    let MockHostTx::Command(cmd) = io_pos_b else {
        panic!("expected IO_CAPABILITY_REQUEST_REPLY for authorized peer_b");
    };
    assert_eq!(cmd.opcode, opcodes::IO_CAPABILITY_REQUEST_REPLY);
    let mut ret_b = vec![0x00];
    ret_b.extend_from_slice(&peer_b.to_le_bytes());
    ctrl.send_event(ev_command_complete(cmd.opcode, &ret_b))
        .unwrap();

    let mut lk_b = peer_b.to_le_bytes().to_vec();
    lk_b.extend_from_slice(real_key_b.as_bytes());
    lk_b.push(0x04);
    ctrl.send_event(HciEvent::new(events::LINK_KEY_NOTIFICATION, lk_b))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(ks.get(local_addr, peer_b).unwrap().key, real_key_b);
    assert_eq!(ks.get(local_addr, peer_a).unwrap().key, real_key_a);

    host.shutdown().await;
    let _ = std::fs::remove_dir_all(keys_path.parent().unwrap());
}

#[tokio::test]
async fn hci_reset_and_connection_complete_clear_verified_encrypted_handles() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let handle: u16 = 0x0041;

    encrypt_mock_handle(&host, &mut ctrl, handle).await;
    assert!(host.is_link_encrypted(handle));

    // HCI_Reset must clear `verified_encrypted_handles` so handle reuse cannot bypass Security Mode 4.
    let reset_responder = tokio::spawn(async move {
        if let Some(MockHostTx::Command(cmd)) = ctrl.recv().await {
            assert_eq!(cmd.opcode, opcodes::RESET);
            ctrl.send_event(ev_command_complete(opcodes::RESET, &[0x00]))
                .unwrap();
        }
        ctrl
    });
    host.reset().await.unwrap();
    let mut ctrl = reset_responder.await.unwrap();
    assert!(
        !host.is_link_encrypted(handle),
        "HciHost::reset must clear verified_encrypted_handles"
    );

    // Re-encrypt handle, then emit a new unencrypted ConnectionComplete reusing the same handle.
    encrypt_mock_handle(&host, &mut ctrl, handle).await;
    assert!(host.is_link_encrypted(handle));
    let mut cc = vec![0x00];
    cc.extend_from_slice(&handle.to_le_bytes());
    cc.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    cc.push(0x01); // ACL
    cc.push(0x00); // encryption disabled
    ctrl.send_event(HciEvent::new(events::CONNECTION_COMPLETE, cc))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        !host.is_link_encrypted(handle),
        "new unencrypted ConnectionComplete reusing a handle must clear verified_encrypted_handles"
    );

    host.shutdown().await;
}

#[tokio::test]
async fn l2cap_rejects_invalid_remote_cid_below_0x0040_and_sdp_caps_remote_mtu() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let l2cap = L2capManager::start(host.clone()).await.unwrap();
    let _sdp_rx = l2cap.register_server(psm::SDP, DEFAULT_L2CAP_MTU).await;
    let handle: u16 = 0x0052;

    // Peer sends ConnectionRequest(PSM=SDP, remote_cid=0x0001) — must be rejected with 0x0006.
    let mut bad_req = Vec::new();
    bad_req.extend_from_slice(&psm::SDP.to_le_bytes());
    bad_req.extend_from_slice(&0x0001u16.to_le_bytes());
    ctrl.send_acl(wrap_l2cap_acl(
        handle,
        CID_SIGNALING,
        &SignalingCommand::new(sig_codes::CONNECTION_REQUEST, 0x42, bad_req).to_bytes(),
    ))
    .unwrap();

    let rsp_acl = tokio::time::timeout(Duration::from_secs(1), ctrl.recv())
        .await
        .unwrap()
        .unwrap();
    let MockHostTx::Acl(acl) = rsp_acl else {
        panic!("expected L2CAP ConnectionResponse ACL");
    };
    let sig = SignalingCommand::decode_all(&acl.payload[4..])
        .unwrap()
        .remove(0);
    assert_eq!(sig.code, sig_codes::CONNECTION_RESPONSE);
    assert_eq!(sig.identifier, 0x42);
    let result = u16::from_le_bytes([sig.data[4], sig.data[5]]);
    assert_eq!(result, 0x0006); // Invalid Source CID

    // SDP server enforces remote_mtu and rejects max_bytes < 7.
    let sdp = SdpServer::new();
    let mut req = Vec::new();
    req.extend_from_slice(&DataElement::Sequence(vec![DataElement::Uuid16(0x110A)]).encode());
    req.extend_from_slice(&0xFFFFu16.to_be_bytes());
    req.extend_from_slice(&DataElement::Sequence(vec![DataElement::Uint32(0x0000_FFFF)]).encode());
    req.push(0); // continuation len = 0
    let mut pdu = vec![0x06, 0x00, 0x01];
    pdu.extend_from_slice(&(req.len() as u16).to_be_bytes());
    pdu.extend_from_slice(&req);
    let capped = sdp.handle_pdu_with_mtu(&pdu, 48);
    assert!(
        capped.len() <= 48,
        "SDP response {} exceeded 48-byte remote MTU",
        capped.len()
    );

    // max_bytes < 7 must return ErrorResponse(0x0003).
    let mut small_req = Vec::new();
    small_req.extend_from_slice(&DataElement::Sequence(vec![DataElement::Uuid16(0x110A)]).encode());
    small_req.extend_from_slice(&3u16.to_be_bytes());
    small_req
        .extend_from_slice(&DataElement::Sequence(vec![DataElement::Uint32(0x0000_FFFF)]).encode());
    small_req.push(0);
    let mut small_pdu = vec![0x06, 0x00, 0x02];
    small_pdu.extend_from_slice(&(small_req.len() as u16).to_be_bytes());
    small_pdu.extend_from_slice(&small_req);
    let err_rsp = sdp.handle_pdu_with_mtu(&small_pdu, 672);
    assert_eq!(err_rsp[0], 0x01); // ErrorResponse
    assert_eq!(u16::from_be_bytes([err_rsp[5], err_rsp[6]]), 0x0003);

    l2cap.shutdown().await;
    host.shutdown().await;
}

#[test]
fn link_monitor_disabled_afh_mode_does_not_flag_congestion() {
    let health = airbridge_bt::link_monitor::LinkHealthSnapshot {
        handle: 0x0042,
        rssi_dbm: Some(-52),
        link_quality: Some(254),
        afh_enabled: false,
        afh_channel_map: Some([0u8; 10]),
        afh_active_channels: 0,
        acl_latency: airbridge_bt::link_monitor::AclLatencyStats::default(),
    };
    let rf = airbridge_bt::link_monitor::RfHealthSnapshot::from_link_health(&health, false);
    assert_eq!(rf.afh_active_channels, None);
    assert!(!rf.assessment.congested);
}

#[tokio::test]
async fn hci_encryption_key_refresh_complete_re_verifies_and_disconnects_on_weak_or_failed_refresh()
{
    // 1. Parse check for HCI_Encryption_Key_Refresh_Complete (0x30).
    let raw = HciEvent::new(
        events::ENCRYPTION_KEY_REFRESH_COMPLETE,
        vec![0x00, 0x41, 0xF0],
    );
    assert_eq!(
        parse_hci_event(&raw),
        ParsedHciEvent::EncryptionKeyRefreshComplete {
            status: 0x00,
            handle: 0x0041,
        }
    );

    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let handle: u16 = 0x0041;
    encrypt_mock_handle(&host, &mut ctrl, handle).await;
    assert!(host.is_link_encrypted(handle));

    // 2. Key refresh with status 0x00 must clear verified state immediately and require fresh
    //    READ_ENCRYPTION_KEY_SIZE; strong key (16) restores verified state.
    let mut kr_ok = vec![0x00];
    kr_ok.extend_from_slice(&handle.to_le_bytes());
    ctrl.send_event(HciEvent::new(
        events::ENCRYPTION_KEY_REFRESH_COMPLETE,
        kr_ok.clone(),
    ))
    .unwrap();

    let cmd = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Some(MockHostTx::Command(c)) = ctrl.recv().await {
                if c.opcode == opcodes::READ_ENCRYPTION_KEY_SIZE {
                    return c;
                }
            }
        }
    })
    .await
    .expect("EncryptionKeyRefreshComplete(0x00) must issue READ_ENCRYPTION_KEY_SIZE");
    assert!(
        !host.is_link_encrypted(handle),
        "verified state must remain cleared until fresh key-size check completes"
    );

    let mut ret_strong = vec![0x00];
    ret_strong.extend_from_slice(&handle.to_le_bytes());
    ret_strong.push(16);
    ctrl.send_event(ev_command_complete(cmd.opcode, &ret_strong))
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while !host.is_link_encrypted(handle) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("strong 16-byte key refresh should re-verify handle");

    // 3. Key refresh with downgraded key size (7) must fail closed and send HCI_Disconnect(0x05).
    ctrl.send_event(HciEvent::new(
        events::ENCRYPTION_KEY_REFRESH_COMPLETE,
        kr_ok,
    ))
    .unwrap();
    let cmd2 = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Some(MockHostTx::Command(c)) = ctrl.recv().await {
                if c.opcode == opcodes::READ_ENCRYPTION_KEY_SIZE {
                    return c;
                }
            }
        }
    })
    .await
    .expect("expected READ_ENCRYPTION_KEY_SIZE after second key refresh");
    let mut ret_weak = vec![0x00];
    ret_weak.extend_from_slice(&handle.to_le_bytes());
    ret_weak.push(7);
    ctrl.send_event(ev_command_complete(cmd2.opcode, &ret_weak))
        .unwrap();

    let disc_cmd = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Some(MockHostTx::Command(c)) = ctrl.recv().await {
                if c.opcode == opcodes::DISCONNECT {
                    return c;
                }
            }
        }
    })
    .await
    .expect("downgraded key after EncryptionKeyRefreshComplete must trigger HCI_Disconnect");
    assert_eq!(
        u16::from_le_bytes([disc_cmd.params[0], disc_cmd.params[1]]),
        handle
    );
    assert_eq!(disc_cmd.params[2], 0x05);
    assert!(!host.is_link_encrypted(handle));
    ctrl.send_event(ev_command_status(opcodes::DISCONNECT, 0x00))
        .unwrap();

    // 4. Key refresh with non-zero status must clear verified state and immediately send HCI_Disconnect(0x05).
    encrypt_mock_handle(&host, &mut ctrl, handle).await;
    assert!(host.is_link_encrypted(handle));
    let mut kr_err = vec![0x05]; // Authentication Failure
    kr_err.extend_from_slice(&handle.to_le_bytes());
    ctrl.send_event(HciEvent::new(
        events::ENCRYPTION_KEY_REFRESH_COMPLETE,
        kr_err,
    ))
    .unwrap();
    let disc_err = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Some(MockHostTx::Command(c)) = ctrl.recv().await {
                if c.opcode == opcodes::DISCONNECT {
                    return c;
                }
            }
        }
    })
    .await
    .expect("non-zero EncryptionKeyRefreshComplete must trigger HCI_Disconnect");
    assert_eq!(
        u16::from_le_bytes([disc_err.params[0], disc_err.params[1]]),
        handle
    );
    assert_eq!(disc_err.params[2], 0x05);
    assert!(!host.is_link_encrypted(handle));
    ctrl.send_event(ev_command_status(opcodes::DISCONNECT, 0x00))
        .unwrap();

    host.shutdown().await;
}

#[tokio::test]
async fn hci_per_handle_enc_generations_isolate_unrelated_disconnect_and_catch_same_handle_drop() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let h1: u16 = 0x0041;
    let h2: u16 = 0x0042;
    let peer1: BdAddr = "11:11:11:11:11:01".parse().unwrap();
    let peer2: BdAddr = "22:22:22:22:22:02".parse().unwrap();

    // Establish both ACL handles.
    for (h, addr) in [(h1, peer1), (h2, peer2)] {
        let mut cc = vec![0x00];
        cc.extend_from_slice(&h.to_le_bytes());
        cc.extend_from_slice(&addr.to_le_bytes());
        cc.push(0x01); // ACL
        cc.push(0x00);
        ctrl.send_event(HciEvent::new(events::CONNECTION_COMPLETE, cc))
            .unwrap();
    }
    encrypt_mock_handle(&host, &mut ctrl, h1).await;
    encrypt_mock_handle(&host, &mut ctrl, h2).await;

    // 1. Disconnecting unrelated handle h2 while verify_encryption_strength(h1) is in flight
    //    must NOT invalidate h1's verification!
    let verify_h1 = host.verify_encryption_strength(h1);
    let ctrl_h1 = async {
        let cmd = loop {
            if let Some(MockHostTx::Command(c)) = ctrl.recv().await {
                if c.opcode == opcodes::READ_ENCRYPTION_KEY_SIZE {
                    break c;
                }
            }
        };
        // Disconnect unrelated handle h2 mid-verification.
        let mut dc = vec![0x00];
        dc.extend_from_slice(&h2.to_le_bytes());
        dc.push(0x13);
        ctrl.send_event(HciEvent::new(events::DISCONNECTION_COMPLETE, dc))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let mut ret = vec![0x00];
        ret.extend_from_slice(&h1.to_le_bytes());
        ret.push(16);
        ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
            .unwrap();
    };
    let (res1, ()) = tokio::join!(verify_h1, ctrl_h1);
    assert_eq!(
        res1.expect("unrelated handle disconnect must not fail h1 verification"),
        16
    );
    assert!(host.is_link_encrypted(h1));
    assert!(!host.is_link_encrypted(h2));

    // 2. Dropping encryption on the SAME handle h1 while verify_encryption_strength(h1) is in flight
    //    must fail with InvalidState and must NOT re-mark h1 as verified-encrypted.
    let verify_h1_drop = host.verify_encryption_strength(h1);
    let ctrl_drop = async {
        let cmd = loop {
            if let Some(MockHostTx::Command(c)) = ctrl.recv().await {
                if c.opcode == opcodes::READ_ENCRYPTION_KEY_SIZE {
                    break c;
                }
            }
        };
        // Encryption drops on h1 before READ_ENCRYPTION_KEY_SIZE finishes.
        let mut enc_off = vec![0x00];
        enc_off.extend_from_slice(&h1.to_le_bytes());
        enc_off.push(0x00);
        ctrl.send_event(HciEvent::new(events::ENCRYPTION_CHANGE, enc_off))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Reply to READ_ENCRYPTION_KEY_SIZE with 16 bytes — must be rejected due to generation change!
        let mut ret = vec![0x00];
        ret.extend_from_slice(&h1.to_le_bytes());
        ret.push(16);
        ctrl.send_event(ev_command_complete(cmd.opcode, &ret))
            .unwrap();

        // Drain the DISCONNECT triggered by mid-session EncryptionChange(enabled=0).
        if let Ok(Some(MockHostTx::Command(disc))) =
            tokio::time::timeout(Duration::from_secs(1), ctrl.recv()).await
        {
            if disc.opcode == opcodes::DISCONNECT {
                ctrl.send_event(ev_command_status(opcodes::DISCONNECT, 0x00))
                    .unwrap();
            }
        }
    };
    let (res2, ()) = tokio::join!(verify_h1_drop, ctrl_drop);
    assert!(
        matches!(res2, Err(BtError::InvalidState(_))),
        "encryption drop on same handle during verification must return InvalidState, got {res2:?}"
    );
    // 3. Returned handle mismatch in READ_ENCRYPTION_KEY_SIZE must fail closed and disconnect.
    encrypt_mock_handle(&host, &mut ctrl, h1).await;
    let verify_mismatch = host.verify_encryption_strength(h1);
    let ctrl_mismatch = async {
        let cmd = loop {
            if let Some(MockHostTx::Command(c)) = ctrl.recv().await {
                if c.opcode == opcodes::READ_ENCRYPTION_KEY_SIZE {
                    break c;
                }
            }
        };
        let mut wrong_ret = vec![0x00];
        wrong_ret.extend_from_slice(&h2.to_le_bytes()); // mismatched handle!
        wrong_ret.push(16);
        ctrl.send_event(ev_command_complete(cmd.opcode, &wrong_ret))
            .unwrap();
        let disc = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if let Some(MockHostTx::Command(c)) = ctrl.recv().await {
                    if c.opcode == opcodes::DISCONNECT {
                        return c;
                    }
                }
            }
        })
        .await
        .expect("handle mismatch in READ_ENCRYPTION_KEY_SIZE must disconnect handle");
        assert_eq!(u16::from_le_bytes([disc.params[0], disc.params[1]]), h1);
        assert_eq!(disc.params[2], 0x05);
        ctrl.send_event(ev_command_status(opcodes::DISCONNECT, 0x00))
            .unwrap();
    };
    let (res3, ()) = tokio::join!(verify_mismatch, ctrl_mismatch);
    assert!(matches!(res3, Err(BtError::Protocol(_))));
    assert!(!host.is_link_encrypted(h1));

    host.shutdown().await;
}

#[tokio::test]
async fn hci_debug_combination_key_and_unauthorized_link_key_disconnect_active_acl() {
    let ks_path = temp_keys_path("debug_key_disconnect");
    let ks = KeyStore::open(&ks_path).unwrap();
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, Some(ks.clone()), Duration::from_secs(2));
    let peer: BdAddr = "AA:BB:CC:DD:EE:03".parse().unwrap();
    let handle: u16 = 0x0060;

    // Connect peer ACL and mark encrypted.
    let mut cc = vec![0x00];
    cc.extend_from_slice(&handle.to_le_bytes());
    cc.extend_from_slice(&peer.to_le_bytes());
    cc.push(0x01); // ACL
    cc.push(0x00);
    ctrl.send_event(HciEvent::new(events::CONNECTION_COMPLETE, cc))
        .unwrap();
    encrypt_mock_handle(&host, &mut ctrl, handle).await;
    assert!(host.is_link_encrypted(handle));

    // Authorize SSP for peer, then emit Debug Combination Key (0x03).
    host.set_ssp_pairing_target(Some(peer));
    let mut lkn_debug = peer.to_le_bytes().to_vec();
    lkn_debug.extend_from_slice(&[0x33u8; 16]);
    lkn_debug.push(airbridge_bt::hci::LINK_KEY_TYPE_DEBUG_COMBINATION);
    ctrl.send_event(HciEvent::new(events::LINK_KEY_NOTIFICATION, lkn_debug))
        .unwrap();

    let disc = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Some(MockHostTx::Command(c)) = ctrl.recv().await {
                if c.opcode == opcodes::DISCONNECT {
                    return c;
                }
            }
        }
    })
    .await
    .expect("SSP Debug Combination Key (0x03) must disconnect active ACL");
    assert_eq!(u16::from_le_bytes([disc.params[0], disc.params[1]]), handle);
    assert_eq!(disc.params[2], 0x05);
    assert!(!host.is_link_encrypted(handle));
    assert!(ks.get(BdAddr::ZERO, peer).is_none());
    ctrl.send_event(ev_command_status(opcodes::DISCONNECT, 0x00))
        .unwrap();

    // Also verify unauthorized LinkKeyNotification (key_type = 0x04) disconnects active ACL.
    host.set_ssp_pairing_target(None);
    encrypt_mock_handle(&host, &mut ctrl, handle).await;
    assert!(host.is_link_encrypted(handle));

    let mut lkn_unauth = peer.to_le_bytes().to_vec();
    lkn_unauth.extend_from_slice(&[0x44u8; 16]);
    lkn_unauth.push(0x04);
    ctrl.send_event(HciEvent::new(events::LINK_KEY_NOTIFICATION, lkn_unauth))
        .unwrap();

    let disc2 = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Some(MockHostTx::Command(c)) = ctrl.recv().await {
                if c.opcode == opcodes::DISCONNECT {
                    return c;
                }
            }
        }
    })
    .await
    .expect("unauthorized LinkKeyNotification must disconnect active ACL");
    assert_eq!(
        u16::from_le_bytes([disc2.params[0], disc2.params[1]]),
        handle
    );
    assert_eq!(disc2.params[2], 0x05);
    assert!(!host.is_link_encrypted(handle));
    assert!(ks.get(BdAddr::ZERO, peer).is_none());
    ctrl.send_event(ev_command_status(opcodes::DISCONNECT, 0x00))
        .unwrap();

    host.shutdown().await;
    let _ = std::fs::remove_dir_all(ks_path.parent().unwrap());
}

#[tokio::test]
async fn avdtp_one_byte_general_reject_roundtrip_and_get_all_capabilities_fallback() {
    // 1. Unit round-trip for 1-byte AVDTP GeneralReject PDU.
    let gen_rej = AvdtpSignal::new(0x0A, MessageType::GeneralReject, 0, vec![]);
    let wire = gen_rej.to_bytes();
    assert_eq!(wire, vec![(0x0A << 4) | 0x01]);
    let decoded = AvdtpSignal::from_bytes(&wire).expect("1-byte GeneralReject must decode");
    assert_eq!(decoded, gen_rej);
    assert!(AvdtpSignal::from_bytes(&[]).is_err());
    assert!(
        AvdtpSignal::from_bytes(&[(0x0A << 4)]).is_err(),
        "1-byte non-GeneralReject must still be rejected"
    );

    // 2. End-to-end get_all_capabilities fallback when sink returns 1-byte GeneralReject.
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let l2cap = L2capManager::start(host.clone()).await.unwrap();
    let handle = 0x0065u16;
    encrypt_mock_handle(&host, &mut ctrl, handle).await;

    let peer_task = tokio::spawn(async move {
        let peer_cid = 0x0095u16;
        let mut host_cid = 0u16;
        let mut saw_get_all = false;
        let mut saw_get_caps = false;

        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Acl(acl) = msg else { continue };
            let (cid, body) = unwrap_l2cap_acl(&acl);
            if cid == CID_SIGNALING {
                for sig in SignalingCommand::decode_all(&body).unwrap() {
                    match sig.code {
                        sig_codes::CONNECTION_REQUEST => {
                            host_cid = u16::from_le_bytes([sig.data[2], sig.data[3]]);
                            let mut rsp = Vec::new();
                            rsp.extend_from_slice(&peer_cid.to_le_bytes());
                            rsp.extend_from_slice(&host_cid.to_le_bytes());
                            rsp.extend_from_slice(&conn_result::SUCCESS.to_le_bytes());
                            rsp.extend_from_slice(&0u16.to_le_bytes());
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::CONNECTION_RESPONSE,
                                    sig.identifier,
                                    rsp,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();

                            let mut cfg = host_cid.to_le_bytes().to_vec();
                            cfg.extend_from_slice(&0u16.to_le_bytes());
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(sig_codes::CONFIGURATION_REQUEST, 1, cfg)
                                    .to_bytes(),
                            ))
                            .unwrap();
                        }
                        sig_codes::CONFIGURATION_REQUEST => {
                            let mut rsp = host_cid.to_le_bytes().to_vec();
                            rsp.extend_from_slice(&0u16.to_le_bytes());
                            rsp.extend_from_slice(&cfg_result::SUCCESS.to_le_bytes());
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::CONFIGURATION_RESPONSE,
                                    sig.identifier,
                                    rsp,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();
                        }
                        _ => {}
                    }
                }
            } else if cid == peer_cid {
                let sig = AvdtpSignal::from_bytes(&body).unwrap();
                match sig.signal_id {
                    avdtp::signals::GET_ALL_CAPABILITIES => {
                        saw_get_all = true;
                        // Reply with AVDTP 1.2 1-byte GeneralReject PDU!
                        let one_byte = vec![((sig.tx_label & 0x0F) << 4) | 0x01];
                        ctrl.send_acl(wrap_l2cap_acl(handle, host_cid, &one_byte))
                            .unwrap();
                    }
                    avdtp::signals::GET_CAPABILITIES => {
                        saw_get_caps = true;
                        let caps = ServiceCapability::encode_list(&[
                            ServiceCapability::media_transport(),
                            ServiceCapability::sbc_codec(2, 53),
                        ]);
                        let rsp = AvdtpSignal::new(
                            sig.tx_label,
                            MessageType::ResponseAccept,
                            avdtp::signals::GET_CAPABILITIES,
                            caps,
                        );
                        ctrl.send_acl(wrap_l2cap_acl(handle, host_cid, &rsp.to_bytes()))
                            .unwrap();
                        break;
                    }
                    _ => {}
                }
            }
        }
        (saw_get_all, saw_get_caps)
    });

    let avdtp = AvdtpSession::connect(&l2cap, handle, None).await.unwrap();
    let caps = avdtp.get_all_capabilities(1).await.unwrap();
    assert_eq!(caps.codec, Some(AudioCodec::Sbc));
    let (saw_get_all, saw_get_caps) = peer_task.await.unwrap();
    assert!(saw_get_all);
    assert!(saw_get_caps);

    avdtp.shutdown().await;
    l2cap.shutdown().await;
    host.shutdown().await;
}

/// Transport wrapper that can deterministically pause `send_acl` on a oneshot gate so tests can
/// overflow `HciHost`'s broadcast event channel while `spawn_l2cap_rx_loop` is blocked.
struct GatedAclTransport {
    inner: Arc<MemoryTransport>,
    gate: Arc<tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>>,
    entered: Arc<tokio::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>>,
}

impl HciTransport for GatedAclTransport {
    fn info(&self) -> airbridge_bt::TransportInfo {
        self.inner.info()
    }

    fn send_command(&self, cmd: HciCommand) -> BoxFuture<'_, airbridge_bt::BtResult<()>> {
        self.inner.send_command(cmd)
    }

    fn send_acl(&self, pkt: HciAclPacket) -> BoxFuture<'_, airbridge_bt::BtResult<()>> {
        let inner = self.inner.clone();
        let gate = self.gate.clone();
        let entered = self.entered.clone();
        Box::pin(async move {
            let maybe_rx = gate.lock().await.take();
            if let Some(rx) = maybe_rx {
                if let Some(tx) = entered.lock().await.take() {
                    let _ = tx.send(());
                }
                let _ = rx.await;
            }
            inner.send_acl(pkt).await
        })
    }

    fn recv(&self) -> BoxFuture<'_, airbridge_bt::BtResult<HciRxPacket>> {
        self.inner.recv()
    }
}

#[tokio::test]
async fn l2cap_connection_complete_and_lagged_epoch_reconciliation_evict_stale_channels() {
    let (mem, mut ctrl) = MemoryTransport::pair();
    let gate = Arc::new(tokio::sync::Mutex::new(None));
    let entered = Arc::new(tokio::sync::Mutex::new(None));
    let transport: Arc<dyn HciTransport> = Arc::new(GatedAclTransport {
        inner: mem,
        gate: gate.clone(),
        entered: entered.clone(),
    });
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let l2cap = L2capManager::start(host.clone()).await.unwrap();
    let handle: u16 = 0x0071;
    let peer: BdAddr = "AA:BB:CC:DD:EE:71".parse().unwrap();

    // Helper to open an inbound SDP channel on `handle`.
    let mut sdp_rx = l2cap.register_server(psm::SDP, DEFAULT_L2CAP_MTU).await;

    let open_sdp_channel = |ctrl: &mut MockControllerEndpoint, peer_cid: u16| {
        let mut req = Vec::new();
        req.extend_from_slice(&psm::SDP.to_le_bytes());
        req.extend_from_slice(&peer_cid.to_le_bytes());
        ctrl.send_acl(wrap_l2cap_acl(
            handle,
            CID_SIGNALING,
            &SignalingCommand::new(sig_codes::CONNECTION_REQUEST, 1, req).to_bytes(),
        ))
        .unwrap();
    };

    // --- Part A: Direct ConnectionComplete reusing the handle evicts stale channels ---
    let mut cc1 = vec![0x00];
    cc1.extend_from_slice(&handle.to_le_bytes());
    cc1.extend_from_slice(&peer.to_le_bytes());
    cc1.push(0x01);
    cc1.push(0x00);
    ctrl.send_event(HciEvent::new(events::CONNECTION_COMPLETE, cc1.clone()))
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while host.handle_connection_epoch(handle).is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let epoch1 = host.handle_connection_epoch(handle).unwrap();

    open_sdp_channel(&mut ctrl, 0x0082);
    let ch1 = tokio::time::timeout(Duration::from_secs(2), async {
        let mut hcid = 0u16;
        let accept_fut = sdp_rx.recv();
        tokio::pin!(accept_fut);
        loop {
            tokio::select! {
                ch = &mut accept_fut => return ch.unwrap(),
                msg = ctrl.recv() => {
                    if let Some(MockHostTx::Acl(acl)) = msg {
                        let (cid, body) = unwrap_l2cap_acl(&acl);
                        if cid == CID_SIGNALING {
                            for sig in SignalingCommand::decode_all(&body).unwrap() {
                                match sig.code {
                                    sig_codes::CONNECTION_RESPONSE => {
                                        hcid = u16::from_le_bytes([sig.data[0], sig.data[1]]);
                                    }
                                    sig_codes::CONFIGURATION_REQUEST => {
                                        let mut rsp = hcid.to_le_bytes().to_vec();
                                        rsp.extend_from_slice(&0u16.to_le_bytes());
                                        rsp.extend_from_slice(&cfg_result::SUCCESS.to_le_bytes());
                                        ctrl.send_acl(wrap_l2cap_acl(
                                            handle,
                                            CID_SIGNALING,
                                            &SignalingCommand::new(
                                                sig_codes::CONFIGURATION_RESPONSE,
                                                sig.identifier,
                                                rsp,
                                            )
                                            .to_bytes(),
                                        ))
                                        .unwrap();
                                        let mut cfg = hcid.to_le_bytes().to_vec();
                                        cfg.extend_from_slice(&0u16.to_le_bytes());
                                        ctrl.send_acl(wrap_l2cap_acl(
                                            handle,
                                            CID_SIGNALING,
                                            &SignalingCommand::new(sig_codes::CONFIGURATION_REQUEST, 3, cfg).to_bytes(),
                                        ))
                                        .unwrap();
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
        }
    })
    .await
    .unwrap();

    // Emit fresh ConnectionComplete reusing `handle` without DisconnectionComplete.
    ctrl.send_event(HciEvent::new(events::CONNECTION_COMPLETE, cc1.clone()))
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), ch1.recv())
            .await
            .expect("ch1.recv should close promptly on ConnectionComplete handle reuse")
            .is_none(),
        "stale channel must be evicted on ConnectionComplete"
    );
    let epoch2 = host.handle_connection_epoch(handle).unwrap();
    assert!(epoch2 > epoch1);

    // --- Part B: Lagged HCI event loop reconciling disconnect + handle reuse via epoch ---
    open_sdp_channel(&mut ctrl, 0x0083);
    let ch2 = tokio::time::timeout(Duration::from_secs(2), async {
        let mut hcid = 0u16;
        let accept_fut = sdp_rx.recv();
        tokio::pin!(accept_fut);
        loop {
            tokio::select! {
                ch = &mut accept_fut => return ch.unwrap(),
                msg = ctrl.recv() => {
                    if let Some(MockHostTx::Acl(acl)) = msg {
                        let (cid, body) = unwrap_l2cap_acl(&acl);
                        if cid == CID_SIGNALING {
                            for sig in SignalingCommand::decode_all(&body).unwrap() {
                                match sig.code {
                                    sig_codes::CONNECTION_RESPONSE => {
                                        hcid = u16::from_le_bytes([sig.data[0], sig.data[1]]);
                                    }
                                    sig_codes::CONFIGURATION_REQUEST => {
                                        let mut rsp = hcid.to_le_bytes().to_vec();
                                        rsp.extend_from_slice(&0u16.to_le_bytes());
                                        rsp.extend_from_slice(&cfg_result::SUCCESS.to_le_bytes());
                                        ctrl.send_acl(wrap_l2cap_acl(
                                            handle,
                                            CID_SIGNALING,
                                            &SignalingCommand::new(
                                                sig_codes::CONFIGURATION_RESPONSE,
                                                sig.identifier,
                                                rsp,
                                            )
                                            .to_bytes(),
                                        ))
                                        .unwrap();
                                        let mut cfg = hcid.to_le_bytes().to_vec();
                                        cfg.extend_from_slice(&0u16.to_le_bytes());
                                        ctrl.send_acl(wrap_l2cap_acl(
                                            handle,
                                            CID_SIGNALING,
                                            &SignalingCommand::new(sig_codes::CONFIGURATION_REQUEST, 4, cfg).to_bytes(),
                                        ))
                                        .unwrap();
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
        }
    })
    .await
    .unwrap();

    // Arm the send_acl gate and send an ECHO_REQUEST so spawn_l2cap_rx_loop blocks inside send_acl.
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    *gate.lock().await = Some(release_rx);
    *entered.lock().await = Some(entered_tx);

    ctrl.send_acl(wrap_l2cap_acl(
        handle,
        CID_SIGNALING,
        &SignalingCommand::new(sig_codes::ECHO_REQUEST, 0x77, vec![0xAA]).to_bytes(),
    ))
    .unwrap();
    tokio::time::timeout(Duration::from_secs(1), entered_rx)
        .await
        .expect("spawn_l2cap_rx_loop should block on ECHO_RESPONSE send_acl")
        .unwrap();

    // While L2CAP RX loop is blocked, disconnect + reuse `handle` and overflow the 256-slot broadcast buffer!
    let mut dc = vec![0x00];
    dc.extend_from_slice(&handle.to_le_bytes());
    dc.push(0x13);
    ctrl.send_event(HciEvent::new(events::DISCONNECTION_COMPLETE, dc))
        .unwrap();
    ctrl.send_event(HciEvent::new(events::CONNECTION_COMPLETE, cc1))
        .unwrap();
    for _ in 0..300 {
        ctrl.send_event(HciEvent::new(events::HARDWARE_ERROR, vec![0x01]))
            .unwrap();
    }

    // Wait until HciHost has processed the new ConnectionComplete (epoch3 > epoch2).
    tokio::time::timeout(Duration::from_secs(1), async {
        while host.handle_connection_epoch(handle).unwrap_or(0) <= epoch2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    // Release the gate — spawn_l2cap_rx_loop observes RecvError::Lagged and reconciles epochs!
    let _ = release_tx.send(());
    assert!(
        tokio::time::timeout(Duration::from_secs(1), ch2.recv())
            .await
            .expect("lagged epoch reconciliation must evict stale channel on reused handle")
            .is_none(),
        "ch2 must be closed after handle disconnect + reuse during HCI event lag"
    );

    l2cap.shutdown().await;
    host.shutdown().await;
}

#[tokio::test]
async fn avrcp_ipid_response_fails_waiter_and_unmatched_register_notification_ignored() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::with_timeout(transport, None, Duration::from_secs(2));
    let l2cap = L2capManager::start(host.clone()).await.unwrap();
    let handle = 0x0075u16;
    encrypt_mock_handle(&host, &mut ctrl, handle).await;
    let peer_cid = 0x00D0u16;

    let peer_task = tokio::spawn(async move {
        let mut host_cid = 0u16;
        let mut cmd_count = 0usize;
        while let Some(msg) = ctrl.recv().await {
            let MockHostTx::Acl(acl) = msg else { continue };
            let (cid, body) = unwrap_l2cap_acl(&acl);
            if cid == CID_SIGNALING {
                for sig in SignalingCommand::decode_all(&body).unwrap() {
                    match sig.code {
                        sig_codes::CONNECTION_REQUEST => {
                            host_cid = u16::from_le_bytes([sig.data[2], sig.data[3]]);
                            let mut rsp = Vec::new();
                            rsp.extend_from_slice(&peer_cid.to_le_bytes());
                            rsp.extend_from_slice(&host_cid.to_le_bytes());
                            rsp.extend_from_slice(&conn_result::SUCCESS.to_le_bytes());
                            rsp.extend_from_slice(&0u16.to_le_bytes());
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::CONNECTION_RESPONSE,
                                    sig.identifier,
                                    rsp,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();
                            let mut cfg = host_cid.to_le_bytes().to_vec();
                            cfg.extend_from_slice(&0u16.to_le_bytes());
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(sig_codes::CONFIGURATION_REQUEST, 1, cfg)
                                    .to_bytes(),
                            ))
                            .unwrap();
                        }
                        sig_codes::CONFIGURATION_REQUEST => {
                            let mut rsp = host_cid.to_le_bytes().to_vec();
                            rsp.extend_from_slice(&0u16.to_le_bytes());
                            rsp.extend_from_slice(&cfg_result::SUCCESS.to_le_bytes());
                            ctrl.send_acl(wrap_l2cap_acl(
                                handle,
                                CID_SIGNALING,
                                &SignalingCommand::new(
                                    sig_codes::CONFIGURATION_RESPONSE,
                                    sig.identifier,
                                    rsp,
                                )
                                .to_bytes(),
                            ))
                            .unwrap();
                        }
                        _ => {}
                    }
                }
            } else if cid == peer_cid {
                let f = AvctpFrame::from_bytes(&body).unwrap();
                cmd_count += 1;
                if cmd_count == 1 {
                    // Reply with AVCTP IPID=1 (empty payload) — must fail pending waiter immediately!
                    let ipid_rsp = AvctpFrame {
                        tx_label: f.tx_label,
                        is_response: true,
                        ipid: true,
                        pid: PID_AVRCP,
                        avc_payload: vec![],
                    };
                    ctrl.send_acl(wrap_l2cap_acl(handle, host_cid, &ipid_rsp.to_bytes()))
                        .unwrap();

                    // Also send an unsolicited REGISTER_NOTIFICATION(CHANGED) with an unmatched tx_label
                    // — must NOT emit AvrcpEvent::VolumeChanged!
                    let spoof = AvctpFrame {
                        tx_label: (f.tx_label + 5) & 0x0F,
                        is_response: true,
                        ipid: false,
                        pid: PID_AVRCP,
                        avc_payload: avrcp::encode_vendor_dependent(
                            avrcp::ctype::CHANGED,
                            avrcp::pdu::REGISTER_NOTIFICATION,
                            &[avrcp::event_id::VOLUME_CHANGED, 0x7F],
                        ),
                    };
                    ctrl.send_acl(wrap_l2cap_acl(handle, host_cid, &spoof.to_bytes()))
                        .unwrap();
                    break;
                }
            }
        }
    });

    let avrcp = AvrcpSession::connect(&l2cap, handle, 0x30).await.unwrap();
    let mut ev_rx = avrcp.take_event_receiver().await.unwrap();

    // IPID response must fail immediately with ChannelClosed (not wait for 5s timeout).
    let res = tokio::time::timeout(Duration::from_secs(1), avrcp.register_volume_changed())
        .await
        .expect("IPID response must wake waiter immediately without waiting for AVRCP_TIMEOUT");
    assert!(matches!(res, Err(BtError::ChannelClosed(_))));

    peer_task.await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        ev_rx.try_recv().is_err(),
        "unmatched REGISTER_NOTIFICATION response must not emit VolumeChanged"
    );

    avrcp.shutdown().await;
    l2cap.shutdown().await;
    host.shutdown().await;
}

#[tokio::test]
async fn acl_flow_control_caps_inflight_and_releases_on_completion_disconnect_and_timeout() {
    let (transport, mut ctrl) = MemoryTransport::pair();
    let host = HciHost::new(transport, None);
    host.set_acl_flow_control(true);
    host.set_acl_flow_control_timeout(Duration::from_millis(80));

    // Respond to Read_Buffer_Size with total_acl_packets = 2.
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let ctrl_task = tokio::spawn(async move {
        if let Some(MockHostTx::Command(cmd)) = ctrl.recv().await {
            assert_eq!(cmd.opcode, opcodes::READ_BUFFER_SIZE);
            ctrl.send_event(ev_command_complete(
                opcodes::READ_BUFFER_SIZE,
                &[0x00, 0xFD, 0x03, 0x40, 0x02, 0x00, 0x00, 0x00],
            ))
            .unwrap();
        }
        let _ = done_tx.send(ctrl);
    });
    let buf = host.read_buffer_size().await.unwrap();
    assert_eq!(buf.total_acl_packets, 2);
    ctrl_task.await.unwrap();
    let ctrl = done_rx.await.unwrap();

    let handle: u16 = 0x0081;
    // First 2 sends consume all 2 controller credits immediately.
    host.send_acl(handle, PacketBoundaryFlag::FirstNonFlushable, vec![1, 2])
        .await
        .unwrap();
    host.send_acl(handle, PacketBoundaryFlag::FirstNonFlushable, vec![3, 4])
        .await
        .unwrap();
    assert_eq!(host.acl_credits_in_flight(), (2, 2));

    // 3rd send must block until Number_Of_Completed_Packets returns 1 credit.
    let host_sender = host.clone();
    let send3 = tokio::spawn(async move {
        host_sender
            .send_acl(handle, PacketBoundaryFlag::FirstNonFlushable, vec![5, 6])
            .await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        !send3.is_finished(),
        "3rd ACL send must wait while 2/2 controller credits are in flight"
    );

    // Return 1 credit via HCI_Number_Of_Completed_Packets (event 0x13).
    ctrl.send_event(HciEvent::new(
        events::NUMBER_OF_COMPLETED_PACKETS,
        vec![0x01, (handle & 0xFF) as u8, (handle >> 8) as u8, 0x01, 0x00],
    ))
    .unwrap();
    send3
        .await
        .unwrap()
        .expect("3rd send should unblock on completion");
    assert_eq!(host.acl_credits_in_flight(), (2, 2));

    // With 2/2 credits stuck and no completions arriving, 4th send times out cleanly.
    let err = host
        .send_acl(handle, PacketBoundaryFlag::FirstNonFlushable, vec![7, 8])
        .await
        .unwrap_err();
    assert!(
        matches!(err, BtError::Timeout(_)),
        "expected credit exhaustion Timeout, got {err:?}"
    );
    assert_eq!(host.acl_credits_in_flight(), (2, 2));

    // DisconnectionComplete releases all credits held by the dropped handle.
    ctrl.send_event(HciEvent::new(
        events::DISCONNECTION_COMPLETE,
        vec![
            0x00, // status OK
            (handle & 0xFF) as u8,
            (handle >> 8) as u8,
            0x08, // Connection Timeout
        ],
    ))
    .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(host.acl_credits_in_flight(), (0, 2));

    // Fresh handle 0x0080 can now send immediately.
    host.send_acl(0x0080, PacketBoundaryFlag::FirstNonFlushable, vec![9, 10])
        .await
        .unwrap();
    assert_eq!(host.acl_credits_in_flight(), (1, 2));

    host.shutdown().await;
}
