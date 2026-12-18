//! Clean-room pure-Rust Bluetooth Classic & BLE host stack (`airbridge-bt`).
//!
//! Zero GPL crates, zero Python, zero C `libusb` or BlueZ bindings — built natively
//! on `nusb` + `tokio` for Windows, Linux, and macOS.
//!
//! ## Modules
//! - [`transport`]: Object-safe [`HciTransport`] trait + deterministic in-memory [`MemoryTransport`]
//! - [`usb_check`]: USB topology / USB 2.0 vs 3.x / Barrot-UGREEN-Pico adapter inspection
//! - [`usb_hci`]: Pure-Rust `nusb` USB HCI transport with Barrot `33FA:0012` event-trimming quirk
//! - [`hci`]: HCI command/event dispatcher, SSP Just Works, incoming connection adoption, idle-only BLE passive scan
//! - [`keystore`]: Atomic JSON link-key store keyed by `(local_adapter, peer)` BD_ADDR
//! - [`l2cap`]: L2CAP Classic signaling, MTU & AirPods Flush Timeout (`0x02`) acceptance, ACL fragmentation/reassembly
//! - [`sdp`]: Minimal SDP server (`PSM 0x0001`) serving A2DP Source (`0x110A`), AVRCP Controller (`0x110E`), AVRCP Target (`0x110C`)
//! - [`avdtp`]: AVDTP 1.3 Source (`PSM 0x0019`), `DelayReport` handling, and RTP framing (SBC / AAC / Apple AAC-ELD)
//! - [`avrcp`]: AVRCP 1.6 (`PSM 0x0017`) `SetAbsoluteVolume`, `RegisterNotification(VolumeChanged)`, and `PassThrough`
//! - [`imu`]: Optional AACP `PSM 0x1001` IMU (`devmotion6`) & native H2 Head Gesture stream manager (OFF by default)
//! - [`link_monitor`]: Rolling 250-packet ACL latency tracker (`p50`/`p95`/`max` ms) + RSSI/AFH/Link Quality & `RfHealthSnapshot`

pub mod avdtp;
pub mod avrcp;
pub mod error;
pub mod hci;
pub mod imu;
pub mod keystore;
pub mod l2cap;
pub mod link_monitor;
pub mod sdp;
pub mod transport;
pub mod types;
pub mod usb_check;
pub mod usb_hci;

pub use avdtp::{
    AudioCodec, AvdtpSession, AvdtpStreamState, DelayReportInfo, EldRtpMode, RtpFramer,
};
pub use avrcp::{AvrcpEvent, AvrcpSession, KeyState, PassThroughOp};
pub use error::{BtError, BtResult};
pub use hci::{
    BleAdvReport, BleScanMode, ClassicActivityState, ConnectionInfo, HciHost,
    IncomingAdoptionPolicy, InquiryDevice, LinkPolicy, ParsedHciEvent, ScanEnable,
};
pub use imu::{ImuBandwidthStats, ImuConfig, ImuSample, ImuStreamManager};
pub use keystore::{KeyStore, KnownHeadsetRecord, LinkKeyRecord};
pub use l2cap::{L2capChannel, L2capConfigOption, L2capManager};
pub use link_monitor::{AclLatencyStats, LinkHealthSnapshot, LinkMonitor, RfHealthSnapshot};
pub use sdp::SdpServer;
pub use transport::{
    HciAclPacket, HciCommand, HciEvent, HciRxPacket, HciTransport, MemoryTransport,
    MockControllerEndpoint, PacketBoundaryFlag, TransportInfo,
};
pub use types::{BdAddr, LinkKey};
pub use usb_check::{
    adapter_incompatibility_reason_for_ids, adapter_support_tier_for_ids,
    airpods_name_supports_5ghz_hrb, airpods_pid_supports_5ghz_hrb, classify_usb_airpods,
    controller_chipset_supports_5ghz_hrb, detect_usb_airpods, inspect_usb_topology, is_usb_airpods,
    usb_adapter_radio_band_capability, AdapterKind, AdapterSupportTier, RadioBandCapability,
    UsbAdapterInfo, UsbAirPodsInfo, UsbTopologyReport, UsbWarning, UsbWarningKind,
    PID_AIRPODS_MAX_2_USBC, PID_AIRPODS_MAX_USBC, VID_APPLE,
};
pub use usb_hci::{AclReassembler, EventReassembler, UsbHciConfig, UsbHciTransport};
