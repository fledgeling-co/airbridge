//! USB topology, USB 2.0 vs 3.x RF-interference check, and Bluetooth / Pico 2 W adapter inspection.

use crate::error::{BtError, BtResult};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Barrot Technology USB Vendor ID (common BT 5.3 / 5.4 nano dongles).
pub const VID_BARROT: u16 = 0x33FA;
/// Barrot PID used by the UGREEN Bluetooth 5.4 USB adapter (CM748).
pub const PID_BARROT_BT53: u16 = 0x0010;
/// Barrot PID used by the UGREEN Bluetooth 6.0 USB adapter (CM748, item 75073); exhibits the
/// Interrupt IN trailing-byte quirk.
pub const PID_BARROT_BT54: u16 = 0x0012;

/// UGREEN USB Vendor ID.
pub const VID_UGREEN: u16 = 0x2B89;
/// Realtek USB Vendor ID (used in many UGREEN / TP-Link BT 5.3/5.4 adapters).
pub const VID_REALTEK: u16 = 0x0BDA;
/// Cambridge Silicon Radio (CSR8510) USB Vendor ID.
pub const VID_CSR: u16 = 0x0A12;
/// Intel Wireless Bluetooth USB Vendor ID.
pub const VID_INTEL: u16 = 0x8087;
/// MediaTek Inc. USB Vendor ID (MT7921/MT7922/MT7925 Wi-Fi+BT combo modules).
pub const VID_MEDIATEK: u16 = 0x0E8D;
/// Qualcomm Atheros Communications USB Vendor ID (QCA/WCN Wi-Fi+BT combo modules).
pub const VID_QUALCOMM_ATHEROS: u16 = 0x0CF3;
/// Foxconn / Hon Hai Precision Industry USB Vendor ID (OEM motherboard/laptop combo modules, e.g. `0489:E0E2`).
pub const VID_FOXCONN: u16 = 0x0489;
/// IMC Networks / AzureWave USB Vendor ID (integrated M.2 laptop/motherboard Bluetooth modules).
pub const VID_IMC_NETWORKS: u16 = 0x13D3;
/// Lite-On Technology USB Vendor ID (integrated M.2 laptop/motherboard Bluetooth modules).
pub const VID_LITEON: u16 = 0x04CA;

/// Raspberry Pi Pico 2 W GamePods USB Audio+HID dongle VID/PIDs.
pub const VID_PICO: u16 = 0xCAFE;
pub const PID_PICO_PRIMARY: u16 = 0x4015;
pub const PID_PICO_ALT: u16 = 0x4005;

/// Apple Inc. USB Vendor ID (used by USB-C wired AirPods Max audio).
pub const VID_APPLE: u16 = 0x05AC;
/// AirPods Max (USB-C, H1) USB Audio Product ID.
pub const PID_AIRPODS_MAX_USBC: u16 = 0x110C;
/// AirPods Max 2 (USB-C, H2) USB Audio Product ID (`AirPods Max USB Audio`).
pub const PID_AIRPODS_MAX_2_USBC: u16 = 0x1117;

/// Standard USB Audio Class code (`0x01`).
pub const USB_CLASS_AUDIO: u8 = 0x01;

/// Standard USB Wireless Controller / RF / Bluetooth Primary Controller class triple.
pub const USB_CLASS_WIRELESS: u8 = 0xE0;
pub const USB_SUBCLASS_RF: u8 = 0x01;
pub const USB_PROTOCOL_BLUETOOTH: u8 = 0x01;

/// Returns `true` if the given USB VID:PID requires the Barrot Interrupt IN
/// trailing-byte packet-boundary trim quirk.
pub const fn needs_barrot_event_trim(vendor_id: u16, product_id: u16) -> bool {
    vendor_id == VID_BARROT && matches!(product_id, PID_BARROT_BT53 | PID_BARROT_BT54)
}

/// Returns `true` if the given USB VID:PID identifies a Pico 2 W GamePods / USBPods hardware dongle.
pub const fn is_pico_dongle(vendor_id: u16, product_id: u16) -> bool {
    airbridge_protocol::pico::is_pico_device(vendor_id, product_id)
}

/// Compatibility tier of a detected USB Bluetooth or GamePods adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterSupportTier {
    /// Verified and supported by GamePods (Pico 2 W, Barrot `33FA:0010`/`0012`, verified UGREEN `2B89:8761`/`8771`).
    Supported,
    /// Detected USB Bluetooth HCI adapter that GamePods has not verified yet; user can opt in to try it.
    #[default]
    Unsupported,
    /// Blacklisted / known-incompatible device (built-in motherboard/laptop combo modules or
    /// controllers requiring proprietary kernel firmware loaders).
    Incompatible,
}

/// Wireless RF band capability of a Bluetooth host controller or USB adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RadioBandCapability {
    /// Standard 2.4 GHz Bluetooth ISM band only (all current off-the-shelf USB BT dongles & Pico 2 W).
    #[default]
    Ism24GhzOnly,
    /// Apple / Broadcom dual-band combo silicon capable of Apple's proprietary 5 GHz High-Rate Band (`HRB UNII-3`).
    AppleHrb5Ghz,
}

/// Returns `true` for Apple AirPods models whose H2+ dual-band radio supports Apple's 5 GHz
/// High-Rate Band (`HRB UNII-3`) when paired with a compatible 5 GHz host radio.
#[must_use]
pub const fn airpods_pid_supports_5ghz_hrb(pid: u16) -> bool {
    matches!(
        pid,
        0x2024 // AirPods Pro 2 (USB-C)
            | 0x2027 // AirPods Pro 3
            | 0x202D // AirPods Max 2 (Bluetooth)
            | 0x202F // AirPods Max 2 (USB-C)
            | 0x2035 // AirPods Max 3 / next-gen over-ear
    )
}

/// Best-effort check for whether an AirPods model name corresponds to a 5 GHz HRB-capable headset
/// when an explicit Apple Bluetooth PID is unavailable.
#[must_use]
pub fn airpods_name_supports_5ghz_hrb(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("airpods pro 3")
        || lower.contains("airpods pro #3")
        || lower.contains("airpods pro 2 (usb-c)")
        || lower.contains("airpods max 2")
        || lower.contains("airpods max 3")
        || lower.contains("airpods max #3")
}

/// Returns `true` for Apple Silicon Broadcom/Apple dual-band Bluetooth combo chipsets that
/// implement Apple's 5 GHz High-Rate Band (`HRB UNII-3`, `hrbChangeConnectionBand VSC`).
#[must_use]
pub fn controller_chipset_supports_5ghz_hrb(chipset: &str) -> bool {
    let compact: String = chipset
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    compact.starts_with("BCM4387")
        || compact.starts_with("BCM4388")
        || compact.starts_with("BCM4389")
        || compact.starts_with("BCM439")
        || compact.starts_with("APPLEN1")
        || compact.starts_with("APPLEW")
}

/// Classifies the 5 GHz radio-band capability of a USB Bluetooth adapter by VID:PID.
/// All standard off-the-shelf USB Bluetooth dongles (Barrot, Realtek, CSR, Actions) and
/// Raspberry Pi Pico 2 W (`CYW43439`) have 2.4 GHz-only RF front-ends.
#[must_use]
pub const fn usb_adapter_radio_band_capability(
    vendor_id: u16,
    _product_id: u16,
) -> RadioBandCapability {
    let _ = vendor_id;
    RadioBandCapability::Ism24GhzOnly
}

/// Returns `true` for Realtek integrated M.2 motherboard/laptop Wi-Fi+Bluetooth combo PIDs
/// (distinct from standalone USB Bluetooth dongles such as RTL8761B `0BDA:8771`).
const fn is_realtek_onboard_combo_pid(product_id: u16) -> bool {
    matches!(
        product_id,
        0x0852 | 0x885C | 0xB009
            ..=0xB00F
                | 0xB852
                | 0xB85B
                | 0xB85C
                | 0xC123
                | 0xC821
                | 0xC822
                | 0xC82C
                | 0xC85B
                | 0xD723
    )
}

/// Returns a human-readable incompatibility reason when a USB Bluetooth controller is explicitly
/// blacklisted as known incompatible with GamePods' direct user-space USB HCI stack.
pub const fn adapter_incompatibility_reason_for_ids(
    vendor_id: u16,
    product_id: u16,
) -> Option<&'static str> {
    if is_pico_dongle(vendor_id, product_id) {
        return None;
    }
    match vendor_id {
        VID_INTEL => Some(
            "Built-in Intel Bluetooth needs system firmware loading, so GamePods can’t take direct control of it.",
        ),
        VID_MEDIATEK => Some(
            "MediaTek Wi-Fi/Bluetooth combo chips need proprietary firmware, so GamePods can’t take direct control.",
        ),
        VID_QUALCOMM_ATHEROS => Some(
            "Qualcomm/Atheros Bluetooth chips need proprietary firmware, so GamePods can’t take direct control.",
        ),
        VID_APPLE => Some(
            "Built-in Apple Bluetooth hardware is managed exclusively by macOS.",
        ),
        VID_FOXCONN if (product_id & 0xFE00) == 0xE000 => Some(
            "Built-in Foxconn/MediaTek motherboard Bluetooth needs proprietary firmware, so GamePods can’t take direct control.",
        ),
        VID_IMC_NETWORKS | VID_LITEON => Some(
            "Built-in motherboard Bluetooth combo modules need proprietary firmware, so GamePods can’t take direct control.",
        ),
        VID_REALTEK if is_realtek_onboard_combo_pid(product_id) => Some(
            "Built-in Realtek Wi-Fi/Bluetooth combo cards need proprietary firmware and stay reserved for your system.",
        ),
        _ => None,
    }
}

/// Classifies a detected Bluetooth/Pico USB VID:PID as [`AdapterSupportTier::Supported`],
/// [`AdapterSupportTier::Unsupported`] (untested, user-tryable), or [`AdapterSupportTier::Incompatible`] (blacklisted).
pub const fn adapter_support_tier_for_ids(vendor_id: u16, product_id: u16) -> AdapterSupportTier {
    if is_pico_dongle(vendor_id, product_id) {
        return AdapterSupportTier::Supported;
    }
    if adapter_incompatibility_reason_for_ids(vendor_id, product_id).is_some() {
        return AdapterSupportTier::Incompatible;
    }
    let is_verified_usb_hci = needs_barrot_event_trim(vendor_id, product_id)
        || (vendor_id == VID_UGREEN && matches!(product_id, 0x8761 | 0x8771));
    if is_verified_usb_hci {
        AdapterSupportTier::Supported
    } else {
        AdapterSupportTier::Unsupported
    }
}

/// Returns `true` if the given Apple USB device is a wired USB-C AirPods audio headset.
pub fn is_usb_airpods(
    vendor_id: u16,
    product_id: u16,
    product_string: Option<&str>,
    has_audio_interface: bool,
) -> bool {
    if vendor_id != VID_APPLE {
        return false;
    }
    if matches!(product_id, PID_AIRPODS_MAX_USBC | PID_AIRPODS_MAX_2_USBC) {
        return true;
    }
    has_audio_interface
        && product_string
            .map(|s| s.to_ascii_lowercase().contains("airpods"))
            .unwrap_or(false)
}

/// Maps a wired Apple USB AirPods product ID / string to `(apple_bt_model_pid, model_name, is_over_ear)`.
#[must_use]
pub fn classify_usb_airpods(
    product_id: u16,
    product_string: Option<&str>,
) -> (u16, &'static str, bool) {
    match product_id {
        PID_AIRPODS_MAX_2_USBC => (0x202F, "AirPods Max 2", true),
        PID_AIRPODS_MAX_USBC => (0x201F, "AirPods Max (USB-C)", true),
        _ => {
            let lower = product_string.unwrap_or("").to_ascii_lowercase();
            if lower.contains("max 3") {
                (0x2035, "AirPods Max 3", true)
            } else if lower.contains("max 2") {
                (0x202F, "AirPods Max 2", true)
            } else {
                (0x201F, "AirPods Max (USB-C)", true)
            }
        }
    }
}

/// Metadata for a wired USB-C AirPods audio headset (e.g., AirPods Max 2 `05AC:1117`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbAirPodsInfo {
    pub vendor_id: u16,
    pub product_id: u16,
    pub vid_pid: String,
    pub product_name: String,
    pub model_name: String,
    pub model_pid: u16,
    pub is_over_ear: bool,
    pub serial_number: Option<String>,
    pub bus_id: String,
    pub speed: UsbSpeed,
}

/// Negotiated USB link speed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbSpeed {
    Low,
    Full,
    High,
    Super,
    SuperPlus,
    Unknown,
}

impl UsbSpeed {
    /// Returns `true` for USB 3.x SuperSpeed (5 Gbps / 10+ Gbps).
    pub const fn is_usb3(self) -> bool {
        matches!(self, Self::Super | Self::SuperPlus)
    }

    /// Returns `true` for USB 1.x/2.0 speeds (1.5 / 12 / 480 Mbps).
    pub const fn is_usb2_or_lower(self) -> bool {
        matches!(self, Self::Low | Self::Full | Self::High)
    }
}

impl From<Option<nusb::Speed>> for UsbSpeed {
    fn from(speed: Option<nusb::Speed>) -> Self {
        match speed {
            Some(nusb::Speed::Low) => Self::Low,
            Some(nusb::Speed::Full) => Self::Full,
            Some(nusb::Speed::High) => Self::High,
            Some(nusb::Speed::Super) => Self::Super,
            Some(nusb::Speed::SuperPlus) => Self::SuperPlus,
            _ => Self::Unknown,
        }
    }
}

/// USB host controller architecture (EHCI = USB 2.0, xHCI = USB 3.x).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbHostController {
    Xhci,
    Ehci,
    Ohci,
    Uhci,
    Vhci,
    Unknown,
}

impl UsbHostController {
    /// Returns `true` if this host controller is USB 3.x xHCI.
    pub const fn is_usb3_controller(self) -> bool {
        matches!(self, Self::Xhci)
    }
}

impl From<Option<nusb::UsbControllerType>> for UsbHostController {
    fn from(ct: Option<nusb::UsbControllerType>) -> Self {
        match ct {
            Some(nusb::UsbControllerType::XHCI) => Self::Xhci,
            Some(nusb::UsbControllerType::EHCI) => Self::Ehci,
            Some(nusb::UsbControllerType::OHCI) => Self::Ohci,
            Some(nusb::UsbControllerType::UHCI) => Self::Uhci,
            Some(nusb::UsbControllerType::VHCI) => Self::Vhci,
            _ => Self::Unknown,
        }
    }
}

/// Classification of a detected Bluetooth or GamePods USB adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterKind {
    Barrot,
    Ugreen,
    Realtek,
    Intel,
    Csr,
    GenericBluetoothHci,
    PicoDongle,
}

/// Summary of an interface descriptor used for offline/online USB classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbInterfaceSnapshot {
    pub interface_number: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
}

/// Platform-neutral snapshot of a single USB device (captured via `nusb` or constructed in tests).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbDeviceSnapshot {
    pub bus_id: String,
    pub device_address: u8,
    pub port_chain: Vec<u8>,
    pub vendor_id: u16,
    pub product_id: u16,
    pub usb_version: u16,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub speed: UsbSpeed,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial_number: Option<String>,
    pub driver: Option<String>,
    pub interfaces: Vec<UsbInterfaceSnapshot>,
}

impl UsbDeviceSnapshot {
    /// Convert a live `nusb::DeviceInfo` into a `UsbDeviceSnapshot`.
    pub fn from_nusb(dev: &nusb::DeviceInfo) -> Self {
        #[cfg(target_os = "windows")]
        let driver = dev.driver().map(str::to_owned);
        #[cfg(not(target_os = "windows"))]
        let driver = None;

        Self {
            bus_id: dev.bus_id().to_owned(),
            device_address: dev.device_address(),
            port_chain: dev.port_chain().to_vec(),
            vendor_id: dev.vendor_id(),
            product_id: dev.product_id(),
            usb_version: dev.usb_version(),
            class: dev.class(),
            subclass: dev.subclass(),
            protocol: dev.protocol(),
            speed: UsbSpeed::from(dev.speed()),
            manufacturer: dev.manufacturer_string().map(str::to_owned),
            product: dev.product_string().map(str::to_owned),
            serial_number: dev.serial_number().map(str::to_owned),
            driver,
            interfaces: dev
                .interfaces()
                .map(|i| UsbInterfaceSnapshot {
                    interface_number: i.interface_number(),
                    class: i.class(),
                    subclass: i.subclass(),
                    protocol: i.protocol(),
                })
                .collect(),
        }
    }

    /// Returns `true` if the device advertises standard USB Bluetooth HCI class (`E0:01:01`)
    /// at the device or interface level, or matches a known USB HCI Bluetooth dongle VID:PID.
    pub fn is_bluetooth_hci(&self) -> bool {
        if is_pico_dongle(self.vendor_id, self.product_id) {
            return false;
        }
        let dev_match = self.class == USB_CLASS_WIRELESS
            && self.subclass == USB_SUBCLASS_RF
            && self.protocol == USB_PROTOCOL_BLUETOOTH;
        let iface_match = self.interfaces.iter().any(|i| {
            i.class == USB_CLASS_WIRELESS
                && i.subclass == USB_SUBCLASS_RF
                && i.protocol == USB_PROTOCOL_BLUETOOTH
        });
        let known_dongle = needs_barrot_event_trim(self.vendor_id, self.product_id)
            || (self.vendor_id == VID_UGREEN && matches!(self.product_id, 0x8761 | 0x8771))
            || (self.vendor_id == VID_CSR && self.product_id == 0x0001);
        dev_match || iface_match || known_dongle
    }

    /// Return the interface number carrying Bluetooth HCI (`E0:01:01`), defaulting to `0`.
    pub fn hci_interface_number(&self) -> u8 {
        self.interfaces
            .iter()
            .find(|i| {
                i.class == USB_CLASS_WIRELESS
                    && i.subclass == USB_SUBCLASS_RF
                    && i.protocol == USB_PROTOCOL_BLUETOOTH
            })
            .map(|i| i.interface_number)
            .unwrap_or(0)
    }

    /// Classify the adapter family if this is a Bluetooth HCI or Pico 2 W device.
    pub fn classify_adapter(&self) -> Option<AdapterKind> {
        if is_pico_dongle(self.vendor_id, self.product_id) {
            return Some(AdapterKind::PicoDongle);
        }
        if !self.is_bluetooth_hci() {
            return None;
        }
        let kind = match self.vendor_id {
            VID_BARROT => AdapterKind::Barrot,
            VID_UGREEN => AdapterKind::Ugreen,
            VID_REALTEK => {
                let prod_upper = self.product.as_deref().unwrap_or("").to_ascii_uppercase();
                let mfg_upper = self
                    .manufacturer
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_uppercase();
                if prod_upper.contains("UGREEN") || mfg_upper.contains("UGREEN") {
                    AdapterKind::Ugreen
                } else {
                    AdapterKind::Realtek
                }
            }
            VID_INTEL => AdapterKind::Intel,
            VID_CSR => AdapterKind::Csr,
            _ => AdapterKind::GenericBluetoothHci,
        };
        Some(kind)
    }
}

/// Platform-neutral snapshot of a USB host controller bus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbBusSnapshot {
    pub bus_id: String,
    pub controller_type: UsbHostController,
    pub system_name: Option<String>,
    pub driver: Option<String>,
}

impl UsbBusSnapshot {
    /// Convert a live `nusb::BusInfo` into a `UsbBusSnapshot`.
    pub fn from_nusb(bus: &nusb::BusInfo) -> Self {
        Self {
            bus_id: bus.bus_id().to_owned(),
            controller_type: UsbHostController::from(bus.controller_type()),
            system_name: bus.system_name().map(str::to_owned),
            driver: bus.driver().map(str::to_owned),
        }
    }
}

/// Severity level for a USB topology advisory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbWarningSeverity {
    Info,
    Warning,
}

/// Structured category for USB inspection warnings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbWarningKind {
    /// Bluetooth dongle is on an xHCI (USB 3.x) bus or shares a controller with SuperSpeed devices.
    Usb3InterferenceRisk,
    /// Bluetooth dongle is behind one or more external USB hubs (`port_chain.len() > 1`).
    ExternalHubHop,
    /// Barrot `33FA:0012` / `33FA:0010` trailing-byte packet-boundary trim quirk enabled.
    BarrotEventTrimQuirk,
    /// Windows driver is not WinUSB (e.g. bound to `BTHUSB`), blocking direct `nusb` HCI access.
    WindowsDriverNotWinUsb,
}

/// Actionable USB topology warning for UI diagnostics and CLI `probe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbWarning {
    pub severity: UsbWarningSeverity,
    pub kind: UsbWarningKind,
    pub adapter_vid_pid: String,
    pub message: String,
}

/// Inspected Bluetooth or Pico 2 W USB adapter entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbAdapterInfo {
    pub kind: AdapterKind,
    pub vendor_id: u16,
    pub product_id: u16,
    pub vid_pid: String,
    pub label: String,
    pub bus_id: String,
    pub device_address: u8,
    pub port_chain: Vec<u8>,
    pub speed: UsbSpeed,
    pub controller_type: UsbHostController,
    pub usb3_controller: bool,
    pub usb3_siblings_on_bus: usize,
    pub behind_hub: bool,
    pub barrot_event_trim_quirk: bool,
    pub hci_interface: u8,
    pub driver: Option<String>,
    pub serial_number: Option<String>,
    #[serde(default)]
    pub support_tier: AdapterSupportTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incompatible_reason: Option<String>,
}

/// Full USB topology inspection report.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UsbTopologyReport {
    /// Detected Bluetooth HCI USB adapters (usable via `UsbHciTransport`).
    pub bluetooth_adapters: Vec<UsbAdapterInfo>,
    /// Detected Raspberry Pi Pico 2 W GamePods USB Audio+HID dongles (`CAFE:4015`/`CAFE:4005`).
    pub pico_dongles: Vec<UsbAdapterInfo>,
    /// Detected wired USB-C AirPods audio headsets (e.g., AirPods Max 2 `05AC:1117`).
    #[serde(default)]
    pub usb_airpods: Vec<UsbAirPodsInfo>,
    /// Count of USB 3.x SuperSpeed devices currently attached across all buses.
    pub total_usb3_devices: usize,
    /// Actionable warnings (USB 3.x 2.4 GHz interference, external hubs, Barrot quirk, WinUSB).
    pub warnings: Vec<UsbWarning>,
}

/// Analyze USB topology from pre-captured device and bus snapshots (deterministic & offline-testable).
pub fn analyze_usb_topology(
    devices: &[UsbDeviceSnapshot],
    buses: &[UsbBusSnapshot],
) -> UsbTopologyReport {
    let bus_map: HashMap<&str, &UsbBusSnapshot> =
        buses.iter().map(|b| (b.bus_id.as_str(), b)).collect();

    let mut usb3_per_bus: HashMap<&str, usize> = HashMap::new();
    let mut total_usb3_devices = 0usize;
    for dev in devices {
        if dev.speed.is_usb3() {
            total_usb3_devices += 1;
            *usb3_per_bus.entry(dev.bus_id.as_str()).or_insert(0) += 1;
        }
    }

    let mut report = UsbTopologyReport {
        total_usb3_devices,
        ..Default::default()
    };

    for dev in devices {
        let has_audio = dev.interfaces.iter().any(|i| i.class == USB_CLASS_AUDIO);
        if is_usb_airpods(
            dev.vendor_id,
            dev.product_id,
            dev.product.as_deref(),
            has_audio,
        ) {
            let (model_pid, model_name, is_over_ear) =
                classify_usb_airpods(dev.product_id, dev.product.as_deref());
            report.usb_airpods.push(UsbAirPodsInfo {
                vendor_id: dev.vendor_id,
                product_id: dev.product_id,
                vid_pid: format!("{:04X}:{:04X}", dev.vendor_id, dev.product_id),
                product_name: dev
                    .product
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| format!("{model_name} USB Audio")),
                model_name: model_name.to_owned(),
                model_pid,
                is_over_ear,
                serial_number: dev.serial_number.clone(),
                bus_id: dev.bus_id.clone(),
                speed: dev.speed,
            });
            continue;
        }

        let Some(kind) = dev.classify_adapter() else {
            continue;
        };

        let controller_type = bus_map
            .get(dev.bus_id.as_str())
            .map(|b| b.controller_type)
            .unwrap_or(UsbHostController::Unknown);
        let usb3_siblings_on_bus = usb3_per_bus
            .get(dev.bus_id.as_str())
            .copied()
            .unwrap_or(0)
            .saturating_sub(usize::from(dev.speed.is_usb3()));
        let usb3_controller = controller_type.is_usb3_controller() || dev.speed.is_usb3();
        let behind_hub = dev.port_chain.len() > 1;
        let barrot_quirk = needs_barrot_event_trim(dev.vendor_id, dev.product_id);
        let vid_pid = format!("{:04X}:{:04X}", dev.vendor_id, dev.product_id);
        let label = format_adapter_label(kind, dev);
        let support_tier = adapter_support_tier_for_ids(dev.vendor_id, dev.product_id);
        let incompatible_reason =
            adapter_incompatibility_reason_for_ids(dev.vendor_id, dev.product_id)
                .map(str::to_owned);

        let info = UsbAdapterInfo {
            kind,
            vendor_id: dev.vendor_id,
            product_id: dev.product_id,
            vid_pid: vid_pid.clone(),
            label: label.clone(),
            bus_id: dev.bus_id.clone(),
            device_address: dev.device_address,
            port_chain: dev.port_chain.clone(),
            speed: dev.speed,
            controller_type,
            usb3_controller,
            usb3_siblings_on_bus,
            behind_hub,
            barrot_event_trim_quirk: barrot_quirk,
            hci_interface: dev.hci_interface_number(),
            driver: dev.driver.clone(),
            serial_number: dev.serial_number.clone(),
            support_tier,
            incompatible_reason,
        };

        if kind == AdapterKind::PicoDongle {
            report.pico_dongles.push(info);
            continue;
        }

        if support_tier == AdapterSupportTier::Incompatible {
            report.bluetooth_adapters.push(info);
            continue;
        }

        if barrot_quirk {
            report.warnings.push(UsbWarning {
                severity: UsbWarningSeverity::Info,
                kind: UsbWarningKind::BarrotEventTrimQuirk,
                adapter_vid_pid: vid_pid.clone(),
                message: format!(
                    "{label} ({vid_pid}): enabling Barrot Interrupt IN trailing-byte packet-boundary trim quirk."
                ),
            });
        }

        if usb3_siblings_on_bus > 0 || (usb3_controller && total_usb3_devices > 0) {
            report.warnings.push(UsbWarning {
                severity: UsbWarningSeverity::Warning,
                kind: UsbWarningKind::Usb3InterferenceRisk,
                adapter_vid_pid: vid_pid.clone(),
                message: format!(
                    "{label} ({vid_pid}) is attached to a USB 3.x controller with active SuperSpeed devices ({usb3_siblings_on_bus} on same bus). Use a USB 2.0 port or short USB 2.0 extension cable to avoid 2.4 GHz RF interference."
                ),
            });
        }

        if behind_hub {
            report.warnings.push(UsbWarning {
                severity: UsbWarningSeverity::Warning,
                kind: UsbWarningKind::ExternalHubHop,
                adapter_vid_pid: vid_pid.clone(),
                message: format!(
                    "{label} ({vid_pid}) is behind a USB hub (port chain {:?}); a direct motherboard USB 2.0 port lowers ACL jitter.",
                    dev.port_chain
                ),
            });
        }

        if let Some(driver) = dev.driver.as_deref() {
            if !driver.eq_ignore_ascii_case("winusb") {
                report.warnings.push(UsbWarning {
                    severity: UsbWarningSeverity::Warning,
                    kind: UsbWarningKind::WindowsDriverNotWinUsb,
                    adapter_vid_pid: vid_pid.clone(),
                    message: format!(
                        "{label} ({vid_pid}) is currently using driver '{driver}'; direct USB HCI requires WinUSB."
                    ),
                });
            }
        }

        report.bluetooth_adapters.push(info);
    }

    report
}

/// Enumerate live USB devices and buses using `nusb` and return a full [`UsbTopologyReport`].
pub async fn inspect_usb_topology() -> BtResult<UsbTopologyReport> {
    let devices: Vec<UsbDeviceSnapshot> = nusb::list_devices()
        .await
        .map_err(|e| BtError::Usb(format!("failed to enumerate USB devices: {e}")))?
        .map(|d| UsbDeviceSnapshot::from_nusb(&d))
        .collect();

    let buses: Vec<UsbBusSnapshot> = nusb::list_buses()
        .await
        .map_err(|e| BtError::Usb(format!("failed to enumerate USB buses: {e}")))?
        .map(|b| UsbBusSnapshot::from_nusb(&b))
        .collect();

    Ok(analyze_usb_topology(&devices, &buses))
}

/// Lightweight async scan returning any currently plugged-in wired USB-C AirPods headsets
/// (e.g., AirPods Max 2 `05AC:1117`, AirPods Max USB-C `05AC:110C`).
pub async fn detect_usb_airpods() -> Vec<UsbAirPodsInfo> {
    let Ok(iter) = nusb::list_devices().await else {
        return Vec::new();
    };
    let devices: Vec<UsbDeviceSnapshot> = iter.map(|d| UsbDeviceSnapshot::from_nusb(&d)).collect();
    analyze_usb_topology(&devices, &[]).usb_airpods
}

fn format_adapter_label(kind: AdapterKind, dev: &UsbDeviceSnapshot) -> String {
    if let Some(prod) = dev
        .product
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return prod.to_owned();
    }
    match kind {
        AdapterKind::Barrot => "Barrot Bluetooth 5.x USB Adapter".to_owned(),
        AdapterKind::Ugreen => "UGREEN Bluetooth USB Adapter".to_owned(),
        AdapterKind::Realtek => "Realtek Bluetooth USB Adapter".to_owned(),
        AdapterKind::Intel => "Intel Wireless Bluetooth".to_owned(),
        AdapterKind::Csr => "CSR8510 Bluetooth Adapter".to_owned(),
        AdapterKind::GenericBluetoothHci => "Generic USB Bluetooth HCI Adapter".to_owned(),
        AdapterKind::PicoDongle => "GamePods Pico 2 W Dongle".to_owned(),
    }
}

#[cfg(test)]
mod usb_airpods_tests {
    use super::*;

    #[test]
    fn detects_usb_c_airpods_max_2_05ac_1117() {
        let dev = UsbDeviceSnapshot {
            vendor_id: VID_APPLE,
            product_id: PID_AIRPODS_MAX_2_USBC,
            class: 0x00,
            subclass: 0x00,
            protocol: 0x00,
            interfaces: vec![
                UsbInterfaceSnapshot {
                    interface_number: 0,
                    class: 0x03,
                    subclass: 0x00,
                    protocol: 0x00,
                },
                UsbInterfaceSnapshot {
                    interface_number: 3,
                    class: USB_CLASS_AUDIO,
                    subclass: 0x00,
                    protocol: 0x20,
                },
            ],
            manufacturer: Some("Apple Inc.".into()),
            product: Some("AirPods Max USB Audio".into()),
            serial_number: Some("L6HHXNV3W9".into()),
            bus_id: "USBROOT(0)".into(),
            device_address: 7,
            port_chain: vec![1, 4],
            usb_version: 0x0200,
            speed: UsbSpeed::High,
            driver: Some("usbaudio2".into()),
        };

        let report = analyze_usb_topology(&[dev], &[]);
        assert!(report.bluetooth_adapters.is_empty());
        assert_eq!(report.usb_airpods.len(), 1);
        let max2 = &report.usb_airpods[0];
        assert_eq!(max2.vid_pid, "05AC:1117");
        assert_eq!(max2.model_pid, 0x202F);
        assert_eq!(max2.model_name, "AirPods Max 2");
        assert!(max2.is_over_ear);
        assert_eq!(max2.serial_number.as_deref(), Some("L6HHXNV3W9"));
    }

    #[test]
    fn ignores_non_airpods_apple_usb_devices() {
        let iphone = UsbDeviceSnapshot {
            vendor_id: VID_APPLE,
            product_id: 0x12A8,
            class: 0x00,
            subclass: 0x00,
            protocol: 0x00,
            interfaces: vec![UsbInterfaceSnapshot {
                interface_number: 0,
                class: 0x06,
                subclass: 0x01,
                protocol: 0x01,
            }],
            manufacturer: Some("Apple Inc.".into()),
            product: Some("iPhone".into()),
            serial_number: None,
            bus_id: "0".into(),
            device_address: 2,
            port_chain: vec![1],
            usb_version: 0x0200,
            speed: UsbSpeed::High,
            driver: None,
        };
        let report = analyze_usb_topology(&[iphone], &[]);
        assert!(report.usb_airpods.is_empty());
    }

    #[test]
    fn classifies_supported_unsupported_and_blacklisted_incompatible_adapters() {
        assert_eq!(
            adapter_support_tier_for_ids(VID_PICO, 0x6015),
            AdapterSupportTier::Supported
        );
        assert_eq!(
            adapter_support_tier_for_ids(VID_BARROT, PID_BARROT_BT54),
            AdapterSupportTier::Supported
        );
        assert_eq!(
            adapter_support_tier_for_ids(VID_UGREEN, 0x8761),
            AdapterSupportTier::Supported
        );

        // Untested external USB dongles should be tryable as Unsupported, not blacklisted.
        assert_eq!(
            adapter_support_tier_for_ids(VID_UGREEN, 0x6275),
            AdapterSupportTier::Unsupported
        );
        assert_eq!(
            adapter_support_tier_for_ids(VID_REALTEK, 0x8771),
            AdapterSupportTier::Unsupported
        );
        assert_eq!(
            adapter_support_tier_for_ids(VID_CSR, 0x0001),
            AdapterSupportTier::Unsupported
        );
        assert_eq!(
            adapter_support_tier_for_ids(0x2357, 0x0604), // TP-Link UB500
            AdapterSupportTier::Unsupported
        );

        // Known incompatible onboard / proprietary-firmware controllers must be blacklisted.
        for (vid, pid) in [
            (VID_FOXCONN, 0xE0E2),
            (VID_INTEL, 0x0033),
            (VID_MEDIATEK, 0x0616),
            (VID_QUALCOMM_ATHEROS, 0xE300),
            (VID_APPLE, 0x8290),
            (VID_IMC_NETWORKS, 0x3563),
            (VID_LITEON, 0x3016),
            (VID_REALTEK, 0xB85B),
        ] {
            assert_eq!(
                adapter_support_tier_for_ids(vid, pid),
                AdapterSupportTier::Incompatible,
                "expected {vid:04X}:{pid:04X} to be blacklisted"
            );
            assert!(adapter_incompatibility_reason_for_ids(vid, pid).is_some());
        }

        let foxconn = UsbDeviceSnapshot {
            vendor_id: VID_FOXCONN,
            product_id: 0xE0E2,
            class: USB_CLASS_WIRELESS,
            subclass: USB_SUBCLASS_RF,
            protocol: USB_PROTOCOL_BLUETOOTH,
            interfaces: vec![],
            manufacturer: Some("Foxconn".into()),
            product: Some("Wireless_Device".into()),
            serial_number: None,
            bus_id: "bus-0".into(),
            device_address: 3,
            port_chain: vec![13],
            usb_version: 0x0201,
            speed: UsbSpeed::High,
            driver: Some("usbccgp".into()),
        };
        let ugreen_untested = UsbDeviceSnapshot {
            vendor_id: VID_UGREEN,
            product_id: 0x6275,
            class: USB_CLASS_WIRELESS,
            subclass: USB_SUBCLASS_RF,
            protocol: USB_PROTOCOL_BLUETOOTH,
            interfaces: vec![],
            manufacturer: None,
            product: Some("Bluetooth Radio".into()),
            serial_number: None,
            bus_id: "bus-0".into(),
            device_address: 4,
            port_chain: vec![12],
            usb_version: 0x0200,
            speed: UsbSpeed::Full,
            driver: Some("BTHUSB".into()),
        };
        let report = analyze_usb_topology(&[foxconn, ugreen_untested], &[]);
        assert_eq!(report.bluetooth_adapters.len(), 2);
        let inc = report
            .bluetooth_adapters
            .iter()
            .find(|a| a.vid_pid == "0489:E0E2")
            .unwrap();
        assert_eq!(inc.support_tier, AdapterSupportTier::Incompatible);
        assert!(inc.incompatible_reason.is_some());
        // Blacklisted adapters must not generate spurious topology/WinUSB warnings.
        assert!(!report
            .warnings
            .iter()
            .any(|w| w.adapter_vid_pid == "0489:E0E2"));

        let unsup = report
            .bluetooth_adapters
            .iter()
            .find(|a| a.vid_pid == "2B89:6275")
            .unwrap();
        assert_eq!(unsup.support_tier, AdapterSupportTier::Unsupported);
        assert!(unsup.incompatible_reason.is_none());
    }

    #[test]
    fn classifies_5ghz_hrb_headsets_controllers_and_usb_adapters() {
        assert!(airpods_pid_supports_5ghz_hrb(0x202D)); // AirPods Max 2 (BT)
        assert!(airpods_pid_supports_5ghz_hrb(0x2024)); // AirPods Pro 2 USB-C
        assert!(airpods_pid_supports_5ghz_hrb(0x2027)); // AirPods Pro 3
        assert!(!airpods_pid_supports_5ghz_hrb(0x200A)); // AirPods Max 1 (H1)
        assert!(!airpods_pid_supports_5ghz_hrb(0x201B)); // AirPods 4 ANC (2.4 GHz ISM)

        assert!(controller_chipset_supports_5ghz_hrb("BCM_4388C2"));
        assert!(controller_chipset_supports_5ghz_hrb("BCM4389"));
        assert!(!controller_chipset_supports_5ghz_hrb("BCM4364"));
        assert!(!controller_chipset_supports_5ghz_hrb("RTL8761B"));
        assert!(!controller_chipset_supports_5ghz_hrb("MT7922"));

        assert_eq!(
            usb_adapter_radio_band_capability(VID_BARROT, PID_BARROT_BT54),
            RadioBandCapability::Ism24GhzOnly
        );
        assert_eq!(
            usb_adapter_radio_band_capability(VID_PICO, PID_PICO_PRIMARY),
            RadioBandCapability::Ism24GhzOnly
        );
    }
}
