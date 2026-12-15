# Changelog

All notable changes to `gamepods-core` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- **Bluetooth Security Mode 4 L2CAP encryption enforcement (`gamepods-bt`):** Track verified `>= 16`-octet encrypted ACL handles in `HciHost` (closing the pre-verification `ReadEncryptionKeySize` TOCTOU window) and reject incoming/outgoing non-SDP L2CAP channels (`PSM != 0x0001`) on unencrypted links with `SECURITY_BLOCK` (`0x0003`).
- **Fail-closed peer-scoped SSP pairing (`gamepods-bt`, `gamepods-engine`):** Default `ssp_auto_just_works` to `false`, scope SSP Just Works acceptance and `LinkKeyNotification` persistence strictly to the active pairing target (`set_ssp_pairing_target(Option<BdAddr>)`), reply negatively to unsolicited SSP requests (`0x0434` / `0x042D`), and disconnect stale non-target ACL handles before starting a fresh pair.
- **macOS FDK-AAC bundle boundary (`gamepods-audio`):** Restrict automatic macOS FDK-AAC dynamic library probing to genuine `<Bundle>.app/Contents/MacOS/<bin>` layouts so standalone CLI binaries never probe user-writable sibling directories.

## [0.1.0] - 2026-12-16

### Added
- **Initial open-source extraction** of the four-crate Rust core workspace (`MIT OR Apache-2.0`):
  - `gamepods-protocol`: Pure-Rust, zero-OS-dependency codecs and state machines (`aacp`, `ble_proximity`, `controllers`, `eq`, `heart_rate`, `latency`, `models`, `motion`, `pico`, `types`).
  - `gamepods-bt`: Clean-room pure-Rust USB Bluetooth Classic & BLE host stack over `nusb` + `tokio` (`usb_hci`, `usb_check`, `hci`, `l2cap`, `sdp`, `avdtp`, `avrcp`, `imu`, `keystore`, `link_monitor`, `transport`).
  - `gamepods-audio`: Lock-free `rtrb` audio ring buffer, `10 ms` frame pacer with coordinated `1.1x`/`0.9x` `BufferAdjuster` pacing, pure-Rust SBC encoder, optional runtime-loaded FDK-AAC ELD/AAC-LC encoder, 10-band parametric EQ, per-model AirPods acoustic profiles, sidetone/ducking, binaural spatializer, chimes, app mixer, acoustic latency benchmark, and cross-platform OS audio/HID adapters.
  - `gamepods-engine` + `gamepods-core` CLI: End-to-end `DirectController`, `DirectStream`, and `DirectUsbSession` orchestrating dedicated USB adapter selection, AVDTP-before-AACP connect ordering, `0x0C` controller-reset retry, `550 ms` post-`AVDTP START` `AACP 0x0B` Gaming Mode activation, fast `AVDTP SUSPEND -> START` soft restarts, microphone sidetone monitoring, Windows real-time scheduling hints (`configure_realtime_audio_process`), DLL search-order hardening (`harden_process_dll_search_order`), and standalone headless `probe` / `pair` / `stream` CLI commands.
- **Barrot `33FA:*` USB Bluetooth stability fixes:**
  - Trailing-byte HCI event trimming on Barrot USB controllers (`33FA:0012` / UGREEN BT 6.0).
  - Automatic disabling of BR/EDR Secure Connections Host Support on unpatched Barrot ROMs to eliminate deterministic ~750-packet ACL TX-queue lockups (`0x08` link timeouts), while preserving `HCI_Set_Min_Encryption_Key_Size(16)` 128-bit KNOB defense.
- **Reconciled `AACP 0x0B` (`GAME_MODE_JITTER`) wire codec:**
  - Unified both encoding and decoding in `gamepods-protocol::aacp` on AirPods H2 firmware's little-endian `u32` millisecond payload (`30 ms` Gaming, `60 ms` Balanced, `150 ms` Eco/Normal) with byte-exact golden tests.
- **Cross-platform CI/CD & community infrastructure:**
  - GitHub Actions CI across Linux (`x86_64`, `aarch64`), Windows (`x86_64`, `aarch64`), macOS (`aarch64` native + `x86_64` cross-lint/build), plus 5-target mobile zero-OS checks for `gamepods-protocol`.
  - Release workflow packaging `gamepods-core` archives and `SHA256SUMS.txt` for all 6 desktop targets.
  - `CONTRIBUTING.md`, `SECURITY.md`, PR template, and structured GitHub Issue templates (including USB dongle compatibility reports).
