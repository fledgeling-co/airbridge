# Changelog

All notable changes to `airbridge` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- **Bluetooth Security Mode 4 L2CAP encryption enforcement (`airbridge-bt`):** Track verified `>= 16`-octet encrypted ACL handles in `HciHost` (closing the pre-verification `ReadEncryptionKeySize` TOCTOU window) and reject incoming/outgoing non-SDP L2CAP channels (`PSM != 0x0001`) on unencrypted links with `SECURITY_BLOCK` (`0x0003`).
- **Fail-closed peer-scoped SSP pairing (`airbridge-bt`, `airbridge-engine`):** Default `ssp_auto_just_works` to `false`, scope SSP Just Works acceptance and `LinkKeyNotification` persistence strictly to the active pairing target (`set_ssp_pairing_target(Option<BdAddr>)`), reply negatively to unsolicited SSP requests (`0x0434` / `0x042D`), and disconnect stale non-target ACL handles before starting a fresh pair.
- **macOS FDK-AAC bundle boundary (`airbridge-audio`):** Restrict automatic macOS FDK-AAC dynamic library probing to genuine `<Bundle>.app/Contents/MacOS/<bin>` layouts so standalone CLI binaries never probe user-writable sibling directories.
- **Bluetooth KNOB key-refresh, SSP debug key & L2CAP epoch hardening (`airbridge-bt`):** Handle `HCI_Encryption_Key_Refresh_Complete` (`0x30`) to re-verify 128-bit encryption strength after key refresh, scope `enc_generations` per handle, guard peer key-size verification under a single lock, disconnect active ACL handles negotiating SSP Debug Combination Keys (`0x03`), and track per-handle L2CAP connection epochs across lagged HCI events and `ConnectionComplete`.
- **Windows FDK-AAC DLL loader hardening (`airbridge-audio`):** Reject Windows UNC and device paths, resolve `System32` via `GetSystemDirectoryW`, restrict automatic `exe.parent()` probing on Windows to `Program Files`, drop `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR`, call `SetDllDirectoryW("")` in `harden_process_dll_search_order`, and support `AIRBRIDGE_FDK_AAC_PATH` (with `GAMEPODS_FDK_AAC_PATH` fallback).
- **BLE proximity memory bound (`airbridge-protocol`):** Cap and opportunistically prune `ProximityTracker::devices` (`MAX_TRACKED_DEVICES = 64`) inside `observe()` to prevent randomized-MAC address floods from exhausting memory.
- **KeyStore & CI supply-chain hardening (`airbridge-bt`, `.github/workflows`):** Reject symlinks, non-regular files, and >1 MiB files in `KeyStore::open`, create parent directories with `0o700` on Unix, retry atomic temp-file creation on collision, pin all third-party GitHub Actions in `ci.yml` and `release.yml` to immutable 40-character commit SHAs, pass `GH_REPO` to `gh release create`, and sanitize `GITHUB_REF_NAME` in release archive names.

### Fixed
- **AirPods Max (USB-C) AACP audio-ownership ACL stall (`airbridge-protocol`, `airbridge-engine`):** Added canonical Apple AACP `OWNS_CONNECTION` control selector (`0x0009` / selector `0x06`, `AacpFrame::set_owns_connection`) and switched `DirectStream::claim_audio()` from opcode `0x001E` (which stalled AirPods Max USB-C baseband ACL acknowledgements within ~200 ms and exhausted controller ACL TX credits) to `AacpFrame::set_owns_connection(true)`.
- **AACP wire alignment (`airbridge-protocol`):** Unified Apple AACP `0x0009` control selectors (`PERSONALIZED_VOLUME = 0x26`, `ALLOW_OFF_MODE = 0x34`, `LOUD_SOUND_REDUCTION = 0x37`) across `aacp` and `pico::apdg`, aligned `AACP 0x001D` `DeviceInfo` decoding to the real 5-byte post-opcode header with a 9-field allocation bound, and fixed `AutoPauseController::on_audio_source` to record remote handoffs even when local media is already paused.
- **Bluetooth stack correctness & resource safety (`airbridge-bt`):** Added generation-checked `verified_encrypted_handles` clearing across `HciHost::reset`, reconnect, disconnect, and encryption downgrade; validated remote L2CAP CIDs (`>= 0x0040`), per-handle channel caps, and lagged-event stale-handle reconciliation; bounded AVDTP/AVRCP event channels; added `Drop` cleanup on `HciHost`, `AvdtpSession`, and `AvrcpSession`; enforced peer `remote_mtu` and 30 s idle timeouts in `SdpServer`; prevented disabled AFH mode (`afh_mode == 0`) from triggering false RF congestion; and added USB bus/device-address filtering plus coordinated Interrupt/Bulk IN shutdown and bounded stall recovery in `usb_hci`.
- **Real-time audio safety, DSP transparency & cross-platform audio (`airbridge-audio`):** Eliminated heap allocations in `PingSession` and Windows WASAPI loopback capture, removed `tracing::warn!` from CPAL RT error callbacks, stopped macOS/Linux capture worker loops cleanly on stream errors, made neutral `Spatializer` and inactive `SidetoneProcessor` paths bit-transparent, preserved `resolved_model`/custom bands in `EqControl::set_preset`, synchronized `PacerControl` with `FramePacer::adjuster`, hardened `benchmark` against non-finite/degenerate inputs, fixed `SystemDsp` consumer hot-swap re-priming and duplicate balance attenuation, and hardened Linux `pactl`/`wpctl` locale, source IDs, and shared loopback-microphone filtering.
- **Engine task lifecycle (`airbridge-engine`):** Detached microphone monitoring from the main audio-streaming `tokio::select!`, bounded concurrent SDP handlers with a semaphore, stored `DirectStream` before the post-`START` delay, and added `Drop` cleanup for `DirectController` and `DirectStream`.

### Changed
- **Workspace rename & branding:** Renamed the open-source core repository, CLI binary, and workspace crates from `gamepods-core` (`gamepods-*`) to **`airbridge`** (`airbridge-protocol`, `airbridge-bt`, `airbridge-audio`, `airbridge-engine`, CLI `airbridge`) under `fledgeling-co/airbridge`, with Light Editorial banner (`assets/banner.png`) and updated documentation pointing non-technical users to the commercial [GamePods](https://gamepods.inhouse.sh) app.
- **Workspace MSRV (`Cargo.toml`):** Raised `workspace.package.rust-version` from `1.85` to `1.88` to match locked dependencies and updated slice-chunking / divisibility expressions for Rust 1.88 Clippy cleanliness.

## [0.1.0] - 2026-12-16

### Added
- **Initial open-source extraction** of the four-crate Rust core workspace (`MIT OR Apache-2.0`):
  - `airbridge-protocol`: Pure-Rust, zero-OS-dependency codecs and state machines (`aacp`, `ble_proximity`, `controllers`, `eq`, `heart_rate`, `latency`, `models`, `motion`, `pico`, `types`).
  - `airbridge-bt`: Clean-room pure-Rust USB Bluetooth Classic & BLE host stack over `nusb` + `tokio` (`usb_hci`, `usb_check`, `hci`, `l2cap`, `sdp`, `avdtp`, `avrcp`, `imu`, `keystore`, `link_monitor`, `transport`).
  - `airbridge-audio`: Lock-free `rtrb` audio ring buffer, `10 ms` frame pacer with coordinated `1.1x`/`0.9x` `BufferAdjuster` pacing, pure-Rust SBC encoder, optional runtime-loaded FDK-AAC ELD/AAC-LC encoder, 10-band parametric EQ, per-model AirPods acoustic profiles, sidetone/ducking, binaural spatializer, chimes, app mixer, acoustic latency benchmark, and cross-platform OS audio/HID adapters.
  - `airbridge-engine` + `airbridge` CLI: End-to-end `DirectController`, `DirectStream`, and `DirectUsbSession` orchestrating dedicated USB adapter selection, AVDTP-before-AACP connect ordering, `0x0C` controller-reset retry, `550 ms` post-`AVDTP START` `AACP 0x0B` Gaming Mode activation, fast `AVDTP SUSPEND -> START` soft restarts, microphone sidetone monitoring, Windows real-time scheduling hints (`configure_realtime_audio_process`), DLL search-order hardening (`harden_process_dll_search_order`), and standalone headless `probe` / `pair` / `stream` CLI commands.
- **Barrot `33FA:*` USB Bluetooth stability fixes:**
  - Trailing-byte HCI event trimming on Barrot USB controllers (`33FA:0012` / UGREEN BT 6.0).
  - Automatic disabling of BR/EDR Secure Connections Host Support on unpatched Barrot ROMs to eliminate deterministic ~750-packet ACL TX-queue lockups (`0x08` link timeouts), while preserving `HCI_Set_Min_Encryption_Key_Size(16)` 128-bit KNOB defense.
- **Reconciled `AACP 0x0B` (`GAME_MODE_JITTER`) wire codec:**
  - Unified both encoding and decoding in `airbridge-protocol::aacp` on AirPods H2 firmware's little-endian `u32` millisecond payload (`30 ms` Gaming, `60 ms` Balanced, `150 ms` Eco/Normal) with byte-exact golden tests.
- **Cross-platform CI/CD & community infrastructure:**
  - GitHub Actions CI across Linux (`x86_64`, `aarch64`), Windows (`x86_64`, `aarch64`), macOS (`aarch64` native + `x86_64` cross-lint/build), plus 5-target mobile zero-OS checks for `airbridge-protocol`.
  - Release workflow packaging `airbridge` archives and `SHA256SUMS.txt` for all 6 desktop targets.
  - `CONTRIBUTING.md`, `SECURITY.md`, PR template, and structured GitHub Issue templates (including USB dongle compatibility reports).
