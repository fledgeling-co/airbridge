# GamePods Core (`gamepods-core`)

[![CI](https://github.com/lprhodes/gamepods-core/actions/workflows/ci.yml/badge.svg)](https://github.com/lprhodes/gamepods-core/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

A clean-room, cross-platform Rust engine and user-space USB Bluetooth host stack for connecting to Apple AirPods in low-latency **Gaming Mode** across **Windows, Linux, and macOS** (`x86_64` and `aarch64`).

`gamepods-core` powers the commercial [GamePods](https://gamepods.inhouse.sh) desktop apps (Windows & macOS) and free companion apps (iOS & Android), and is open-sourced here so the community can use, inspect, and build upon every protocol and USB Bluetooth breakthrough solved along the way.

---

## What `gamepods-core` Solves

Standard OS Bluetooth audio stacks buffer A2DP stereo by 150–250 ms, drop into muffled HFP mono when a microphone opens, and hide Apple-specific AirPods controls. `gamepods-core` drives a dedicated USB Bluetooth adapter directly from user space (zero kernel drivers, zero GPL dependencies, zero C `libusb` or BlueZ bindings):

- **Pure-Rust USB Bluetooth Classic & BLE Host Stack (`gamepods-bt`):** Built directly on `nusb` + `tokio`, implementing HCI, SSP Just Works pairing, incoming connection adoption, L2CAP signaling (including AirPods Flush Timeout `0x02` acceptance), SDP server (`A2DP Source`, `AVRCP Controller/Target`), AVDTP 1.3 Source + `DelayReport` + RTP framing, AVRCP 1.6, and atomic `0o600` link-key persistence.
- **Real-World USB Dongle Quirks Solved:**
  - **Barrot `33FA:*` (e.g. UGREEN BT 6.0 `33FA:0012`) trailing-byte event trimming** and **BR/EDR Secure Connections TX-queue lockup workaround** (disables host Secure Connections on affected unpatched Barrot ROMs to eliminate deterministic ~750-packet / ~27 s `0x08` link timeouts while preserving `HCI_Set_Min_Encryption_Key_Size(16)` 128-bit KNOB defense).
  - **Discovery/connection race protection** (`0x0C Command Disallowed` inquiry cancellation + single controller-reset retry).
- **End-to-End AirPods H2 Gaming Mode Activation (`gamepods-engine`):**
  - AVDTP-before-AACP connect ordering with incoming AVRCP (`PSM 0x0017`) registration and `AACP` (`PSM 0x1001`, `MTU 4096`).
  - `550 ms` post-`AVDTP START` delay followed by `AACP 0x0B` (`GAME_MODE_JITTER`) encoded as little-endian `u32` milliseconds (`30 ms` Gaming, `60 ms` Balanced, `150 ms` Eco/Normal).
  - Fast `AVDTP SUSPEND -> 150 ms -> START` soft stream restarts without tearing down the ACL link.
- **Lock-Free Real-Time Audio Engine (`gamepods-audio`):**
  - `10 ms` (`480` stereo frames @ 48 kHz) frame pacer with coordinated `1.1x`/`0.9x` `BufferAdjuster` PLL drain, `< 15 ms` jitter grace, and `> 40 ms` stall detection.
  - Built-in pure-Rust A2DP **SBC** encoder out of the box, plus optional runtime-loaded Fraunhofer **FDK-AAC** (`libloading`) for **Apple AAC-ELD** and **AAC-LC**.
  - 10-band parametric EQ, per-model AirPods acoustic calibration profiles, sidetone/voice ducking, binaural spatializer, and acoustic round-trip latency calibration.
  - Windows real-time process tuning (`ABOVE_NORMAL_PRIORITY_CLASS`, EcoQoS disable, `timeBeginPeriod(1)`) and DLL search-order hardening (`SetDefaultDllDirectories`).
- **Zero-OS Protocol Core (`gamepods-protocol`):**
  - Depends strictly on `serde` + `thiserror` so mobile FFI/JNI bridges (`aarch64-apple-ios`, `aarch64-linux-android`, etc.) can share codecs and model tables without pulling desktop USB or audio dependencies.

---

## Architecture & Workspace Crates

```mermaid
flowchart LR
    OS["OS Audio Capture<br/>WASAPI · CoreAudio Tap · PipeWire"]
    Audio["gamepods-audio<br/>Lock-free Ring · 10 ms Pacer · EQ · SBC / FDK-AAC ELD"]
    BT["gamepods-bt<br/>User-space USB HCI · L2CAP · SDP · AVDTP · AVRCP (nusb)"]
    Proto["gamepods-protocol<br/>Zero-OS AACP · BLE 0x07 · Models · Latency · Motion · PPG"]
    Engine["gamepods-engine + gamepods-core CLI<br/>DirectUsbSession · 550 ms AACP 0x0B · Win32 RT Hints"]
    Dongle["Dedicated USB BT Dongle<br/>(WinUSB / libusb / IOKit)"]
    Pods["Apple AirPods<br/>(A2DP + AACP + BLE Continuity)"]

    OS --> Audio --> Engine
    Proto --> Audio
    Proto --> BT
    Proto --> Engine
    BT --> Engine
    Engine <--> Dongle <--> Pods
```

| Crate | OS Dependencies | Responsibility |
| --- | --- | --- |
| [`crates/gamepods-protocol`](crates/gamepods-protocol) | **None** (`serde`, `thiserror`) | AirPods/Beats model capability table, Apple Continuity `0x07` BLE proximity parser, AACP (`PSM 0x1001`) codecs & `0x0B` jitter control, PPG heart-rate decoder, latency estimator & `BufferAdjuster`, EQ presets, motion math, RF/auto-switch/auto-pause state machines, Pico 2 W HID codec, shared leaf types. |
| [`crates/gamepods-bt`](crates/gamepods-bt) | `nusb` + `tokio` | Pure-Rust USB Bluetooth Classic & BLE host stack, Barrot quirks, KNOB 128-bit encryption floor, L2CAP, SDP, AVDTP 1.3 + RTP framing, AVRCP 1.6, AACP IMU, link monitor, atomic `0o600` keystore, in-memory `MemoryTransport` for hardware-free testing. |
| [`crates/gamepods-audio`](crates/gamepods-audio) | `cpal`, `hidapi`, `libloading`, OS bindings | Lock-free SPSC ring buffer, `10 ms` pacer, pure-Rust SBC & runtime-loaded FDK-AAC ELD/AAC-LC encoders, 10-band EQ, sidetone/ducking, binaural spatializer, chimes, app mixer, acoustic latency benchmark, cross-platform OS audio/HID adapters & deterministic mocks. |
| [`crates/gamepods-engine`](crates/gamepods-engine) | Combines the 3 crates above | `DirectController`, `DirectStream`, `DirectUsbSession` (complete Gaming Mode connect/retry/`0x0B` handshake), microphone monitoring, Windows RT scheduling + DLL hardening, and the standalone headless `gamepods-core` CLI (`probe`, `pair`, `stream`). |

---

## Quickstart

### Prerequisites

- **Rust:** Stable toolchain pinned in [`rust-toolchain.toml`](rust-toolchain.toml) (`rustup` installs it automatically).
- **Linux:** Install ALSA and udev development headers plus `pkg-config`:
  ```bash
  sudo apt-get update && sudo apt-get install -y pkg-config libasound2-dev libudev-dev
  ```
  Grant non-root USB access to your dedicated Bluetooth adapter via a udev rule (replace `33fa`/`0012` with your adapter's VID/PID):
  ```udev
  SUBSYSTEM=="usb", ATTR{idVendor}=="33fa", ATTR{idProduct}=="0012", MODE="0666"
  ```
- **Windows:** Bind your **dedicated** USB Bluetooth adapter (keep your built-in Bluetooth untouched) to **WinUSB** (e.g. via Zadig).
- **macOS:** Plug in a supported USB Bluetooth adapter; `nusb` talks to it via IOKit user-space USB interfaces.

### Build, Test, and Run the Reference CLI

```bash
# Run the full hardware-free test suite (MemoryTransport + MockAudioCapture)
cargo test --workspace --locked

# Lint and verify rustdoc with warnings denied
cargo clippy --workspace --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

# Probe connected USB Bluetooth adapters, topology warnings, FDK-AAC, and saved keys
cargo run --release --bin gamepods-core -- probe

# Put your AirPods case in pairing mode (white flashing LED), then pair & stream in 30 ms Gaming Mode
cargo run --release --bin gamepods-core -- pair AA:BB:CC:DD:EE:FF --mode gaming

# Reconnect and stream later using saved link keys
cargo run --release --bin gamepods-core -- stream AA:BB:CC:DD:EE:FF --mode gaming
```

---

## Optional FDK-AAC Runtime Loading

`gamepods-core` ships with a built-in pure-Rust **SBC** encoder that works everywhere with zero external libraries. To negotiate **Apple AAC-ELD** (or standard **AAC-LC**), `gamepods-audio` dynamically loads a user-supplied Fraunhofer FDK-AAC shared library (`libfdk-aac`) at runtime via `libloading` — **no FDK-AAC binaries or headers are bundled in this repository**.

- Set `GAMEPODS_FDK_AAC_PATH` to an absolute path to a trusted `libfdk-aac` shared library (relative paths are rejected to prevent CWD hijack; on macOS Hardened Runtime apps, only Team-signed bundled libraries are loaded).
- If FDK-AAC is absent, `gamepods-engine` automatically falls back to pure-Rust SBC.

---

## Relationship to GamePods Apps

`gamepods-core` is the open-source Rust foundation behind **GamePods** (`https://gamepods.inhouse.sh`):

- **Open Source (`lprhodes/gamepods-core`, this repo):** Everything needed to pair, control, and stream low-latency Gaming Mode audio to AirPods in Rust on Windows, Linux, and macOS.
- **GamePods Apps (separate repository):** Commercial desktop apps for Windows & macOS (native tray/menu bar UI, per-game auto-switching, LAN companion API, Tether 5 GHz audio proxy, signed installers) and free iOS & Android companion apps.

---

## Protocol Research Credits

`gamepods-core` is an original clean-room Rust implementation written from scratch with zero copied third-party source code and zero GPL-only dependencies. We gratefully credit the open-source research that documented the underlying protocols and hardware quirks:

- **LibrePods** — public research into Apple Accessory Control Protocol (AACP / AAP) opcodes, listening modes, ear detection, battery telemetry, and AirPods Pro 3 sensors.
- **Ryan-Hancock/airpod-windows** — research into low-latency USB Bluetooth AAC-ELD streaming, Game Mode `0x0B` jitter buffer control, and Barrot USB HCI quirks.
- **Ripthulhu/airpods-dongle** — research into Raspberry Pi Pico 2 W USB audio + Bluetooth dongle bridging and HID feature-report RPC.
- **Google Bumble** — open-source Bluetooth host protocol reference designs for Classic HCI, L2CAP, SDP, AVDTP, and AVRCP.

---

## Contributing & Security

- See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, audio-thread rules, hardware-free testing, and how to submit USB dongle compatibility fixes.
- See [SECURITY.md](SECURITY.md) for security boundaries and private vulnerability reporting.
- See [CHANGELOG.md](CHANGELOG.md) for release history.

---

## License

Dual-licensed under either of:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this repository by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

*Apple and AirPods are trademarks of Apple Inc., registered in the U.S. and other countries. GamePods Core is an independent open-source project and is not affiliated with or endorsed by Apple Inc.*
