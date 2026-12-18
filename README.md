<p align="center">
  <img src="assets/banner.png" alt="airbridge: pure-Rust user-space USB Bluetooth host stack and audio engine for low-latency AirPods Gaming Mode" width="100%" />
</p>

<p align="center">
  <strong>Open-source Rust Bluetooth &amp; audio core from <a href="https://www.fledgeling.app">Fledgeling</a>.</strong><br />
  Powering <a href="https://gamepods.inhouse.sh"><strong>GamePods</strong></a> — low-latency AirPods audio for desktop gaming.
</p>

<p align="center">
  <a href="https://github.com/fledgeling-co/airbridge/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/fledgeling-co/airbridge/actions/workflows/ci.yml/badge.svg" /></a>
  <a href="#license"><img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-5E2EC4?style=flat-square" /></a>
  <img alt="Rust 1.88+" src="https://img.shields.io/badge/rust-1.88%2B-4A4541?style=flat-square" />
  <a href="https://gamepods.inhouse.sh"><img alt="Get GamePods App — Lifetime License" src="https://img.shields.io/badge/GamePods%20App-Lifetime%20License%20%C2%B7%20No%20Subscriptions-7B3FE4?style=flat-square" /></a>
</p>

---

> [!IMPORTANT]
> ### Just want low-latency AirPods on your PC or Mac? Get [GamePods](https://gamepods.inhouse.sh)
>
> **`airbridge` is a developer-focused Rust library and headless command-line engine.** Running it directly means installing Rust, compiling from source, wiring USB drivers by hand, and typing Bluetooth MAC addresses into a terminal.
>
> If you just want your AirPods to work effortlessly for PC and Mac gaming, **buy the [GamePods](https://gamepods.inhouse.sh) desktop app** — built directly on `airbridge`:
>
> - **One-time lifetime license — no subscriptions, ever.** Pay once and own it forever. No accounts, no recurring fees, no cloud tracking.
> - **Plug-and-play desktop apps (Windows & macOS):** Signed installers, native system-tray and menu-bar flyout, guided USB dongle setup, and one-click `30 ms` Gaming Mode.
> - **Free iOS & Android companion apps:** Dynamic Island & Lock Screen Live Activities, Android Live Updates, instant PC ↔ phone handoff, and Apple Health audiogram import.
> - **Built for daily gaming:** Per-game auto-switching, ChatMix / per-app volume mixing, 10-band EQ with per-model AirPods acoustic profiles, spatial audio, and AirPods Pro 3 optical heart-rate overlay.
>
> **[Get GamePods (Lifetime License, No Subscriptions) → https://gamepods.inhouse.sh](https://gamepods.inhouse.sh)**

| | **[GamePods App](https://gamepods.inhouse.sh)** *(Recommended for gamers)* | **`airbridge`** *(This repo — developers & contributors)* |
| --- | --- | --- |
| **Pricing** | **One-time lifetime license, no subscriptions ever** (free iOS & Android companions) | Free & open source (`MIT OR Apache-2.0`) |
| **Setup** | Signed installers, guided USB adapter check, zero terminal commands | Rust toolchain, manual WinUSB/udev setup, headless CLI |
| **Interface** | Native Windows tray & macOS menu-bar UI + iOS & Android companions | Rust library crates + headless `airbridge` CLI |
| **Extra features** | Per-game auto-switching, LAN companion handoff, Live Activities, ChatMix UI, HR overlay | Core Bluetooth host stack, AACP `0x0B` Gaming Mode, DSP & codec primitives |
| **Best for** | Anyone who wants low-latency AirPods audio in 2 minutes | Rust developers, hardware hackers, and protocol contributors |

---

## What `airbridge` Solves

Standard OS Bluetooth audio stacks buffer A2DP stereo by 150–250 ms, drop into muffled HFP mono when a microphone opens, and hide Apple-specific AirPods controls. `airbridge` is a clean-room, cross-platform Rust engine that drives a dedicated USB Bluetooth adapter directly from user space across **Windows, Linux, and macOS** (`x86_64` and `aarch64`) — with zero kernel drivers, zero GPL dependencies, and zero C `libusb` or BlueZ bindings:

- **Pure-Rust USB Bluetooth Classic & BLE Host Stack (`airbridge-bt`):** Built directly on `nusb` + `tokio`, implementing HCI, peer-scoped SSP Just Works pairing, incoming connection adoption, L2CAP Security Mode 4 signaling (including AirPods Flush Timeout `0x02` acceptance), SDP server (`A2DP Source`, `AVRCP Controller/Target`), AVDTP 1.3 Source + `DelayReport` + RTP framing, AVRCP 1.6, KNOB 128-bit key-size verification (including key refresh `0x30`), and atomic `0o600` link-key persistence.
- **Real-World USB Dongle Quirks Solved:**
  - **Barrot `33FA:*` (e.g. UGREEN BT 6.0 `33FA:0012`) trailing-byte event trimming** and **BR/EDR Secure Connections TX-queue lockup workaround** (disables host Secure Connections on affected unpatched Barrot ROMs to eliminate deterministic ~750-packet / ~27 s `0x08` link timeouts while preserving `HCI_Set_Min_Encryption_Key_Size(16)` 128-bit KNOB defense).
  - **Discovery/connection race protection** (`0x0C Command Disallowed` inquiry cancellation + single controller-reset retry).
- **End-to-End AirPods H2 Gaming Mode Activation (`airbridge-engine`):**
  - AVDTP-before-AACP connect ordering with incoming AVRCP (`PSM 0x0017`) registration and `AACP` (`PSM 0x1001`, `MTU 4096`).
  - `550 ms` post-`AVDTP START` delay followed by `AACP 0x0B` (`GAME_MODE_JITTER`) encoded as little-endian `u32` milliseconds (`30 ms` Gaming, `60 ms` Balanced, `150 ms` Eco/Normal).
  - Fast `AVDTP SUSPEND -> 150 ms -> START` soft stream restarts without tearing down the ACL link.
- **Lock-Free Real-Time Audio Engine (`airbridge-audio`):**
  - `10 ms` (`480` stereo frames @ 48 kHz) frame pacer with coordinated `1.1x`/`0.9x` `BufferAdjuster` PLL drain, `< 15 ms` jitter grace, and `> 40 ms` stall detection.
  - Built-in pure-Rust A2DP **SBC** encoder out of the box, plus optional runtime-loaded Fraunhofer **FDK-AAC** (`libloading`) for **Apple AAC-ELD** and **AAC-LC**.
  - 10-band parametric EQ, per-model AirPods acoustic calibration profiles, sidetone/voice ducking, binaural spatializer, and acoustic round-trip latency calibration.
  - Windows real-time process tuning (`ABOVE_NORMAL_PRIORITY_CLASS`, EcoQoS disable, `timeBeginPeriod(1)`) and DLL search-order hardening (`SetDefaultDllDirectories` + `SetDllDirectoryW("")`).
- **Zero-OS Protocol Core (`airbridge-protocol`):**
  - Depends strictly on `serde` + `thiserror` so mobile FFI/JNI bridges (`aarch64-apple-ios`, `aarch64-linux-android`, etc.) can share codecs and model tables without pulling desktop USB or audio dependencies.

---

## Architecture & Workspace Crates

```mermaid
flowchart LR
    OS["OS Audio Capture<br/>WASAPI · CoreAudio Tap · PipeWire"]
    Audio["airbridge-audio<br/>Lock-free Ring · 10 ms Pacer · EQ · SBC / FDK-AAC ELD"]
    BT["airbridge-bt<br/>User-space USB HCI · L2CAP · SDP · AVDTP · AVRCP (nusb)"]
    Proto["airbridge-protocol<br/>Zero-OS AACP · BLE 0x07 · Models · Latency · Motion · PPG"]
    Engine["airbridge-engine + airbridge CLI<br/>DirectUsbSession · 550 ms AACP 0x0B · Win32 RT Hints"]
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
| [`crates/airbridge-protocol`](crates/airbridge-protocol) | **None** (`serde`, `thiserror`) | AirPods/Beats model capability table, Apple Continuity `0x07` BLE proximity parser, AACP (`PSM 0x1001`) codecs & `0x0B` jitter control, PPG heart-rate decoder, latency estimator & `BufferAdjuster`, EQ presets, motion math, RF/auto-switch/auto-pause state machines, Pico 2 W HID codec, shared leaf types. |
| [`crates/airbridge-bt`](crates/airbridge-bt) | `nusb` + `tokio` | Pure-Rust USB Bluetooth Classic & BLE host stack, Barrot quirks, KNOB 128-bit encryption floor & key-refresh verification, L2CAP Security Mode 4, SDP, AVDTP 1.3 + RTP framing, AVRCP 1.6, AACP IMU, link monitor, atomic `0o600` keystore, in-memory `MemoryTransport` for hardware-free testing. |
| [`crates/airbridge-audio`](crates/airbridge-audio) | `cpal`, `hidapi`, `libloading`, OS bindings | Lock-free SPSC ring buffer, `10 ms` pacer, pure-Rust SBC & runtime-loaded FDK-AAC ELD/AAC-LC encoders, 10-band EQ, sidetone/ducking, binaural spatializer, chimes, app mixer, acoustic latency benchmark, cross-platform OS audio/HID adapters & deterministic mocks. |
| [`crates/airbridge-engine`](crates/airbridge-engine) | Combines the 3 crates above | `DirectController`, `DirectStream`, `DirectUsbSession` (complete Gaming Mode connect/retry/`0x0B` handshake), microphone monitoring, Windows RT scheduling + DLL hardening, and the standalone headless `airbridge` CLI (`probe`, `pair`, `stream`). |

---

## Quickstart (For Developers)

> Not a developer? Skip the terminal and grab the plug-and-play **[GamePods app](https://gamepods.inhouse.sh)** — one-time lifetime license, no subscriptions ever.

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
cargo run --release --bin airbridge -- probe

# Put your AirPods case in pairing mode (white flashing LED), then pair & stream in 30 ms Gaming Mode
cargo run --release --bin airbridge -- pair AA:BB:CC:DD:EE:FF --mode gaming

# Reconnect and stream later using saved link keys
cargo run --release --bin airbridge -- stream AA:BB:CC:DD:EE:FF --mode gaming
```

---

## Optional FDK-AAC Runtime Loading

`airbridge` ships with a built-in pure-Rust **SBC** encoder that works everywhere with zero external libraries. To negotiate **Apple AAC-ELD** (or standard **AAC-LC**), `airbridge-audio` dynamically loads a user-supplied Fraunhofer FDK-AAC shared library (`libfdk-aac`) at runtime via `libloading` — **no FDK-AAC binaries or headers are bundled in this repository**.

- Set `AIRBRIDGE_FDK_AAC_PATH` (legacy alias `GAMEPODS_FDK_AAC_PATH` is also supported) to an explicit local absolute path to a trusted `libfdk-aac` shared library. Relative paths and Windows UNC/device paths are rejected to prevent hijack attacks; on macOS Hardened Runtime apps, only Team-signed bundled libraries are loaded.
- If FDK-AAC is absent, `airbridge-engine` automatically falls back to pure-Rust SBC.

---

## Protocol Research Credits

`airbridge` is an original clean-room Rust implementation written from scratch with zero copied third-party source code and zero GPL-only dependencies. We gratefully credit the open-source research that documented the underlying protocols and hardware quirks:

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

*Apple and AirPods are trademarks of Apple Inc., registered in the U.S. and other countries. AirBridge and GamePods are independent projects from [Fledgeling](https://www.fledgeling.app) and are not affiliated with or endorsed by Apple Inc.*
