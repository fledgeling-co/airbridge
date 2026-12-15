# Contributing to GamePods Core

Thank you for your interest in contributing to `gamepods-core`! Whether you are adding support for a new USB Bluetooth dongle, improving AirPods AACP/H2 protocol coverage, refining PipeWire/CoreAudio/WASAPI capture, or writing tests, your help is welcome.

---

## Development Setup

1. **Install Rust** via [`rustup`](https://rustup.rs/). The repository pins its toolchain in [`rust-toolchain.toml`](rust-toolchain.toml) (`rustfmt` and `clippy` are installed automatically).
2. **Platform prerequisites:**
   - **Linux:** `sudo apt-get install -y pkg-config libasound2-dev libudev-dev`
   - **macOS:** Xcode Command Line Tools (`xcode-select --install`)
   - **Windows:** Visual Studio Build Tools with the C++ / Windows SDK workload
3. **Run the full verification suite before opening a PR:**
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --locked -- -D warnings
   RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
   cargo test --workspace --locked
   ```

---

## Testing Without Physical Hardware

Every major subsystem has deterministic in-memory test harnesses so contributors without a spare USB dongle or AirPods can still write and run thorough regression tests:

- **Bluetooth stack (`gamepods-bt`):** Use `MemoryTransport::pair()` or `MemoryTransport::pair_with_info(...)` in `crates/gamepods-bt/tests/bt_stack_tests.rs` to test HCI commands/events, Barrot quirks, L2CAP signaling, SDP, AVDTP, and AVRCP deterministically.
- **Audio & DSP (`gamepods-audio`):** Use `MockAudioCapture` and `mock_platform()` to test ring buffers, `FramePacer`, SBC encoding, EQ, sidetone, spatialization, and latency benchmarks without touching host audio devices.
- **Protocol (`gamepods-protocol`):** Pure-Rust unit tests with byte-exact golden fixtures.

---

## Architecture & Boundary Rules

Please keep these invariants intact in every pull request:

1. **Zero OS dependencies in `gamepods-protocol`:** `gamepods-protocol` must depend only on pure-Rust crates (`serde`, `thiserror`) so downstream iOS and Android bridges can compile it for mobile targets without pulling `nusb`, `cpal`, `hidapi`, `tokio`, or OS SDK bindings. CI enforces this with `cargo tree` and 5-target mobile `cargo check`.
2. **Real-time audio callback safety (`gamepods-audio`):** Never allocate on the heap, perform blocking I/O, or take blocking mutexes on the audio callback thread (`try_lock` and preallocated scratch buffers only).
3. **Untrusted peer input (`gamepods-bt` & `gamepods-protocol`):** Treat every Bluetooth HCI, ACL, L2CAP, SDP, AVRCP, AACP, and BLE Continuity packet as untrusted input — guard slice bounds, recursion depth, and UTF-8 decoding; never panic on malformed frames.
4. **Security defaults:** Preserve the minimum 128-bit encryption key size floor (`HCI_Set_Min_Encryption_Key_Size(16)`), atomic `0o600` link-key persistence, and absolute-path-only FDK-AAC loading.
5. **Clean-room & permissive licensing:** Do not copy GPL/LGPL source code or add GPL-only crates. Do not commit FDK-AAC binaries or headers to this repository.

---

## Adding USB Dongle Quirk or Headset Support

When adding a new USB Bluetooth controller quirk or AirPods/Beats model:

- Include the exact `VID:PID`, chipset/firmware revision, and observed HCI trace or behavior in your PR description.
- Add a deterministic unit test (e.g. via `MemoryTransport::pair_with_info` or `adapter_support_tier_for_ids`) that reproduces the quirk and verifies the fix.
- Update `CHANGELOG.md` under `[Unreleased]`.

---

## Pull Request Process

1. Fork the repository and create a topic branch from `main`.
2. Keep PRs focused on one coherent change.
3. Fill out `.github/PULL_REQUEST_TEMPLATE.md` completely, including what was verified on hardware vs. in-memory tests.
4. Ensure all GitHub Actions CI checks pass across Linux, macOS, and Windows (`x86_64` and `aarch64`).

---

## Licensing of Contributions

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in `gamepods-core` by you, as defined in the Apache-2.0 license, shall be dual-licensed under **MIT OR Apache-2.0** (see [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE)), without any additional terms or conditions.
