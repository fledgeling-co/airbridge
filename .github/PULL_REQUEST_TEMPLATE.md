## Summary

<!-- Describe what this PR changes and why. Link any related issues (`Closes #123`). -->

## Crates Affected

- [ ] `airbridge-protocol` (zero-OS codecs & state machines)
- [ ] `airbridge-bt` (USB Bluetooth Classic/BLE host stack)
- [ ] `airbridge-audio` (capture, pacing, EQ/DSP, SBC/FDK-AAC codecs)
- [ ] `airbridge-engine` (Gaming Mode session & `airbridge` CLI)
- [ ] Docs / CI / Tooling

## Verification

### Automated Checks
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`
- [ ] `cargo test --workspace --locked`

### Hardware Verification (if applicable)
<!-- List exact OS, CPU arch, USB dongle VID:PID, AirPods model, and observed latency/stability, or write "N/A (pure logic / covered by MemoryTransport or MockAudioCapture)". -->
- **OS / Arch:**
- **USB Adapter (`VID:PID`):**
- **Headset Model:**
- **Observed Result:**

## Boundary & Safety Checklist

- [ ] `airbridge-protocol` introduces **zero** OS/USB/audio/runtime dependencies.
- [ ] Audio callback paths perform **zero** heap allocations and **zero** blocking locks (`try_lock` only).
- [ ] Untrusted Bluetooth/BLE/AACP inputs are bounds-checked and cannot panic.
- [ ] No GPL-only dependencies, FDK-AAC binaries, or private keys (`keys.json`, `.env`) were added.
- [ ] `CHANGELOG.md` updated under `[Unreleased]` (for user-visible or API changes).

## Licensing

By submitting this pull request, I confirm that my contribution is original clean-room work and is dual-licensed under **MIT OR Apache-2.0** per `CONTRIBUTING.md`.
