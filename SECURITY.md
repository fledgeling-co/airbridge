# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `airbridge` — for example, a parser panic or out-of-bounds read triggered by crafted Bluetooth/BLE packets, a link-key storage permission leak, an encryption downgrade bypass, or a dynamic library hijack in FDK-AAC loading — please **do not** open a public GitHub issue.

Instead, report it privately via **GitHub Security Advisories** ("Report a vulnerability" in the repository's **Security** tab) so we can investigate, prepare a fix, and coordinate disclosure responsibly.

Please include:
- The affected crate(s) and commit SHA / version
- Steps or a minimal packet/test vector to reproduce the issue
- Expected impact (DoS, memory safety, key disclosure, privilege escalation, etc.)

---

## Security Boundaries & Guarantees

`airbridge` enforces the following boundaries by design:

1. **Bluetooth / BLE Untrusted Input (`airbridge-bt`, `airbridge-protocol`):**
   - All incoming HCI, ACL, L2CAP, SDP, AVRCP, AACP, and BLE Continuity packets are parsed with checked lengths and bounded recursion to prevent crashes or resource exhaustion from nearby devices.
2. **Encryption Key Strength & L2CAP Security Mode 4 (`airbridge-bt/src/hci.rs`, `airbridge-bt/src/l2cap.rs`):**
   - `HCI_Set_Min_Encryption_Key_Size(16)` enforces a 128-bit minimum encryption key size against KNOB downgrade attacks, including on Barrot controllers where Secure Connections Host Support is disabled for firmware stability.
   - `HciHost::is_link_encrypted` only authorizes an ACL handle after `HCI_Read_Encryption_Key_Size` confirms `>= 16` octets; `L2capManager` rejects any incoming or outgoing non-SDP L2CAP channel (`PSM != 0x0001`) on unencrypted links (`SECURITY_BLOCK`).
   - SSP Just Works pairing defaults to disabled (fail-closed) and is scoped to the explicit target `BdAddr` during active pairing, rejecting unsolicited `IO_CAPABILITY_REQUEST`, `USER_CONFIRMATION_REQUEST`, and `LinkKeyNotification` overwrites from other devices.
3. **Link-Key Storage (`airbridge-bt/src/keystore.rs`):**
   - Paired Bluetooth link keys are persisted atomically via temporary files with restrictive `0o600` permissions on Unix. Never commit `keys.json` files.
4. **Optional Codec Loading (`airbridge-audio/src/codecs/eld.rs`, `airbridge-engine`):**
   - Process DLL search order is hardened on Windows (`SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` + `SetDllDirectoryW("")`) before any dynamic load.
   - `AIRBRIDGE_FDK_AAC_PATH` (and legacy alias `GAMEPODS_FDK_AAC_PATH`) and explicit library paths reject bare filenames, relative paths, and Windows UNC/network paths (`\\server\share`, `\\?\UNC\...`); only local absolute paths are accepted.
   - Automatic sibling DLL/dylib probing is restricted to trusted installation locations: on Windows, `exe.parent()` is only probed when residing under protected system/program directories (never arbitrary user-writable folders like `Downloads` or `Temp`); on macOS, automatic sibling/`Frameworks` probing is restricted to binaries executing inside a genuine `.app/Contents/MacOS/` bundle.
