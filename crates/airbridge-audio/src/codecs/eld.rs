//! Optional runtime-loaded Fraunhofer FDK-AAC encoders for Apple AAC-ELD and A2DP AAC-LC.
//!
//! Zero proprietary or non-MIT codec binaries are bundled by default. On Windows/Linux, a
//! system-installed FDK-AAC library at a trusted absolute path (or `AIRBRIDGE_FDK_AAC_PATH` /
//! legacy `GAMEPODS_FDK_AAC_PATH`) automatically unlocks 48 kHz stereo 480-sample (`10 ms`) raw Access
//! Unit Apple AAC-ELD encoding (`160 kbps` / `256 kbps` CBR). On macOS, Hardened Runtime Library
//! Validation restricts automatic probing to Team-signed bundle-local `Contents/Frameworks` and
//! executable-sibling paths (ignoring env overrides in non-test builds). Otherwise
//! [`EldEncoder::is_available`] returns `false` and the application runs seamlessly with the
//! built-in pure-Rust SBC encoder.
//!
//! **Security hardening (DLL / dylib search-order hijack protection):**
//! - Bare relative filenames are NEVER searched or loaded.
//! - Every candidate path (explicit, environment variable, or OS/bundle path) MUST satisfy
//!   `Path::is_absolute()`.
//! - On macOS, user-writable Homebrew / `/usr/local` directories and `GAMEPODS_FDK_AAC_PATH`
//!   are never probed in production builds.
//! - On Windows, dynamic loading validates local drive-letter absolute paths (rejecting UNC
//!   shares and device paths), uses `LOAD_LIBRARY_SEARCH_SYSTEM32` so transitive DLLs cannot be
//!   hijacked from user-writable directories, resolves `System32` via `GetSystemDirectoryW`, only
//!   auto-probes `current_exe().parent()` inside administrator-protected `Program Files` roots,
//!   and [`harden_process_dll_search_order`] locks the process DLL search path via
//!   `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` and `SetDllDirectoryW("")`.

use std::ffi::{c_int, c_void};
use std::path::{Path, PathBuf};
use std::ptr;

use libloading::Library;

use super::CodecError;
use crate::ring::{CHANNELS, FRAME_SAMPLES_PER_CHANNEL, SAMPLE_RATE};

/// Environment variable allowing Windows/Linux users (and macOS tests) to point directly at an
/// **absolute** local `fdk-aac` shared library path. Relative values are rejected to prevent
/// search-order hijacking; ignored on macOS non-test builds for Hardened Runtime Library Validation.
pub const FDK_AAC_ENV_VAR: &str = "AIRBRIDGE_FDK_AAC_PATH";

/// Legacy environment variable alias kept for compatibility with existing GamePods installations.
pub const FDK_AAC_LEGACY_ENV_VAR: &str = "GAMEPODS_FDK_AAC_PATH";

// Fraunhofer FDK-AAC C ABI constants (`aacenc_lib.h`).
const AACENC_OK: c_int = 0;
const AACENC_AOT: c_int = 0x0100;
const AACENC_BITRATE: c_int = 0x0101;
const AACENC_BITRATEMODE: c_int = 0x0102;
const AACENC_SAMPLERATE: c_int = 0x0103;
const AACENC_SBR_MODE: c_int = 0x0104;
const AACENC_GRANULE_LENGTH: c_int = 0x0105;
const AACENC_CHANNELMODE: c_int = 0x0106;
const AACENC_CHANNELORDER: c_int = 0x0107;
const AACENC_AFTERBURNER: c_int = 0x0200;
const AACENC_PEAK_BITRATE: c_int = 0x0207;
const AACENC_TRANSMUX: c_int = 0x0300;
const AACENC_HEADER_PERIOD: c_int = 0x0301;

const AOT_AAC_LC: u32 = 2;
const AOT_MP2_AAC_LC: u32 = 129;
const AOT_ER_AAC_ELD: u32 = 39;
const MODE_2_STEREO: u32 = 2;
const CHANNEL_ORDER_WAV: u32 = 1;
const BITRATEMODE_CBR: u32 = 0;
const TT_MP4_RAW: u32 = 0;
const TT_MP4_LATM_MCP1: u32 = 6;
const IN_AUDIO_DATA: c_int = 0;
const OUT_BITSTREAM_DATA: c_int = 3;

type HandleAacEncoder = *mut c_void;

#[repr(C)]
struct AacEncBufDesc {
    num_bufs: c_int,
    bufs: *mut *mut c_void,
    buffer_identifiers: *mut c_int,
    buf_sizes: *mut c_int,
    buf_el_sizes: *mut c_int,
}

#[repr(C)]
struct AacEncInArgs {
    num_in_samples: c_int,
    num_anc_bytes: c_int,
}

#[repr(C)]
struct AacEncOutArgs {
    num_out_bytes: c_int,
    num_in_samples: c_int,
    num_anc_bytes: c_int,
    bit_res_state: c_int,
}

#[repr(C)]
struct AacEncInfoStruct {
    max_out_buf_bytes: u32,
    max_anc_bytes: u32,
    in_buf_fill_level: u32,
    input_channels: u32,
    frame_length: u32,
    n_delay: u32,
    n_delay_core: u32,
    conf_buf: [u8; 64],
    conf_size: u32,
}

impl Default for AacEncInfoStruct {
    fn default() -> Self {
        Self {
            max_out_buf_bytes: 0,
            max_anc_bytes: 0,
            in_buf_fill_level: 0,
            input_channels: 0,
            frame_length: 0,
            n_delay: 0,
            n_delay_core: 0,
            conf_buf: [0u8; 64],
            conf_size: 0,
        }
    }
}

type FnAacEncOpen = unsafe extern "C" fn(*mut HandleAacEncoder, u32, u32) -> c_int;
type FnAacEncClose = unsafe extern "C" fn(*mut HandleAacEncoder) -> c_int;
type FnAacEncSetParam = unsafe extern "C" fn(HandleAacEncoder, c_int, u32) -> c_int;
type FnAacEncEncode = unsafe extern "C" fn(
    HandleAacEncoder,
    *const AacEncBufDesc,
    *const AacEncBufDesc,
    *const AacEncInArgs,
    *mut AacEncOutArgs,
) -> c_int;
type FnAacEncInfo = unsafe extern "C" fn(HandleAacEncoder, *mut AacEncInfoStruct) -> c_int;

struct FdkSymbols {
    open: FnAacEncOpen,
    close: FnAacEncClose,
    set_param: FnAacEncSetParam,
    encode: FnAacEncEncode,
    info: FnAacEncInfo,
}

/// Hardens the OS dynamic library search path at process startup.
///
/// On Windows, calls `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` and
/// `SetDllDirectoryW("")` so implicit, delayed, or legacy DLL loads cannot be hijacked via the
/// current working directory or `PATH`.
/// On macOS/Linux, this is a safe no-op returning `true`.
pub fn harden_process_dll_search_order() -> bool {
    #[cfg(target_os = "windows")]
    {
        use windows::Win32::System::LibraryLoader::{
            SetDefaultDllDirectories, SetDllDirectoryW, LOAD_LIBRARY_SEARCH_SYSTEM32,
        };
        // SAFETY: Restricts default Windows DLL search directories to System32 only and strips
        // the current working directory from the legacy DLL search path.
        let default_ok = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) }.is_ok();
        let dir_ok = unsafe { SetDllDirectoryW(windows::core::w!("")) }.is_ok();
        default_ok && dir_ok
    }
    #[cfg(not(target_os = "windows"))]
    {
        true
    }
}

/// Target CBR bitrate presets for Apple AAC-ELD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum EldBitrate {
    /// 160 kbps CBR (low-bandwidth / strong RF stability).
    Kbps160,
    /// 256 kbps CBR (high-quality Apple AAC-ELD).
    Kbps256,
    /// Custom CBR bitrate in bits per second (`64_000..=512_000`).
    Custom(u32),
}

impl EldBitrate {
    pub const fn bps(self) -> u32 {
        match self {
            Self::Kbps160 => 160_000,
            Self::Kbps256 => 256_000,
            Self::Custom(bps) => bps,
        }
    }
}

/// Configuration for [`EldEncoder`].
#[derive(Debug, Clone)]
pub struct EldConfig {
    pub bitrate: EldBitrate,
    pub afterburner: bool,
    /// Optional explicit **absolute** path to a user-supplied FDK-AAC shared library.
    pub library_path: Option<PathBuf>,
}

impl Default for EldConfig {
    fn default() -> Self {
        Self {
            bitrate: EldBitrate::Kbps256,
            afterburner: true,
            library_path: None,
        }
    }
}

/// Result of probing for an optional FDK-AAC shared library.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EldAvailability {
    pub available: bool,
    pub library_path: Option<String>,
    pub reason: String,
    pub searched_candidates: Vec<String>,
}

/// Returns `true` only for local Windows drive-letter absolute paths (`C:\...`, `C:/...`, or
/// `\\?\C:\...`). Rejects UNC shares (`\\server\share\...`, `\\?\UNC\...`), device namespace
/// paths (`\\.\...`), drive-relative paths (`C:foo.dll`), root-relative paths (`\foo.dll`),
/// relative paths, and bare filenames.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn is_safe_windows_absolute_path(path: &str) -> bool {
    if path.is_empty() || path.contains('\0') {
        return false;
    }
    #[cfg(target_os = "windows")]
    {
        use std::path::{Component, Prefix};
        let mut comps = Path::new(path).components();
        let Some(Component::Prefix(prefix)) = comps.next() else {
            return false;
        };
        if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) {
            return false;
        }
        if !matches!(comps.next(), Some(Component::RootDir)) {
            return false;
        }
        comps.next().is_some()
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(rest) = path.strip_prefix(r"\\?\") {
            let rb = rest.as_bytes();
            rb.len() > 3
                && rb[0].is_ascii_alphabetic()
                && rb[1] == b':'
                && rb[2] == b'\\'
                && rb[3..].iter().any(|&b| b != b'\\')
        } else {
            let bytes = path.as_bytes();
            bytes.len() > 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && (bytes[2] == b'\\' || bytes[2] == b'/')
                && bytes[3..].iter().any(|&b| b != b'\\' && b != b'/')
        }
    }
}

fn is_valid_library_path(path: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        path.is_absolute() && path.to_str().is_some_and(is_safe_windows_absolute_path)
    }
    #[cfg(not(target_os = "windows"))]
    {
        path.is_absolute()
    }
}

#[cfg(target_os = "windows")]
fn windows_system32_dir() -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows::Win32::System::SystemInformation::GetSystemDirectoryW;

    // SAFETY: Standard Win32 query for required UTF-16 buffer length (including NUL terminator).
    let required = unsafe { GetSystemDirectoryW(None) } as usize;
    if required == 0 {
        return None;
    }
    let mut buf = vec![0u16; required];
    // SAFETY: `buf` has capacity `required` UTF-16 code units.
    let written = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    if written == 0 || written >= buf.len() {
        return None;
    }
    let path = PathBuf::from(OsString::from_wide(&buf[..written]));
    is_valid_library_path(&path).then_some(path)
}

/// Returns sibling FDK-AAC DLL candidates for `exe_path` ONLY when `exe_path` is a safe local
/// Windows path whose parent directory resides inside an administrator-protected `Program Files`
/// directory on `os_drive` (`<drive>:\Program Files\...` or `<drive>:\Program Files (x86)\...`).
///
/// Standalone executables in user-writable folders (such as `Downloads`, `Temp`, or `Desktop`)
/// receive an empty list so automatic probing never loads attacker-planted sibling DLLs.
#[cfg(any(target_os = "windows", test))]
fn windows_protected_exe_library_candidates(exe_path: &str, os_drive: char) -> Vec<String> {
    if !os_drive.is_ascii_alphabetic() || !is_safe_windows_absolute_path(exe_path) {
        return Vec::new();
    }
    let (prefix, body) = match exe_path.strip_prefix(r"\\?\") {
        Some(rest) => (r"\\?\", rest),
        None => ("", exe_path),
    };
    let normalized = body.replace('/', "\\");
    let Some((parent, file_name)) = normalized.rsplit_once('\\') else {
        return Vec::new();
    };
    if file_name.is_empty() {
        return Vec::new();
    }
    // Reject any dot/parent-dir traversal segments before prefix matching.
    if normalized
        .split('\\')
        .skip(1)
        .any(|seg| seg == "." || seg == "..")
    {
        return Vec::new();
    }

    let drive = os_drive.to_ascii_lowercase();
    let parent_lower = parent.to_ascii_lowercase();
    let pf_prefix = format!("{drive}:\\program files\\");
    let pf86_prefix = format!("{drive}:\\program files (x86)\\");
    if !parent_lower.starts_with(&pf_prefix) && !parent_lower.starts_with(&pf86_prefix) {
        return Vec::new();
    }

    let mut out = Vec::with_capacity(3);
    for name in ["fdk-aac-2.dll", "libfdk-aac-2.dll", "libfdk-aac.dll"] {
        let candidate = format!("{prefix}{parent}\\{name}");
        if is_safe_windows_absolute_path(&candidate) && !out.contains(&candidate) {
            out.push(candidate);
        }
    }
    out
}

fn push_absolute_candidate(paths: &mut Vec<String>, candidate: &Path) {
    if is_valid_library_path(candidate) {
        let s = candidate.to_string_lossy().into_owned();
        if !s.is_empty() && !paths.contains(&s) {
            paths.push(s);
        }
    }
}

/// Returns bundle-local FDK-AAC dylib candidates ONLY when `exe_path` resides inside a
/// genuine macOS `<Bundle>.app/Contents/MacOS/<binary>` layout.
///
/// Standalone CLI binaries (e.g. `/usr/local/bin/airbridge`, `/opt/homebrew/bin/airbridge`,
/// or `~/Downloads/airbridge`) receive an empty list so automatic probing never loads
/// unsigned dylibs from user-writable directories.
#[cfg(any(target_os = "macos", all(test, unix)))]
fn macos_bundle_library_candidates(exe_path: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Some(macos_dir) = exe_path.parent() else {
        return out;
    };
    if !macos_dir.is_absolute() || macos_dir.file_name().and_then(|n| n.to_str()) != Some("MacOS") {
        return out;
    }
    let Some(contents_dir) = macos_dir.parent() else {
        return out;
    };
    if contents_dir.file_name().and_then(|n| n.to_str()) != Some("Contents") {
        return out;
    }
    let Some(bundle_dir) = contents_dir.parent() else {
        return out;
    };
    if bundle_dir.extension().and_then(|e| e.to_str()) != Some("app") {
        return out;
    }
    let frameworks = contents_dir.join("Frameworks");
    for name in ["libfdk-aac.2.dylib", "libfdk-aac.dylib"] {
        push_absolute_candidate(&mut out, &frameworks.join(name));
    }
    for name in ["libfdk-aac.2.dylib", "libfdk-aac.dylib"] {
        push_absolute_candidate(&mut out, &macos_dir.join(name));
    }
    out
}

/// Returns the ordered list of strictly **absolute** shared-library candidate paths for the
/// current OS. Bare relative filenames are never returned.
pub fn candidate_library_paths(explicit_path: Option<&Path>) -> Vec<String> {
    let mut paths = Vec::new();
    if let Some(p) = explicit_path {
        push_absolute_candidate(&mut paths, p);
    }
    #[cfg(any(not(target_os = "macos"), test))]
    for var_name in [FDK_AAC_ENV_VAR, FDK_AAC_LEGACY_ENV_VAR] {
        if let Ok(env_path) = std::env::var(var_name) {
            let trimmed = env_path.trim();
            if !trimmed.is_empty() {
                push_absolute_candidate(&mut paths, Path::new(trimmed));
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(sys32) = windows_system32_dir() {
            for name in ["fdk-aac-2.dll", "libfdk-aac-2.dll", "libfdk-aac.dll"] {
                push_absolute_candidate(&mut paths, &sys32.join(name));
            }
            let os_drive = sys32.to_str().and_then(|s| {
                let rest = s.strip_prefix(r"\\?\").unwrap_or(s);
                rest.chars().next().filter(|c| c.is_ascii_alphabetic())
            });
            if let (Some(drive), Ok(exe)) = (os_drive, std::env::current_exe()) {
                let exe = exe.canonicalize().unwrap_or(exe);
                if let Some(exe_str) = exe.to_str() {
                    for candidate in windows_protected_exe_library_candidates(exe_str, drive) {
                        if !paths.contains(&candidate) {
                            paths.push(candidate);
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        // Only probe Team-signed `.app/Contents/Frameworks` & `.app/Contents/MacOS` paths when
        // running from an actual `.app` bundle (never user-writable Homebrew, `/usr/local/Frameworks`,
        // or standalone CLI directories like `~/Downloads`).
        if let Ok(exe) = std::env::current_exe() {
            let exe = exe.canonicalize().unwrap_or(exe);
            for candidate in macos_bundle_library_candidates(&exe) {
                if !paths.contains(&candidate) {
                    paths.push(candidate);
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        for abs in [
            "/usr/lib/x86_64-linux-gnu/libfdk-aac.so.2",
            "/usr/lib/aarch64-linux-gnu/libfdk-aac.so.2",
            "/usr/lib64/libfdk-aac.so.2",
            "/usr/local/lib/libfdk-aac.so.2",
        ] {
            push_absolute_candidate(&mut paths, Path::new(abs));
        }
    }

    paths
}

unsafe fn open_validated_library(candidate: &Path) -> Result<Library, String> {
    if !is_valid_library_path(candidate) {
        return Err(format!(
            "refusing to load non-absolute or untrusted FDK-AAC library path: {}",
            candidate.display()
        ));
    }

    #[cfg(target_os = "windows")]
    {
        use libloading::os::windows::{Library as WinLibrary, LOAD_LIBRARY_SEARCH_SYSTEM32};
        // Load only from the validated full path and restrict transitive DLL resolution to
        // System32 so co-located DLLs in writable directories can never be hijacked.
        WinLibrary::load_with_flags(candidate, LOAD_LIBRARY_SEARCH_SYSTEM32)
            .map(Library::from)
            .map_err(|e| e.to_string())
    }

    #[cfg(not(target_os = "windows"))]
    {
        Library::new(candidate).map_err(|e| e.to_string())
    }
}

fn load_fdk_library(
    explicit_path: Option<&Path>,
) -> Result<(Library, FdkSymbols, String), (String, Vec<String>)> {
    if let Some(p) = explicit_path {
        if !is_valid_library_path(p) {
            return Err((
                format!(
                    "explicit FDK-AAC library path must be a local absolute path, rejected: {}",
                    p.display()
                ),
                Vec::new(),
            ));
        }
    }

    let candidates = candidate_library_paths(explicit_path);
    let mut last_err = String::from("no absolute candidate paths found");

    for candidate in &candidates {
        let path = Path::new(candidate);
        if !is_valid_library_path(path) {
            continue;
        }
        // SAFETY: Loading a validated absolute FDK-AAC path with hardened OS search flags.
        let lib = match unsafe { open_validated_library(path) } {
            Ok(lib) => lib,
            Err(e) => {
                last_err = format!("{candidate}: {e}");
                continue;
            }
        };

        // SAFETY: Resolving standard `aacenc_lib.h` C symbols and immediately validating presence.
        let resolved = unsafe {
            let open = lib.get::<FnAacEncOpen>(b"aacEncOpen\0").map(|s| *s);
            let close = lib.get::<FnAacEncClose>(b"aacEncClose\0").map(|s| *s);
            let set_param = lib
                .get::<FnAacEncSetParam>(b"aacEncoder_SetParam\0")
                .map(|s| *s);
            let encode = lib.get::<FnAacEncEncode>(b"aacEncEncode\0").map(|s| *s);
            let info = lib.get::<FnAacEncInfo>(b"aacEncInfo\0").map(|s| *s);
            match (open, close, set_param, encode, info) {
                (Ok(open), Ok(close), Ok(set_param), Ok(encode), Ok(info)) => Ok(FdkSymbols {
                    open,
                    close,
                    set_param,
                    encode,
                    info,
                }),
                _ => Err("library missing required FDK-AAC encoder symbols".to_string()),
            }
        };

        match resolved {
            Ok(syms) => return Ok((lib, syms, candidate.clone())),
            Err(e) => last_err = format!("{candidate}: {e}"),
        }
    }

    Err((last_err, candidates))
}

/// Optional runtime-loaded Apple AAC-ELD 48 kHz stereo 480-sample (`10 ms`) encoder.
pub struct EldEncoder {
    core: FdkEncoder,
    config: EldConfig,
}

/// AAC-LC for A2DP. Each call accepts 1024 stereo PCM frames and emits a LATM AudioMuxElement.
pub struct AacLcEncoder {
    core: FdkEncoder,
    format: FdkFormat,
    bitrate: u32,
}

impl AacLcEncoder {
    pub const SAMPLES_PER_CHANNEL: usize = 1024;
    pub const FRAME_SAMPLES: usize = Self::SAMPLES_PER_CHANNEL * CHANNELS;

    pub fn new(bitrate: u32, mpeg2_compatibility: bool) -> Result<Self, CodecError> {
        if !(64_000..=512_000).contains(&bitrate) {
            return Err(CodecError::InvalidConfig(format!(
                "AAC-LC bitrate {bitrate} bps out of supported range 64000..=512000"
            )));
        }
        let format = FdkFormat::AacLc {
            mpeg2_compatibility,
        };
        let core = FdkEncoder::new(format, bitrate, true, None)?;
        Ok(Self {
            core,
            format,
            bitrate,
        })
    }

    pub fn reset(&mut self) -> Result<(), CodecError> {
        self.core = FdkEncoder::new(self.format, self.bitrate, true, None)?;
        Ok(())
    }

    pub fn encode_frame(&mut self, pcm: &[i16]) -> Result<Vec<u8>, CodecError> {
        self.core.encode_frame(pcm)
    }
}

#[derive(Clone, Copy)]
enum FdkFormat {
    Eld,
    AacLc { mpeg2_compatibility: bool },
}

struct FdkEncoder {
    handle: HandleAacEncoder,
    symbols: FdkSymbols,
    library_path: String,
    out_buf: Vec<u8>,
    asc: Vec<u8>,
    frame_length: usize,
    encoder_delay: u32,
    // Kept last so the shared library remains loaded until after `Drop::drop` closes `handle`.
    _library: Library,
}

// SAFETY: `FdkEncoder` uniquely owns the opaque FDK-AAC encoder handle and does not share it
// across threads without `&mut self`.
unsafe impl Send for FdkEncoder {}

impl EldEncoder {
    /// Returns `true` if a compatible FDK-AAC shared library can be loaded.
    pub fn is_available() -> bool {
        Self::probe().available
    }

    /// Probes trusted absolute library paths (bundle-local `Contents/Frameworks` on macOS;
    /// absolute OS paths and `GAMEPODS_FDK_AAC_PATH` on Windows/Linux) without creating an encoder.
    pub fn probe() -> EldAvailability {
        Self::probe_with_path(None)
    }

    /// Probes an explicit absolute library path first, followed by trusted absolute search paths
    /// (bundle-local `Contents/Frameworks` on macOS).
    pub fn probe_with_path(explicit_path: Option<&Path>) -> EldAvailability {
        let candidates = candidate_library_paths(explicit_path);
        match load_fdk_library(explicit_path) {
            Ok((_lib, _syms, path)) => EldAvailability {
                available: true,
                library_path: Some(path),
                reason: "FDK-AAC library loaded successfully".to_string(),
                searched_candidates: candidates,
            },
            Err((err, searched)) => {
                #[cfg(target_os = "macos")]
                let reason = format!(
                    "optional bundled FDK-AAC library not found in app Contents/Frameworks ({err}); SBC remains available"
                );
                #[cfg(not(target_os = "macos"))]
                let reason =
                    format!("optional FDK-AAC library not found ({err}); SBC remains available");
                EldAvailability {
                    available: false,
                    library_path: None,
                    reason,
                    searched_candidates: searched,
                }
            }
        }
    }

    /// Opens and configures a 48 kHz stereo `480`-sample (`10 ms`) Apple AAC-ELD encoder.
    pub fn new(config: EldConfig) -> Result<Self, CodecError> {
        let bps = config.bitrate.bps();
        if !(64_000..=512_000).contains(&bps) {
            return Err(CodecError::InvalidConfig(format!(
                "AAC-ELD bitrate {bps} bps out of supported range 64000..=512000"
            )));
        }

        let core = FdkEncoder::new(
            FdkFormat::Eld,
            bps,
            config.afterburner,
            config.library_path.as_deref(),
        )?;
        Ok(Self { core, config })
    }

    /// Encodes one 10 ms stereo PCM frame into a raw AAC-ELD access unit.
    pub fn encode_frame(&mut self, pcm: &[i16]) -> Result<Vec<u8>, CodecError> {
        self.core.encode_frame(pcm)
    }

    /// Updates the CBR bitrate dynamically (e.g. `160 kbps` <-> `256 kbps`).
    pub fn set_bitrate(&mut self, bitrate: EldBitrate) -> Result<(), CodecError> {
        let bps = bitrate.bps();
        if !(64_000..=512_000).contains(&bps) {
            return Err(CodecError::InvalidConfig(format!(
                "AAC-ELD bitrate {bps} bps out of supported range 64000..=512000"
            )));
        }
        self.core.set_bitrate(bps)?;
        self.config.bitrate = bitrate;
        Ok(())
    }

    /// Returns the AudioSpecificConfig bytes reported by FDK-AAC.
    pub fn asc_bytes(&self) -> &[u8] {
        &self.core.asc
    }

    /// Returns the loaded shared library path string.
    pub fn library_path(&self) -> &str {
        &self.core.library_path
    }

    /// Returns the encoder granule frame length in samples per channel (expected `480`).
    pub const fn frame_length(&self) -> usize {
        self.core.frame_length
    }

    /// Returns the algorithmic encoder delay in samples per channel.
    pub const fn encoder_delay_samples(&self) -> u32 {
        self.core.encoder_delay
    }

    /// Returns the active [`EldConfig`].
    pub fn config(&self) -> &EldConfig {
        &self.config
    }
}

impl FdkEncoder {
    fn new(
        format: FdkFormat,
        bps: u32,
        afterburner: bool,
        path: Option<&Path>,
    ) -> Result<Self, CodecError> {
        if let Some(explicit) = path {
            if !is_valid_library_path(explicit) {
                return Err(CodecError::InvalidConfig(format!(
                    "FDK-AAC library_path must be a local absolute path, got: {}",
                    explicit.display()
                )));
            }
        }

        let (library, symbols, library_path) =
            load_fdk_library(path).map_err(|(err, _)| CodecError::LibraryUnavailable(err))?;

        let mut handle: HandleAacEncoder = ptr::null_mut();
        // SAFETY: Calling validated FDK-AAC C API functions with initialized pointers.
        unsafe {
            check_fdk(
                "aacEncOpen",
                (symbols.open)(&mut handle, 0, CHANNELS as u32),
            )?;
        }

        let init_result = (|| -> Result<AacEncInfoStruct, CodecError> {
            // SAFETY: Setting standard parameters on the live FDK encoder handle.
            unsafe {
                let set = |param: c_int, val: u32| -> Result<(), CodecError> {
                    check_fdk(
                        "aacEncoder_SetParam",
                        (symbols.set_param)(handle, param, val),
                    )
                };
                let object_type = match format {
                    FdkFormat::Eld => AOT_ER_AAC_ELD,
                    FdkFormat::AacLc {
                        mpeg2_compatibility: false,
                    } => AOT_AAC_LC,
                    FdkFormat::AacLc {
                        mpeg2_compatibility: true,
                    } => AOT_MP2_AAC_LC,
                };
                set(AACENC_AOT, object_type)?;
                set(AACENC_SAMPLERATE, SAMPLE_RATE)?;
                set(AACENC_CHANNELMODE, MODE_2_STEREO)?;
                set(AACENC_CHANNELORDER, CHANNEL_ORDER_WAV)?;
                set(AACENC_BITRATEMODE, BITRATEMODE_CBR)?;
                set(AACENC_BITRATE, bps)?;
                let expected_length = match format {
                    FdkFormat::Eld => {
                        set(AACENC_GRANULE_LENGTH, FRAME_SAMPLES_PER_CHANNEL as u32)?;
                        set(AACENC_SBR_MODE, 0)?;
                        set(AACENC_TRANSMUX, TT_MP4_RAW)?;
                        FRAME_SAMPLES_PER_CHANNEL
                    }
                    FdkFormat::AacLc { .. } => {
                        set(AACENC_PEAK_BITRATE, bps)?;
                        set(AACENC_TRANSMUX, TT_MP4_LATM_MCP1)?;
                        set(AACENC_HEADER_PERIOD, 1)?;
                        AacLcEncoder::SAMPLES_PER_CHANNEL
                    }
                };
                set(AACENC_AFTERBURNER, u32::from(afterburner))?;

                // Finalize encoder configuration by calling `aacEncEncode` with null descriptors.
                check_fdk(
                    "aacEncEncode(init)",
                    (symbols.encode)(
                        handle,
                        ptr::null(),
                        ptr::null(),
                        ptr::null(),
                        ptr::null_mut(),
                    ),
                )?;

                let mut info = AacEncInfoStruct::default();
                check_fdk("aacEncInfo", (symbols.info)(handle, &mut info))?;
                if info.frame_length as usize != expected_length
                    || info.input_channels as usize != CHANNELS
                {
                    return Err(CodecError::InvalidConfig(
                        "Unexpected FDK-AAC input format".into(),
                    ));
                }
                Ok(info)
            }
        })();

        let info = match init_result {
            Ok(info) => info,
            Err(e) => {
                // SAFETY: Closing partially initialized encoder handle on failure.
                unsafe {
                    let _ = (symbols.close)(&mut handle);
                }
                return Err(e);
            }
        };

        let max_out = (info.max_out_buf_bytes as usize).max(2048);
        let asc_len = (info.conf_size as usize).min(info.conf_buf.len());

        Ok(Self {
            handle,
            symbols,
            library_path,
            out_buf: vec![0u8; max_out],
            asc: info.conf_buf[..asc_len].to_vec(),
            frame_length: info.frame_length as usize,
            encoder_delay: info.n_delay,
            _library: library,
        })
    }

    fn encode_frame(&mut self, pcm: &[i16]) -> Result<Vec<u8>, CodecError> {
        let expected = self.frame_length * CHANNELS;
        if pcm.len() != expected {
            return Err(CodecError::InvalidFrameLength {
                expected,
                actual: pcm.len(),
            });
        }

        let mut in_ptr = pcm.as_ptr() as *mut c_void;
        let mut in_id = IN_AUDIO_DATA;
        let mut in_size = std::mem::size_of_val(pcm) as c_int;
        let mut in_el_size = std::mem::size_of::<i16>() as c_int;
        let in_desc = AacEncBufDesc {
            num_bufs: 1,
            bufs: &mut in_ptr,
            buffer_identifiers: &mut in_id,
            buf_sizes: &mut in_size,
            buf_el_sizes: &mut in_el_size,
        };

        let mut out_ptr = self.out_buf.as_mut_ptr() as *mut c_void;
        let mut out_id = OUT_BITSTREAM_DATA;
        let mut out_size = self.out_buf.len() as c_int;
        let mut out_el_size = 1 as c_int;
        let out_desc = AacEncBufDesc {
            num_bufs: 1,
            bufs: &mut out_ptr,
            buffer_identifiers: &mut out_id,
            buf_sizes: &mut out_size,
            buf_el_sizes: &mut out_el_size,
        };

        let in_args = AacEncInArgs {
            num_in_samples: pcm.len() as c_int,
            num_anc_bytes: 0,
        };
        let mut out_args = AacEncOutArgs {
            num_out_bytes: 0,
            num_in_samples: 0,
            num_anc_bytes: 0,
            bit_res_state: 0,
        };

        // SAFETY: Descriptors point to live stack/slice buffers for the duration of this call.
        unsafe {
            check_fdk(
                "aacEncEncode",
                (self.symbols.encode)(self.handle, &in_desc, &out_desc, &in_args, &mut out_args),
            )?;
        }

        let n = (out_args.num_out_bytes.max(0) as usize).min(self.out_buf.len());
        Ok(self.out_buf[..n].to_vec())
    }

    fn set_bitrate(&mut self, bps: u32) -> Result<(), CodecError> {
        // SAFETY: Updating bitrate on live encoder handle.
        unsafe {
            check_fdk(
                "aacEncoder_SetParam(BITRATE)",
                (self.symbols.set_param)(self.handle, AACENC_BITRATE, bps),
            )
        }
    }
}

impl std::fmt::Debug for EldEncoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EldEncoder")
            .field("library_path", &self.library_path())
            .field("bitrate_bps", &self.config.bitrate.bps())
            .field("frame_length", &self.frame_length())
            .field("encoder_delay", &self.encoder_delay_samples())
            .finish()
    }
}

impl Drop for FdkEncoder {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: Handle was opened by `aacEncOpen` and `_library` is still alive.
            unsafe {
                let _ = (self.symbols.close)(&mut self.handle);
            }
            self.handle = ptr::null_mut();
        }
    }
}

#[inline]
fn check_fdk(func: &'static str, code: c_int) -> Result<(), CodecError> {
    if code == AACENC_OK {
        Ok(())
    } else {
        Err(CodecError::FdkError { func, code })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ring::FRAME_SAMPLES;

    #[test]
    #[ignore = "requires a trusted FDK-AAC library at GAMEPODS_FDK_AAC_PATH"]
    fn trusted_fdk_encodes_aac_lc_with_in_band_latm_config() {
        for mpeg2 in [false, true] {
            assert_lc_latm_output(mpeg2);
        }
    }

    fn assert_lc_latm_output(mpeg2: bool) {
        let mut encoder = AacLcEncoder::new(256_000, mpeg2).unwrap();
        let samples = [0; AacLcEncoder::FRAME_SAMPLES];
        assert!(matches!(
            encoder.encode_frame(&samples[..FRAME_SAMPLES]),
            Err(CodecError::InvalidFrameLength { .. })
        ));
        let first = (0..8)
            .find_map(|_| {
                let output = encoder.encode_frame(&samples).unwrap();
                (!output.is_empty()).then_some(output)
            })
            .expect("AAC-LC output");
        assert_eq!(
            first[0] & 0x80,
            0,
            "AudioMuxElement must include its StreamMuxConfig"
        );
        let next = encoder.encode_frame(&samples).unwrap();
        assert_eq!(
            next[0] & 0x80,
            0,
            "The next AudioMuxElement repeats its StreamMuxConfig"
        );
    }

    #[test]
    fn candidate_paths_are_strictly_absolute_never_bare_filenames() {
        let paths = candidate_library_paths(None);
        #[cfg(not(target_os = "macos"))]
        assert!(!paths.is_empty());
        for p in &paths {
            assert!(
                Path::new(p).is_absolute(),
                "candidate FDK-AAC path must be strictly absolute, found relative: {p}"
            );
            #[cfg(target_os = "macos")]
            {
                assert!(
                    !p.starts_with("/opt/homebrew/") && !p.starts_with("/usr/local/"),
                    "macOS candidates must never probe user-writable Homebrew or /usr/local paths: {p}"
                );
            }
        }

        // macOS bundle check must accept genuine `.app/Contents/MacOS/` binaries and reject
        // standalone CLI paths (Homebrew, /usr/local/bin, Downloads, cargo target/debug/deps).
        #[cfg(unix)]
        {
            let app_paths = macos_bundle_library_candidates(Path::new(
                "/Applications/GamePods.app/Contents/MacOS/gamepods-tray",
            ));
            assert_eq!(
                app_paths,
                vec![
                    "/Applications/GamePods.app/Contents/Frameworks/libfdk-aac.2.dylib",
                    "/Applications/GamePods.app/Contents/Frameworks/libfdk-aac.dylib",
                    "/Applications/GamePods.app/Contents/MacOS/libfdk-aac.2.dylib",
                    "/Applications/GamePods.app/Contents/MacOS/libfdk-aac.dylib",
                ]
            );
            for non_bundle in [
                "/opt/homebrew/bin/airbridge",
                "/usr/local/bin/airbridge",
                "/Users/alice/Downloads/airbridge",
                "/Users/alice/Downloads/GamePods.app/MacOS/airbridge",
                "/Users/alice/Contents/MacOS/airbridge",
            ] {
                assert!(
                    macos_bundle_library_candidates(Path::new(non_bundle)).is_empty(),
                    "non-bundle macOS path must not auto-probe dylibs: {non_bundle}"
                );
            }
        }
    }

    #[test]
    fn relative_explicit_paths_are_rejected_for_hijack_protection() {
        let rel_paths = candidate_library_paths(Some(Path::new("fdk-aac-2.dll")));
        assert!(
            !rel_paths.iter().any(|p| p == "fdk-aac-2.dll"),
            "relative explicit path must not enter candidate list"
        );

        let probe = EldEncoder::probe_with_path(Some(Path::new("./libfdk-aac.dylib")));
        assert!(!probe.available);
        assert!(probe.reason.contains("absolute"));

        let cfg = EldConfig {
            bitrate: EldBitrate::Kbps256,
            afterburner: true,
            library_path: Some(PathBuf::from("fdk-aac-2.dll")),
        };
        let err = EldEncoder::new(cfg).unwrap_err();
        assert!(matches!(err, CodecError::InvalidConfig(_)));
    }

    #[test]
    fn windows_unc_device_and_relative_paths_are_rejected() {
        for rejected in [
            r"\\evil\share\fdk-aac-2.dll",
            r"\\?\UNC\evil\share\fdk.dll",
            r"\\.\C:\Windows\System32\fdk-aac-2.dll",
            r"\\.\pipe\fdk-aac",
            r"C:fdk-aac-2.dll",
            r"\Windows\System32\fdk-aac-2.dll",
            "fdk-aac-2.dll",
            "./fdk-aac-2.dll",
            r"C:\",
            r"\\?\C:\",
            "",
        ] {
            assert!(
                !is_safe_windows_absolute_path(rejected),
                "expected unsafe Windows path to be rejected: {rejected}"
            );
        }

        for accepted in [
            r"C:\Windows\System32\fdk-aac-2.dll",
            "C:/Program Files/GamePods/fdk-aac-2.dll",
            r"\\?\C:\Program Files\GamePods\fdk-aac-2.dll",
        ] {
            assert!(
                is_safe_windows_absolute_path(accepted),
                "expected local Windows drive-letter path to be accepted: {accepted}"
            );
        }
    }

    #[test]
    fn windows_writable_exe_dirs_are_not_auto_probed() {
        for untrusted in [
            r"C:\Users\Alice\Downloads\airbridge.exe",
            r"C:\Users\Alice\Desktop\airbridge.exe",
            r"C:\Temp\airbridge.exe",
            r"C:\Program Files Evil\GamePods\airbridge.exe",
            r"C:\Program Files\..\Users\Alice\Downloads\airbridge.exe",
            r"\\evil\share\Program Files\GamePods\airbridge.exe",
            r"D:\Program Files\GamePods\airbridge.exe",
        ] {
            assert!(
                windows_protected_exe_library_candidates(untrusted, 'C').is_empty(),
                "untrusted Windows executable directory must not be auto-probed: {untrusted}"
            );
        }

        assert_eq!(
            windows_protected_exe_library_candidates(
                r"C:\Program Files\GamePods\airbridge.exe",
                'C'
            ),
            vec![
                r"C:\Program Files\GamePods\fdk-aac-2.dll",
                r"C:\Program Files\GamePods\libfdk-aac-2.dll",
                r"C:\Program Files\GamePods\libfdk-aac.dll",
            ]
        );
        assert_eq!(
            windows_protected_exe_library_candidates(
                r"\\?\C:\Program Files (x86)\GamePods\airbridge.exe",
                'C'
            ),
            vec![
                r"\\?\C:\Program Files (x86)\GamePods\fdk-aac-2.dll",
                r"\\?\C:\Program Files (x86)\GamePods\libfdk-aac-2.dll",
                r"\\?\C:\Program Files (x86)\GamePods\libfdk-aac.dll",
            ]
        );
    }

    #[test]
    fn harden_process_dll_search_order_succeeds() {
        assert!(harden_process_dll_search_order());
    }

    #[test]
    fn probe_runs_cleanly_without_panicking() {
        let avail = EldEncoder::probe();
        #[cfg(not(target_os = "macos"))]
        assert!(!avail.searched_candidates.is_empty());
        assert_eq!(avail.available, EldEncoder::is_available());
    }

    #[test]
    fn missing_absolute_library_returns_clean_error() {
        let abs_missing = if cfg!(target_os = "windows") {
            PathBuf::from(r"C:\NonExistentGamePodsDir\fdk-aac-2.dll")
        } else {
            PathBuf::from("/nonexistent/libfdk-aac-missing.dylib")
        };
        let cfg = EldConfig {
            bitrate: EldBitrate::Kbps160,
            afterburner: true,
            library_path: Some(abs_missing),
        };
        if !EldEncoder::is_available() {
            let err = EldEncoder::new(cfg).unwrap_err();
            assert!(matches!(err, CodecError::LibraryUnavailable(_)));
        }
    }

    #[test]
    fn invalid_bitrate_rejected_before_dlopen() {
        let cfg = EldConfig {
            bitrate: EldBitrate::Custom(1_000),
            ..Default::default()
        };
        let err = EldEncoder::new(cfg).unwrap_err();
        assert!(matches!(err, CodecError::InvalidConfig(_)));
    }

    #[test]
    fn aac_lc_invalid_bitrate_rejected_before_dlopen() {
        for (bitrate, mpeg2) in [(0, false), (1_000, false), (63_999, true), (512_001, false)] {
            let err = AacLcEncoder::new(bitrate, mpeg2)
                .err()
                .expect("expected invalid bitrate error");
            assert!(
                matches!(err, CodecError::InvalidConfig(_)),
                "expected InvalidConfig for bitrate {bitrate}, got {err:?}"
            );
        }
    }

    #[test]
    #[ignore = "requires a trusted FDK-AAC library at GAMEPODS_FDK_AAC_PATH"]
    fn real_fdk_encodes_480_sample_stereo_at_both_presets() {
        let library_path = PathBuf::from(std::env::var_os(FDK_AAC_ENV_VAR).expect(FDK_AAC_ENV_VAR));
        for bitrate in [EldBitrate::Kbps160, EldBitrate::Kbps256] {
            let mut encoder = EldEncoder::new(EldConfig {
                bitrate,
                library_path: Some(library_path.clone()),
                ..EldConfig::default()
            })
            .expect("open FDK-AAC");
            assert_eq!(encoder.frame_length(), FRAME_SAMPLES_PER_CHANNEL);
            assert!(!encoder.asc_bytes().is_empty());
            let mut pcm = [0; FRAME_SAMPLES];
            for frame in 0..8 {
                for (index, pair) in pcm.as_chunks_mut::<CHANNELS>().0.iter_mut().enumerate() {
                    let t = (index + frame * FRAME_SAMPLES_PER_CHANNEL) as f32 / SAMPLE_RATE as f32;
                    pair.fill((10_000.0 * (std::f32::consts::TAU * 440.0 * t).sin()) as i16);
                }
                let access_unit = encoder.encode_frame(&pcm).expect("encode 10 ms stereo");
                assert!(access_unit.iter().any(|byte| *byte != 0));
                assert!(access_unit.len() <= 2_047);
            }
        }
    }
}
