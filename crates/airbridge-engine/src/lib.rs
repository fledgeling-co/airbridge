//! End-to-end USB Bluetooth AirPods Gaming Mode engine (`airbridge-engine`).
//!
//! Coordinates [`airbridge_bt`], [`airbridge_audio`], and [`airbridge_protocol`] to:
//! - Select and initialize a dedicated USB Bluetooth HCI adapter (including Barrot `33FA:*` quirks
//!   and 128-bit minimum encryption key enforcement).
//! - Pair and connect to AirPods using AVDTP-before-AACP ordering, incoming AVRCP (`PSM 0x0017`)
//!   handling, and `AACP` (`PSM 0x1001`, `MTU 4096`) setup.
//! - Activate Apple's H2 low-latency Gaming Mode by waiting `550 ms` after `AVDTP START` and
//!   sending `AACP 0x0B` (`GAME_MODE_JITTER`) as little-endian `u32` milliseconds (`30` Gaming,
//!   `60` Balanced, `150` Eco/Normal).
//! - Retry `0x0C` (`Command Disallowed`) controller-state races once with a clean USB reset, while
//!   keeping healthy controllers open across ordinary page timeouts.
//! - Stream real-time `10 ms` paced audio through lock-free capture, EQ, sidetone, pure-Rust SBC
//!   or optional runtime-loaded FDK-AAC ELD/AAC-LC, and RTP framing into ACL TX.
//! - Configure OS real-time scheduling hints (`configure_realtime_audio_process`) and DLL search
//!   order hardening (`harden_process_dll_search_order`) on Windows.

pub mod direct_microphone;
pub mod direct_usb;

use std::path::{Path, PathBuf};
use std::time::Duration;

use airbridge_audio::AudioCaptureSource;
use airbridge_bt::BdAddr;
use airbridge_protocol::aacp::{effective_aacp_jitter_ms, encode_aacp_jitter_buffer_ms};
use tracing::{info, warn};

pub use direct_microphone::{monitor_microphone, MicrophoneSettings};
pub use direct_usb::{DirectController, DirectStream, PlaybackSettings};

/// Post-`AVDTP START` delay (ms) before transmitting the initial `AACP 0x0B` jitter-buffer frame
/// so AirPods H2 firmware accepts the low-latency target cleanly.
pub const POST_AVDTP_START_AACP_JITTER_DELAY_MS: u64 = 550;

/// Outcome of configuring real-time audio scheduling and timer resolution hints for the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealtimeAudioProcessResult {
    pub priority_ok: bool,
    pub power_throttling_ok: bool,
    pub timer_1ms_ok: bool,
}

/// Hardens the current process DLL search order (on Windows calls
/// `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` and `SetDllDirectoryW("")`)
/// to prevent CWD and `PATH` DLL hijacking before loading optional codecs.
#[must_use]
pub fn harden_process_dll_search_order() -> bool {
    airbridge_audio::codecs::eld::harden_process_dll_search_order()
}

/// Configures the current process for low-jitter real-time Bluetooth audio streaming on Windows,
/// even when launched headless or hidden (where Windows defaults to `BelowNormal` + EcoQoS +
/// 15.6 ms timer coalescing):
/// - Raises process priority to `ABOVE_NORMAL_PRIORITY_CLASS`
/// - Disables Windows 11 EcoQoS (`EXECUTION_SPEED`) and `IGNORE_TIMER_RESOLUTION` throttling
/// - Requests 1 ms timer resolution via `winmm!timeBeginPeriod(1)` so 10 ms audio pacing wakes on time
#[must_use]
pub fn configure_realtime_audio_process() -> RealtimeAudioProcessResult {
    #[cfg(target_os = "windows")]
    {
        #[repr(C)]
        struct ProcessPowerThrottlingState {
            version: u32,
            control_mask: u32,
            state_mask: u32,
        }

        const ABOVE_NORMAL_PRIORITY_CLASS: u32 = 0x0000_8000;
        const PROCESS_POWER_THROTTLING_INFO_CLASS: u32 = 4;
        const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
        const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;
        const PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION: u32 = 0x4;

        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> *mut core::ffi::c_void;
            fn SetPriorityClass(h_process: *mut core::ffi::c_void, dw_priority_class: u32) -> i32;
            fn SetProcessInformation(
                h_process: *mut core::ffi::c_void,
                process_information_class: u32,
                process_information: *const core::ffi::c_void,
                process_information_size: u32,
            ) -> i32;
        }

        #[link(name = "winmm")]
        extern "system" {
            fn timeBeginPeriod(u_period: u32) -> u32;
        }

        // SAFETY: Standard Win32 process-level scheduling hints for the current process handle.
        unsafe {
            let proc_handle = GetCurrentProcess();
            let priority_ok = SetPriorityClass(proc_handle, ABOVE_NORMAL_PRIORITY_CLASS) != 0;
            let state = ProcessPowerThrottlingState {
                version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                control_mask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED
                    | PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
                state_mask: 0,
            };
            let power_throttling_ok = SetProcessInformation(
                proc_handle,
                PROCESS_POWER_THROTTLING_INFO_CLASS,
                (&state as *const ProcessPowerThrottlingState).cast(),
                core::mem::size_of::<ProcessPowerThrottlingState>() as u32,
            ) != 0;
            let timer_1ms_ok = timeBeginPeriod(1) == 0;
            RealtimeAudioProcessResult {
                priority_ok,
                power_throttling_ok,
                timer_1ms_ok,
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        RealtimeAudioProcessResult {
            priority_ok: true,
            power_throttling_ok: true,
            timer_1ms_ok: true,
        }
    }
}

/// Returns `true` when a direct USB connect failure looks like a controller-state `0x0C`
/// (`Command Disallowed`) race that warrants a single clean USB controller reset and retry.
#[must_use]
pub fn is_retryable_command_disallowed(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("0x0c") || lower.contains("command disallowed")
}

/// Returns `true` when a direct USB connect failure indicates transport/controller corruption
/// requiring controller teardown rather than retaining the open HCI host for BLE scanning.
#[must_use]
pub fn should_teardown_controller_on_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("channel closed")
        || lower.contains("usb")
        || lower.contains("transport")
        || lower.contains("0x0b")
        || lower.contains("connection already exists")
        || lower.contains("0x0c")
        || lower.contains("credits exhausted")
}

/// Applies live Gaming Mode / jitter-buffer settings to an active [`DirectStream`]:
/// updates ACL link sleep policy, updates the `FramePacer`'s target bud latency, and sends the
/// `AACP 0x0B` little-endian `u32` millisecond target.
pub async fn apply_stream_game_mode(
    stream: &DirectStream,
    enabled: bool,
    target_ms: u16,
) -> Result<(), String> {
    let effective_ms = effective_aacp_jitter_ms(enabled, target_ms);
    stream
        .set_link_power_saving(!enabled || effective_ms >= 120)
        .await;
    stream.set_target_latency_ms(f32::from(effective_ms));
    let payload = encode_aacp_jitter_buffer_ms(enabled, target_ms);
    let res = stream.send_aacp(&payload).await;
    match &res {
        Ok(()) => info!(
            enabled,
            target_ms = effective_ms,
            "Direct USB AACP 0x0B jitter buffer applied"
        ),
        Err(err) => warn!(
            enabled,
            target_ms = effective_ms,
            %err,
            "Direct USB AACP 0x0B jitter buffer failed"
        ),
    }
    res
}

/// Performs a fast `AVDTP SUSPEND -> 150 ms -> START` soft restart on an active stream and
/// re-transmits the active `AACP 0x0B` jitter-buffer target so Gaming Mode stays engaged.
pub async fn soft_restart_stream_with_game_mode(
    stream: &DirectStream,
    enabled: bool,
    target_ms: u16,
) -> Result<(), String> {
    stream.soft_restart().await?;
    let payload = encode_aacp_jitter_buffer_ms(enabled, target_ms);
    let _ = stream.send_aacp(&payload).await;
    Ok(())
}

/// Manages a persistent USB Bluetooth controller (`DirectController`) and active AirPods
/// Gaming Mode stream (`DirectStream`), encapsulating adapter switching, `0x0C` reset-retry,
/// `550 ms` post-`AVDTP START` `AACP 0x0B` activation, and selective controller teardown.
#[derive(Default)]
pub struct DirectUsbSession {
    // Rust drops struct fields in declaration order: keep `stream` before `controller`
    // so an implicit drop tears down AVDTP/ACL before shutting down HCI/L2CAP.
    pub stream: Option<DirectStream>,
    pub controller: Option<DirectController>,
    pub opened_vid_pid: Option<String>,
    pub last_peer: Option<BdAddr>,
    pub key_path: PathBuf,
}

/// Connection and Gaming Mode activation options for [`DirectUsbSession::connect_gaming_mode`].
#[derive(Debug, Clone, Copy)]
pub struct GamingModeConnectOptions<'a> {
    pub peer: BdAddr,
    pub pairing: bool,
    pub preferred_vid_pid: Option<&'a str>,
    pub game_mode_enabled: bool,
    pub game_mode_target_ms: u16,
}

impl DirectUsbSession {
    /// Creates a new session persisting link keys at `key_path`.
    #[must_use]
    pub fn new(key_path: impl AsRef<Path>) -> Self {
        Self {
            key_path: key_path.as_ref().to_path_buf(),
            ..Self::default()
        }
    }

    /// Returns an open [`DirectController`], switching adapters cleanly if `preferred_vid_pid`
    /// changed since the controller was opened.
    pub async fn controller(
        &mut self,
        preferred_vid_pid: Option<&str>,
    ) -> Result<&DirectController, String> {
        let want_switch = self.controller.is_some()
            && preferred_vid_pid.is_some_and(|want| {
                self.opened_vid_pid
                    .as_deref()
                    .is_none_or(|cur| !cur.eq_ignore_ascii_case(want))
            });
        if want_switch {
            self.disconnect().await;
        }
        if self.controller.is_none() {
            let ctrl = DirectController::open(&self.key_path, preferred_vid_pid).await?;
            self.opened_vid_pid = Some(ctrl.adapter_vid_pid.clone());
            self.controller = Some(ctrl);
        }
        self.controller
            .as_ref()
            .ok_or_else(|| "USB Bluetooth controller is unavailable.".into())
    }

    /// Stops only the active audio stream while keeping the USB HCI controller open,
    /// unless the stream exited with a controller TX credit stall (in which case the
    /// controller is reset cleanly so the next reconnect never reuses a wedged handle).
    pub async fn stop_stream(&mut self) {
        let tx_stalled = self
            .stream
            .as_ref()
            .is_some_and(DirectStream::ended_with_tx_stall);
        if let (Some(controller), Some(stream)) = (&self.controller, self.stream.take()) {
            stream.stop(controller).await;
        }
        let credits_stuck = self
            .controller
            .as_ref()
            .is_some_and(|c| c.hci.acl_credits_in_flight().0 > 0);
        if tx_stalled || credits_stuck {
            warn!(
                tx_stalled,
                credits_stuck,
                "Tearing down USB HCI controller after ACL TX stall so next reconnect starts clean"
            );
            if let Some(controller) = self.controller.take() {
                controller.shutdown().await;
            }
            self.opened_vid_pid = None;
        }
    }

    /// Returns the active [`DirectStream`] or a clear error if none is connected.
    pub fn stream(&self) -> Result<&DirectStream, String> {
        self.stream
            .as_ref()
            .ok_or_else(|| "There is no connected USB audio stream.".into())
    }

    /// Stops any active stream and shuts down the USB HCI controller.
    pub async fn disconnect(&mut self) {
        if let (Some(stream), Some(controller)) = (self.stream.take(), self.controller.as_ref()) {
            stream.stop(controller).await;
        }
        if let Some(controller) = self.controller.take() {
            controller.shutdown().await;
        }
        self.opened_vid_pid = None;
    }

    /// Connects (or pairs and connects) to `opts.peer`, retries once on `0x0C` (`Command Disallowed`)
    /// after resetting the USB controller, waits `550 ms` after `AVDTP START`, and sends the
    /// initial `AACP 0x0B` Gaming Mode jitter-buffer command.
    pub async fn connect_gaming_mode<F, C>(
        &mut self,
        opts: GamingModeConnectOptions<'_>,
        mut make_capture: C,
        mut make_playback: F,
    ) -> Result<String, String>
    where
        C: FnMut() -> Box<dyn AudioCaptureSource>,
        F: FnMut() -> PlaybackSettings,
    {
        let peer = opts.peer;
        if peer.is_zero() {
            return Err("Enter a valid headset Bluetooth address.".into());
        }
        if let Some(stream) = &self.stream {
            if stream.addr == peer && stream.is_running() {
                return Ok(peer.to_string());
            }
            self.disconnect().await;
        } else if self
            .controller
            .as_ref()
            .is_some_and(|c| c.hci.acl_credits_in_flight().0 > 0)
        {
            warn!(
                "Resetting USB HCI controller with leftover in-flight ACL credits before reconnect"
            );
            self.disconnect().await;
        }

        let mut result = self
            .controller(opts.preferred_vid_pid)
            .await?
            .start(peer, opts.pairing, make_capture(), make_playback())
            .await;

        if let Err(ref first_err) = result {
            if is_retryable_command_disallowed(first_err) {
                warn!(
                    %peer,
                    %first_err,
                    "Direct USB connect returned 0x0C (Command Disallowed); resetting USB controller and retrying once"
                );
                self.disconnect().await;
                result = self
                    .controller(opts.preferred_vid_pid)
                    .await?
                    .start(peer, opts.pairing, make_capture(), make_playback())
                    .await;
            }
        }

        match result {
            Ok(stream) => {
                // Store `self.stream` BEFORE the 550 ms sleep so cancelling `connect_gaming_mode`
                // mid-wait still leaves the live stream tracked for clean teardown.
                self.stream = Some(stream);
                self.last_peer = Some(peer);

                // Wait >=550 ms after AVDTP START before sending AACP 0x0B jitter buffer
                // so AirPods H2 firmware accepts the target cleanly.
                tokio::time::sleep(Duration::from_millis(POST_AVDTP_START_AACP_JITTER_DELAY_MS))
                    .await;
                let aacp_0b =
                    encode_aacp_jitter_buffer_ms(opts.game_mode_enabled, opts.game_mode_target_ms);
                if let Some(stream) = self.stream.as_ref() {
                    match stream.send_aacp(&aacp_0b).await {
                        Ok(()) => info!(
                            game_mode_enabled = opts.game_mode_enabled,
                            game_mode_target_ms = opts.game_mode_target_ms,
                            "Direct USB AACP 0x0B jitter buffer sent on connect"
                        ),
                        Err(err) => warn!(
                            game_mode_enabled = opts.game_mode_enabled,
                            game_mode_target_ms = opts.game_mode_target_ms,
                            %err,
                            "Direct USB AACP 0x0B jitter buffer failed on connect"
                        ),
                    }
                }
                Ok(peer.to_string())
            }
            Err(error) => {
                if should_teardown_controller_on_error(&error) {
                    self.disconnect().await;
                }
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn realtime_process_hints_and_dll_hardening_execute_cleanly() {
        let dll_ok = harden_process_dll_search_order();
        let rt = configure_realtime_audio_process();
        // On non-Windows targets these are clean no-ops returning true; on Windows x64/ARM64
        // they exercise SetDefaultDllDirectories, SetPriorityClass, SetProcessInformation, and timeBeginPeriod.
        #[cfg(not(target_os = "windows"))]
        {
            assert!(dll_ok);
            assert!(rt.priority_ok && rt.power_throttling_ok && rt.timer_1ms_ok);
        }
        #[cfg(target_os = "windows")]
        {
            let _ = (dll_ok, rt);
            assert!(rt.timer_1ms_ok);
        }
    }

    #[test]
    fn error_classification_matches_command_disallowed_and_transport_failures() {
        assert!(is_retryable_command_disallowed(
            "HCI command 0x0405 failed with status 0x0C (Command Disallowed)"
        ));
        assert!(!is_retryable_command_disallowed("Page timeout (0x04)"));
        assert!(should_teardown_controller_on_error(
            "USB transport channel closed"
        ));
        assert!(should_teardown_controller_on_error(
            "HCI error 0x0B (Connection Already Exists)"
        ));
        assert!(should_teardown_controller_on_error(
            "HCI ACL TX credits exhausted (8/8 in flight on handle 0x0081)"
        ));
        assert!(!should_teardown_controller_on_error("Page timeout (0x04)"));
    }
}
