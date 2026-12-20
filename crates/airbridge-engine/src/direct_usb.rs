use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use airbridge_audio::chime::{ChimeMixer, OrbitingSpatialTestSession};
use airbridge_audio::eq::{EqControl, ParametricEq};
use airbridge_audio::{
    AacLcEncoder, AudioCaptureSource, AudioConsumer, AudioRingBuffer, EldBitrate, EldConfig,
    EldEncoder, FramePacer, PacerConfig, PacerControl, PacerTick, SbcConfig, SbcEncoder,
    SidetoneAndDuckProcessor, SidetoneControl, FRAME_SAMPLES,
};
use airbridge_bt::avdtp::{AacLcObjectType, SepCapabilities, ServiceCapability};
use airbridge_bt::l2cap::{psm, DEFAULT_L2CAP_MTU};
use airbridge_bt::{
    inspect_usb_topology, AdapterSupportTier, AudioCodec, AvdtpSession, AvrcpSession, BdAddr,
    HciHost, IncomingAdoptionPolicy, KeyStore, L2capChannel, L2capManager, LinkMonitor, LinkPolicy,
    ParsedHciEvent, RtpFramer, ScanEnable, SdpServer, UsbHciConfig, UsbHciTransport,
};
use airbridge_protocol::aacp::{control_selector, AacpFrame};
use airbridge_protocol::ble_proximity::parse_ad_structures;
use airbridge_protocol::latency::{
    AudioCodec as PlaybackCodec, BufferAdjuster, BufferAdjusterConfig, PaceAction,
};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::direct_microphone::{monitor_microphone, MicrophoneSettings};
use airbridge_protocol::types::BleProximityObservation;

pub struct PlaybackSettings {
    pub eq: EqControl,
    pub sidetone: SidetoneControl,
    pub balance: Arc<AtomicU32>,
    pub microphone: watch::Receiver<MicrophoneSettings>,
    pub chime_mixer: Arc<Mutex<ChimeMixer>>,
    pub orbit_session: Arc<Mutex<Option<OrbitingSpatialTestSession>>>,
    pub codec: PlaybackCodec,
    pub eld_bitrate: u32,
    pub target_ms: u16,
}

/// Chooses GamePods' adapter among the supported dongles. On Windows a dongle still on Windows'
/// own Bluetooth driver is the PC's normal radio, so when exactly one is bound to WinUSB that one
/// is GamePods'. Two supported dongles that are both available stay ambiguous.
fn pick_dedicated_index(drivers: &[Option<&str>], windows: bool) -> Result<usize, String> {
    match drivers.len() {
        0 => return Err("No dedicated GamePods USB Bluetooth adapter found.".into()),
        1 => return Ok(0),
        _ => {}
    }
    if windows {
        let winusb: Vec<usize> = drivers
            .iter()
            .enumerate()
            .filter(|(_, d)| d.is_some_and(|d| d.eq_ignore_ascii_case("winusb")))
            .map(|(i, _)| i)
            .collect();
        if winusb.len() == 1 {
            return Ok(winusb[0]);
        }
    }
    Err("Connect one dedicated GamePods USB adapter before pairing.".into())
}

fn pick_dedicated_adapter(
    mut candidates: Vec<airbridge_bt::UsbAdapterInfo>,
    windows: bool,
) -> Result<airbridge_bt::UsbAdapterInfo, String> {
    let drivers: Vec<Option<&str>> = candidates.iter().map(|a| a.driver.as_deref()).collect();
    let index = pick_dedicated_index(&drivers, windows)?;
    Ok(candidates.swap_remove(index))
}

/// Selects a usable USB Bluetooth HCI adapter:
/// 1. Honors an explicit `preferred_vid_pid` (both `Supported` and opt-in `Unsupported`), while
///    always refusing blacklisted `Incompatible` controllers with their reason.
/// 2. Otherwise prefers `Supported` adapters, falling back to `Unsupported` adapters when no
///    `Supported` adapters are attached.
fn select_adapter_candidate(
    adapters: Vec<airbridge_bt::UsbAdapterInfo>,
    preferred_vid_pid: Option<&str>,
    windows: bool,
) -> Result<airbridge_bt::UsbAdapterInfo, String> {
    if let Some(vp) = preferred_vid_pid.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(matched) = adapters
            .iter()
            .find(|a| a.vid_pid.eq_ignore_ascii_case(vp))
            .cloned()
        {
            if matched.support_tier == AdapterSupportTier::Incompatible {
                let reason = matched
                    .incompatible_reason
                    .as_deref()
                    .unwrap_or("This adapter isn’t compatible with GamePods direct USB.");
                return Err(format!(
                    "{} ({}) is incompatible: {reason}",
                    matched.label, matched.vid_pid
                ));
            }
            return Ok(matched);
        }
    }
    let supported: Vec<_> = adapters
        .iter()
        .filter(|a| a.support_tier == AdapterSupportTier::Supported)
        .cloned()
        .collect();
    if !supported.is_empty() {
        return pick_dedicated_adapter(supported, windows);
    }
    let unsupported: Vec<_> = adapters
        .iter()
        .filter(|a| a.support_tier == AdapterSupportTier::Unsupported)
        .cloned()
        .collect();
    if !unsupported.is_empty() {
        return pick_dedicated_adapter(unsupported, windows);
    }
    if let Some(incompat) = adapters
        .into_iter()
        .find(|a| a.support_tier == AdapterSupportTier::Incompatible)
    {
        let reason = incompat
            .incompatible_reason
            .as_deref()
            .unwrap_or("This Bluetooth controller is incompatible with direct USB HCI.");
        return Err(format!(
            "No usable USB Bluetooth adapter found ({} {} is incompatible: {reason})",
            incompat.label, incompat.vid_pid
        ));
    }
    Err("No dedicated GamePods USB Bluetooth adapter found.".into())
}

/// Receive MTU for the Apple Accessory Communication Protocol (AACP) channel (`PSM 0x1001`),
/// matching `airpod-windows/aacp.py` (`AACP_MTU = 4096`).
const AACP_L2CAP_MTU: u16 = 4096;

pub struct DirectController {
    pub adapter_vid_pid: String,
    pub hci: Arc<HciHost>,
    l2cap: Arc<L2capManager>,
    sdp: JoinHandle<()>,
    avrcp: JoinHandle<()>,
    avrcp_sessions: Arc<tokio::sync::Mutex<Vec<Arc<AvrcpSession>>>>,
    ble_reader: Option<JoinHandle<()>>,
    ble_observations: mpsc::Receiver<BleProximityObservation>,
    rt: tokio::runtime::Handle,
    cleaned_up: AtomicBool,
}

impl Drop for DirectController {
    fn drop(&mut self) {
        if self.cleaned_up.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(reader) = self.ble_reader.take() {
            reader.abort();
        }
        self.avrcp.abort();
        self.sdp.abort();
        let l2cap = Arc::clone(&self.l2cap);
        let hci = Arc::clone(&self.hci);
        let avrcp_sessions = Arc::clone(&self.avrcp_sessions);
        self.rt.spawn(async move {
            for session in avrcp_sessions.lock().await.drain(..) {
                session.shutdown().await;
            }
            l2cap.shutdown().await;
            hci.shutdown().await;
        });
    }
}

impl DirectController {
    pub async fn open(key_path: &Path, preferred_vid_pid: Option<&str>) -> Result<Self, String> {
        let topology = inspect_usb_topology()
            .await
            .map_err(|error| error.to_string())?;
        let adapter = select_adapter_candidate(
            topology.bluetooth_adapters,
            preferred_vid_pid,
            cfg!(target_os = "windows"),
        )?;
        if cfg!(target_os = "windows")
            && adapter
                .driver
                .as_deref()
                .is_some_and(|driver| !driver.eq_ignore_ascii_case("winusb"))
        {
            return Err(format!(
                "{} ({}) needs the WinUSB driver before GamePods can use it. Click Set up driver on that adapter.",
                adapter.label, adapter.vid_pid
            ));
        }
        let adapter_vid_pid = adapter.vid_pid.clone();
        let transport = UsbHciTransport::open(UsbHciConfig {
            vendor_id: Some(adapter.vendor_id),
            product_id: Some(adapter.product_id),
            serial_number: adapter.serial_number,
            bus_id: Some(adapter.bus_id),
            device_address: Some(adapter.device_address),
            interface_number: Some(adapter.hci_interface),
            ..Default::default()
        })
        .await
        .map_err(|error| {
            format!(
                "Could not open {} ({adapter_vid_pid}): {error}",
                adapter.label
            )
        })?;
        let keys = KeyStore::open(key_path).map_err(|error| error.to_string())?;
        let hci = HciHost::new(transport, Some(keys));
        hci.set_acl_flow_control(true);
        let setup = async {
            hci.initialize(Some("GamePods")).await?;
            L2capManager::start(hci.clone()).await
        }
        .await;
        let l2cap = match setup {
            Ok(manager) => manager,
            Err(error) => {
                hci.shutdown().await;
                return Err(format!(
                    "Could not initialize the USB Bluetooth controller: {error}"
                ));
            }
        };
        let mut incoming = l2cap.register_server(psm::SDP, DEFAULT_L2CAP_MTU).await;
        let sdp = tokio::spawn(async move {
            let server = SdpServer::new();
            let permits = Arc::new(tokio::sync::Semaphore::new(8));
            while let Some(channel) = incoming.recv().await {
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    tracing::warn!(
                        "SDP server concurrency limit reached; closing incoming channel"
                    );
                    let _ = channel.close().await;
                    continue;
                };
                let srv = server.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    srv.serve_channel(channel).await;
                });
            }
        });
        let mut incoming_avrcp = l2cap.register_server(psm::AVCTP, DEFAULT_L2CAP_MTU).await;
        let avrcp_sessions: Arc<tokio::sync::Mutex<Vec<Arc<AvrcpSession>>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let avrcp_sessions_task = Arc::clone(&avrcp_sessions);
        let avrcp = tokio::spawn(async move {
            while let Some(channel) = incoming_avrcp.recv().await {
                tracing::info!("Direct USB accepted incoming AVRCP (PSM 0x0017) L2CAP channel");
                let session = AvrcpSession::new(channel, 83);
                let mut guard = avrcp_sessions_task.lock().await;
                if guard.len() >= 4 {
                    if let Some(old) = guard.first().cloned() {
                        old.shutdown().await;
                    }
                    guard.remove(0);
                }
                guard.push(session);
            }
        });
        let (ble_tx, ble_observations) = mpsc::channel(64);
        let ble_reader = hci.take_ble_adv_receiver().await.map(|mut rx| {
            tokio::spawn(async move {
                while let Some(report) = rx.recv().await {
                    if let Some(packet) = parse_ad_structures(&report.data) {
                        let _ = ble_tx.try_send(BleProximityObservation {
                            address: report.addr.to_string(),
                            rssi_dbm: report.rssi,
                            packet,
                        });
                    }
                }
            })
        });
        let buf = hci.buffer_size();
        tracing::info!(
            adapter = %adapter_vid_pid,
            local_addr = %hci.local_bd_addr(),
            acl_mtu = buf.acl_data_packet_length,
            total_acl_packets = buf.total_acl_packets,
            "Direct USB HCI controller initialized"
        );
        Ok(Self {
            adapter_vid_pid,
            hci,
            l2cap,
            sdp,
            avrcp,
            avrcp_sessions,
            ble_reader,
            ble_observations,
            rt: tokio::runtime::Handle::current(),
            cleaned_up: AtomicBool::new(false),
        })
    }

    pub fn take_ble_observations(&mut self) -> Vec<BleProximityObservation> {
        std::iter::from_fn(|| self.ble_observations.try_recv().ok())
            .take(64)
            .collect()
    }

    pub async fn start(
        &self,
        addr: BdAddr,
        pairing: bool,
        capture: Box<dyn AudioCaptureSource>,
        playback: PlaybackSettings,
    ) -> Result<DirectStream, String> {
        struct SspGuard {
            hci: Arc<HciHost>,
            armed: bool,
        }
        impl SspGuard {
            fn disarm(&mut self) {
                if self.armed {
                    self.hci.set_ssp_pairing_target(None);
                    self.armed = false;
                }
            }
        }
        impl Drop for SspGuard {
            fn drop(&mut self) {
                self.disarm();
            }
        }

        struct AclGuard {
            hci: Arc<HciHost>,
            handle: Option<u16>,
            rt: tokio::runtime::Handle,
        }
        impl AclGuard {
            fn disarm(&mut self) {
                self.handle = None;
            }
        }
        impl Drop for AclGuard {
            fn drop(&mut self) {
                if let Some(handle) = self.handle.take() {
                    let hci = Arc::clone(&self.hci);
                    self.rt.spawn(async move {
                        let _ = hci.disconnect(handle, 0x13).await;
                    });
                }
            }
        }

        let timeout = Duration::from_secs(if pairing { 20 } else { 10 });
        if pairing {
            // Disconnect any stale ACLs from other peers before starting fresh SSP pairing.
            for other_handle in self.hci.other_active_handles(addr) {
                let _ = self.hci.disconnect(other_handle, 0x13).await;
            }
            // Clear any stale stored link key so fresh SSP pairing runs cleanly.
            let _ = self.hci.remove_peer_key(addr);
        }
        self.hci
            .set_incoming_adoption_policy(IncomingAdoptionPolicy::AllowList(
                [addr].into_iter().collect(),
            ));
        self.hci.set_ssp_pairing_target(pairing.then_some(addr));
        let mut ssp_guard = SspGuard {
            hci: Arc::clone(&self.hci),
            armed: pairing,
        };
        let connection = self.hci.create_connection(addr, timeout).await;
        let connection = match connection {
            Ok(connection) => connection,
            Err(error) => {
                ssp_guard.disarm();
                return Err(format!("Bluetooth connection failed: {error}"));
            }
        };
        let mut acl_guard = AclGuard {
            hci: Arc::clone(&self.hci),
            handle: Some(connection.handle),
            rt: self.rt.clone(),
        };
        // Subscribe before authentication/encryption so no disconnect or encryption-drop
        // event can be missed during AVDTP setup.
        let events = self.hci.subscribe_events();
        let setup = async {
            self.hci.authenticate(connection.handle, timeout).await?;
            if connection.encryption_enabled {
                self.hci
                    .verify_encryption_strength(connection.handle)
                    .await?;
            } else {
                let encrypted = self
                    .hci
                    .set_connection_encryption(connection.handle, true, timeout)
                    .await?;
                if !encrypted {
                    return Err(airbridge_bt::BtError::Protocol(
                        "Bluetooth link encryption was not enabled".into(),
                    ));
                }
            }
            AvdtpSession::connect(&self.l2cap, connection.handle, None).await
        }
        .await;
        ssp_guard.disarm();
        let session = match setup {
            Ok(session) => session,
            Err(error) => {
                acl_guard.disarm();
                let _ = self.hci.disconnect(connection.handle, 0x13).await;
                return Err(format!("Bluetooth audio setup failed: {error}"));
            }
        };
        match self
            .start_audio(
                connection.handle,
                addr,
                session.clone(),
                capture,
                playback,
                events,
            )
            .await
        {
            Ok(stream) => {
                acl_guard.disarm();
                Ok(stream)
            }
            Err(error) => {
                acl_guard.disarm();
                session.shutdown().await;
                let _ = self.hci.disconnect(connection.handle, 0x13).await;
                Err(error)
            }
        }
    }

    async fn start_audio(
        &self,
        handle: u16,
        addr: BdAddr,
        session: Arc<AvdtpSession>,
        mut capture: Box<dyn AudioCaptureSource>,
        playback: PlaybackSettings,
        mut events: tokio::sync::broadcast::Receiver<ParsedHciEvent>,
    ) -> Result<DirectStream, String> {
        let (producer, mut consumer) = AudioRingBuffer::with_duration_ms(120);
        let capture = tokio::task::spawn_blocking(move || {
            capture
                .start_loopback(None, producer)
                .map_err(|error| error.to_string())?;
            Ok::<_, String>(capture)
        })
        .await
        .map_err(|error| error.to_string())??;
        // Match `airpod-windows/bridge.py` ordering: negotiate & start AVDTP media FIRST,
        // apply HCI scan/link policy, and THEN open AACP (PSM 0x1001) so AirPods receive
        // active A2DP configuration before AACP feature/jitter control traffic.
        let (seid, encoder) = self.negotiate_audio(&session, &playback).await?;
        let codec = encoder.codec();
        let eld_bitrate = encoder.eld_bitrate();
        // Devote 100% of 2.4 GHz radio airtime to the AirPods ACL link while streaming
        // (mirrors airpod-windows/bridge.py): pause Page/Inquiry scan, mark Classic streaming,
        // disable Hold/Sniff/Park in Gaming/Balanced modes, and configure automatic flush
        // timeout on flushable (non-ELD) codecs.
        let _ = self.hci.set_streaming(true).await;
        let _ = self.hci.write_scan_enable(ScanEnable::None).await;
        let allow_sleep = playback.target_ms >= 120;
        let link_policy = if allow_sleep {
            LinkPolicy::SNIFF_SLEEP
        } else {
            LinkPolicy::NONE
        };
        match self
            .hci
            .write_link_policy_settings(handle, link_policy)
            .await
        {
            Ok(()) => tracing::info!(
                handle,
                policy = format_args!("0x{:04X}", link_policy.0),
                allow_sleep,
                "Direct USB HCI link policy applied"
            ),
            Err(err) => tracing::debug!(
                handle,
                policy = format_args!("0x{:04X}", link_policy.0),
                %err,
                "Direct USB Write_Link_Policy_Settings rejected"
            ),
        }
        if codec != AudioCodec::AppleAacEld {
            // 100 ms automatic flush timeout (160 * 0.625 ms) for flushable SBC/AAC media;
            // AAC-ELD frames are inter-dependent and stay non-flushable.
            let _ = self.hci.write_automatic_flush_timeout(handle, 160).await;
        }
        let role = match self.hci.role_discovery(handle).await {
            Ok(0x00) => "central",
            Ok(0x01) => "peripheral",
            Ok(_) => "other",
            Err(_) => "unknown",
        };
        let key_type = self
            .hci
            .keystore()
            .and_then(|ks| ks.get(self.hci.local_bd_addr(), addr))
            .map(|r| r.key_type);
        let control = AacpLink::open(&self.l2cap, handle).await.ok();
        tracing::info!(
            handle,
            peer = %addr,
            role,
            key_type = ?key_type,
            codec = ?codec,
            eld_bitrate = ?eld_bitrate,
            target_ms = playback.target_ms,
            aacp_open = control.is_some(),
            "Direct USB A2DP audio stream started"
        );
        consumer.clear();

        let pacer = FramePacer::new(
            consumer,
            BufferAdjuster::new(BufferAdjusterConfig {
                target_ms: f32::from(playback.target_ms.clamp(15, 250)),
                ..BufferAdjusterConfig::default()
            }),
            PacerConfig::default(),
        );
        let pacing = pacer.control();
        let adjust_generation = Arc::new(AtomicU64::new(0));
        let reset_needed = Arc::new(AtomicBool::new(false));
        let (microphone_playing, playing) = watch::channel(true);
        let (mic_updates, mic_receiver) = mpsc::channel(2);
        let microphone = monitor_microphone(playback.microphone.clone(), playing, mic_updates);
        let control_channel = control.as_ref().map(|link| Arc::clone(&link.channel));
        let tx_stalled = Arc::new(AtomicBool::new(false));
        let tx_stalled_pcm = Arc::clone(&tx_stalled);
        let pcm = stream_pcm(
            session.clone(),
            pacer,
            encoder,
            playback,
            capture,
            mic_receiver,
            reset_needed.clone(),
            adjust_generation.clone(),
            control_channel,
            tx_stalled_pcm,
        );
        let hci_cleanup = Arc::clone(&self.hci);
        let hci_diag = Arc::clone(&self.hci);
        let link_monitor = self.hci.link_monitor();
        let link_monitor_diag = Arc::clone(&link_monitor);
        let diag = async move {
            let started = std::time::Instant::now();
            let mut prev_completed = link_monitor_diag.stats().total_completed;
            let mut stalled_ticks = 0u32;
            let mut tick_idx = 0u32;
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                tick_idx += 1;
                let st = link_monitor_diag.stats();
                let delta = st.total_completed.saturating_sub(prev_completed);
                prev_completed = st.total_completed;
                if delta == 0 {
                    stalled_ticks += 1;
                } else {
                    stalled_ticks = 0;
                }
                if tick_idx == 5 || stalled_ticks == 1 {
                    let rssi = hci_diag.read_rssi(handle).await.ok();
                    let lq = hci_diag.read_link_quality(handle).await.ok();
                    let afh_ch = hci_diag
                        .read_afh_channel_map(handle)
                        .await
                        .ok()
                        .map(|(_, m)| m.iter().map(|b| b.count_ones()).sum::<u32>());
                    tracing::info!(
                        handle,
                        elapsed_s = started.elapsed().as_secs(),
                        delta_completed = delta,
                        total_completed = st.total_completed,
                        inflight = st.inflight_packets,
                        p50_ms = st.p50_ms,
                        p95_ms = st.p95_ms,
                        rssi = ?rssi,
                        lq = ?lq,
                        afh_ch = ?afh_ch,
                        "Direct USB ACL link telemetry"
                    );
                }
            }
        };
        let audio = tokio::spawn(async move {
            // Run optional desktop microphone monitoring as a child task aborted on stream exit
            // so dropping the caller's `MicrophoneSettings` watch sender never kills A2DP playback.
            struct AbortOnDrop(JoinHandle<()>);
            impl Drop for AbortOnDrop {
                fn drop(&mut self) {
                    self.0.abort();
                }
            }
            let _mic_guard = AbortOnDrop(tokio::spawn(microphone));
            tokio::select! {
                () = pcm => {
                    tracing::warn!(handle, "Direct USB audio ended: PCM capture/encoder loop exited");
                }
                () = wait_for_disconnect(&mut events, handle, Some(&link_monitor)) => {
                    tracing::warn!(handle, "Direct USB audio ended: HCI disconnect or encryption drop");
                }
                () = diag => {}
            }
            let _ = hci_cleanup.set_streaming(false).await;
            let _ = hci_cleanup.write_scan_enable(ScanEnable::PageOnly).await;
        });
        Ok(DirectStream {
            addr,
            handle,
            hci: Arc::clone(&self.hci),
            session,
            seid,
            codec,
            eld_bitrate,
            audio: Some(audio),
            pacing,
            adjust_generation,
            reset_needed,
            microphone_playing,
            control,
            local_addr: self.hci.local_bd_addr(),
            tx_stalled,
            rt: tokio::runtime::Handle::current(),
            cleaned_up: AtomicBool::new(false),
        })
    }

    pub async fn shutdown(mut self) {
        self.cleaned_up.store(true, Ordering::Release);
        if let Some(reader) = self.ble_reader.take() {
            reader.abort();
        }
        self.avrcp.abort();
        for session in self.avrcp_sessions.lock().await.drain(..) {
            session.shutdown().await;
        }
        self.sdp.abort();
        self.l2cap.shutdown().await;
        self.hci.shutdown().await;
    }

    async fn negotiate_audio(
        &self,
        session: &AvdtpSession,
        playback: &PlaybackSettings,
    ) -> Result<(u8, StreamEncoder), String> {
        let sinks = session
            .discover()
            .await
            .map_err(|error| error.to_string())?;
        let mut capabilities = Vec::new();
        for sink in sinks
            .into_iter()
            .filter(|sink| sink.is_sink && !sink.in_use && sink.media_type == 0)
        {
            if let Ok(caps) = session.get_all_capabilities(sink.seid).await {
                capabilities.push(caps);
            }
        }

        if playback.codec == PlaybackCodec::AacEld {
            if let Some((caps, limit)) = capabilities
                .iter()
                .find_map(|caps| caps.apple_aac_eld_stereo_limit().map(|limit| (caps, limit)))
            {
                let bitrate = playback.eld_bitrate.min(limit);
                let config = EldConfig {
                    bitrate: EldBitrate::Custom(bitrate),
                    ..EldConfig::default()
                };
                let result = tokio::task::spawn_blocking(move || EldEncoder::new(config)).await;
                match result {
                    Ok(Ok(encoder)) => {
                        match self
                            .configure_sink(
                                session,
                                caps,
                                AudioCodec::AppleAacEld,
                                ServiceCapability::apple_aac_eld_stereo(bitrate),
                            )
                            .await
                        {
                            Ok(()) => return Ok((caps.seid, StreamEncoder::Eld(encoder))),
                            Err(error) => {
                                tracing::warn!(%error, "AAC-ELD setup failed. Trying SBC.");
                                let _ = session.abort(caps.seid).await;
                            }
                        }
                    }
                    Ok(Err(error)) => tracing::debug!(%error, "AAC-ELD encoder unavailable"),
                    Err(error) => tracing::warn!(%error, "AAC-ELD encoder initialization failed"),
                }
            }
        } else if playback.codec == PlaybackCodec::Aac {
            const PREFERRED_BITRATE: u32 = 256_000;
            for (caps, (object, limit)) in capabilities
                .iter()
                .filter_map(|caps| caps.aac_lc_stereo().map(|format| (caps, format)))
            {
                let bitrate = if limit == 0 {
                    PREFERRED_BITRATE
                } else {
                    PREFERRED_BITRATE.min(limit)
                };
                let mpeg2 = object == AacLcObjectType::Mpeg2;
                let result =
                    tokio::task::spawn_blocking(move || AacLcEncoder::new(bitrate, mpeg2)).await;
                match result {
                    Ok(Ok(encoder)) => {
                        match self
                            .configure_sink(
                                session,
                                caps,
                                AudioCodec::Aac,
                                ServiceCapability::aac_lc_codec(object, bitrate, false),
                            )
                            .await
                        {
                            Ok(()) => {
                                return Ok((
                                    caps.seid,
                                    StreamEncoder::Aac {
                                        encoder,
                                        pending: Vec::with_capacity(
                                            AacLcEncoder::FRAME_SAMPLES + FRAME_SAMPLES,
                                        ),
                                    },
                                ))
                            }
                            Err(error) => {
                                tracing::warn!(%error, "AAC-LC setup rejected by the headset");
                                let _ = session.abort(caps.seid).await;
                            }
                        }
                    }
                    Ok(Err(error)) => tracing::debug!(%error, "AAC-LC encoder unavailable"),
                    Err(error) => tracing::warn!(%error, "AAC-LC encoder initialization failed"),
                }
            }
        }

        let (caps, bitpool) = capabilities
            .iter()
            .find_map(|caps| stereo_sbc_bitpool(caps).map(|bitpool| (caps, bitpool)))
            .ok_or("The headset did not offer an available 48 kHz stereo SBC stream.")?;
        let mut config = SbcConfig::high_quality_48k();
        config.bitpool = bitpool;
        let encoder = SbcEncoder::new(config).map_err(|error| error.to_string())?;
        self.configure_sink(
            session,
            caps,
            AudioCodec::Sbc,
            ServiceCapability::sbc_codec(bitpool, bitpool),
        )
        .await
        .map_err(|error| error.to_string())?;
        Ok((caps.seid, StreamEncoder::Sbc(Box::new(encoder))))
    }

    async fn configure_sink(
        &self,
        session: &AvdtpSession,
        caps: &SepCapabilities,
        codec: AudioCodec,
        capability: ServiceCapability,
    ) -> airbridge_bt::BtResult<()> {
        session
            .set_configuration(caps.seid, codec, capability, caps.supports_delay_reporting)
            .await?;
        session
            .open_with_media(&self.l2cap, caps.seid, DEFAULT_L2CAP_MTU)
            .await?;
        session.start(caps.seid).await
    }
}

pub struct DirectStream {
    pub addr: BdAddr,
    handle: u16,
    hci: Arc<HciHost>,
    session: Arc<AvdtpSession>,
    seid: u8,
    codec: AudioCodec,
    pub eld_bitrate: Option<u32>,
    audio: Option<JoinHandle<()>>,
    pacing: PacerControl,
    adjust_generation: Arc<AtomicU64>,
    reset_needed: Arc<AtomicBool>,
    microphone_playing: watch::Sender<bool>,
    control: Option<AacpLink>,
    local_addr: BdAddr,
    tx_stalled: Arc<AtomicBool>,
    rt: tokio::runtime::Handle,
    cleaned_up: AtomicBool,
}

impl Drop for DirectStream {
    fn drop(&mut self) {
        if self.cleaned_up.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(audio) = self.audio.take() {
            audio.abort();
        }
        let hci = Arc::clone(&self.hci);
        let session = Arc::clone(&self.session);
        let seid = self.seid;
        let handle = self.handle;
        self.rt.spawn(async move {
            let _ = hci.set_streaming(false).await;
            let _ = hci.write_scan_enable(ScanEnable::PageOnly).await;
            let _ = session.close(seid).await;
            session.shutdown().await;
            let _ = hci.disconnect(handle, 0x13).await;
        });
    }
}

struct AacpLink {
    channel: Arc<L2capChannel>,
    frames: mpsc::Receiver<AacpFrame>,
    reader: JoinHandle<()>,
}

impl AacpLink {
    async fn open(manager: &Arc<L2capManager>, handle: u16) -> Result<Self, String> {
        let channel = Arc::new(
            manager
                .open_channel_with_timeout(
                    handle,
                    psm::AACP,
                    AACP_L2CAP_MTU,
                    Duration::from_secs(2),
                )
                .await
                .map_err(|error| error.to_string())?,
        );
        // Match Apple / LibrePods / `airpod-windows/aacp.py` staggered AACP init sequence:
        // Handshake -> 250 ms -> FeatureEnable (0x4D, 8 bytes) -> 250 ms ->
        // RequestNotifications -> Unknown 0x29. Audio ownership takeover is sent only on
        // explicit `claim_audio` rather than unconditionally during initial handshake.
        channel
            .send(&AacpFrame::handshake().encode())
            .await
            .map_err(|error| error.to_string())?;
        tokio::time::sleep(Duration::from_millis(250)).await;
        const SET_FEATURE_FLAGS: [u8; 14] = [
            0x04, 0x00, 0x04, 0x00, 0x4D, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        channel
            .send(&SET_FEATURE_FLAGS)
            .await
            .map_err(|error| error.to_string())?;
        tokio::time::sleep(Duration::from_millis(250)).await;
        channel
            .send(&AacpFrame::request_notifications(u32::MAX).encode())
            .await
            .map_err(|error| error.to_string())?;
        const UNKNOWN_0X29: [u8; 14] = [
            0x04, 0x00, 0x04, 0x00, 0x29, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        ];
        let _ = channel.send(&UNKNOWN_0X29).await;
        let (tx, frames) = mpsc::channel(32);
        let source = channel.clone();
        let reader = tokio::spawn(async move {
            while let Some(bytes) = source.recv().await {
                if let Ok(frame) = AacpFrame::decode(&bytes) {
                    let _ = tx.try_send(frame);
                }
            }
        });
        Ok(Self {
            channel,
            frames,
            reader,
        })
    }
}

impl Drop for AacpLink {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl DirectStream {
    pub fn codec(&self) -> PlaybackCodec {
        match self.codec {
            AudioCodec::Sbc => PlaybackCodec::Sbc,
            AudioCodec::Aac => PlaybackCodec::Aac,
            AudioCodec::AppleAacEld => PlaybackCodec::AacEld,
        }
    }
    pub fn is_running(&self) -> bool {
        self.audio.as_ref().is_some_and(|h| !h.is_finished())
    }

    /// Returns the local USB Bluetooth adapter address associated with this stream.
    pub fn local_addr(&self) -> BdAddr {
        self.local_addr
    }

    /// Returns `true` if the stream exited because HCI ACL TX flow-control credits stalled
    /// (indicating the USB controller queue should be reset before reconnecting).
    pub fn ended_with_tx_stall(&self) -> bool {
        self.tx_stalled.load(Ordering::Acquire)
    }

    pub fn delay_ms(&self) -> Option<f32> {
        self.session.latest_delay().map(|report| report.delay_ms)
    }

    pub fn set_target_latency_ms(&self, target_ms: f32) {
        self.pacing.set_target_ms(target_ms);
        self.adjust_generation.fetch_add(1, Ordering::AcqRel);
    }

    pub async fn set_link_power_saving(&self, allow_sleep: bool) {
        let policy = if allow_sleep {
            LinkPolicy::SNIFF_SLEEP
        } else {
            LinkPolicy::NONE
        };
        match self
            .hci
            .write_link_policy_settings(self.handle, policy)
            .await
        {
            Ok(()) => tracing::info!(
                handle = self.handle,
                policy = format_args!("0x{:04X}", policy.0),
                allow_sleep,
                "Direct USB HCI link policy updated"
            ),
            Err(err) => tracing::debug!(
                handle = self.handle,
                policy = format_args!("0x{:04X}", policy.0),
                %err,
                "Direct USB Write_Link_Policy_Settings update rejected"
            ),
        }
    }

    pub fn take_control_frames(&mut self) -> Vec<AacpFrame> {
        let Some(link) = &mut self.control else {
            return Vec::new();
        };
        std::iter::from_fn(|| link.frames.try_recv().ok())
            .take(32)
            .collect()
    }

    pub async fn send_aacp(&self, payload: &[u8]) -> Result<(), String> {
        let control = self
            .control
            .as_ref()
            .ok_or("This headset did not open an AirPods control channel.")?;
        control
            .channel
            .send(payload)
            .await
            .map_err(|error| error.to_string())
    }

    /// Claims active AACP connection ownership (`0x0009` / selector `0x06` = `0x01`) and resumes
    /// an AVDTP-suspended stream if needed.
    ///
    /// Uses Apple's `OWNS_CONNECTION` control command rather than opcode `0x001E`, which stalls
    /// the baseband ACL link on AirPods Max (USB-C).
    pub async fn claim_audio(&self) -> Result<(), String> {
        if self.control.is_some() {
            self.send_aacp(&AacpFrame::set_owns_connection(true).encode())
                .await?;
        }
        if self.session.state() == airbridge_bt::AvdtpStreamState::Suspended {
            self.resume().await?;
        }
        Ok(())
    }

    pub async fn suspend(&self) -> Result<(), String> {
        self.reset_needed.store(true, Ordering::Release);
        self.pacing.set_paused(true);
        self.microphone_playing.send_replace(false);
        if let Err(error) = self.session.suspend(self.seid).await {
            self.pacing.set_paused(false);
            self.microphone_playing.send_replace(true);
            return Err(error.to_string());
        }
        self.set_link_power_saving(true).await;
        Ok(())
    }

    pub async fn resume(&self) -> Result<(), String> {
        if !self.is_running() {
            return Err("The audio stream ended. Reconnect AirPods.".into());
        }
        let allow_sleep = self.pacing.target_ms() >= 120.0;
        if !allow_sleep {
            let _ = self.hci.exit_sniff_mode(self.handle).await;
        }
        self.set_link_power_saving(allow_sleep).await;
        self.session
            .start(self.seid)
            .await
            .map_err(|error| error.to_string())?;
        self.reset_needed.store(true, Ordering::Release);
        self.pacing.request_flush();
        self.pacing.set_paused(false);
        self.microphone_playing.send_replace(true);
        Ok(())
    }

    /// Fast in-place `AVDTP SUSPEND -> 150 ms -> AVDTP START` recovery for a silent/wedged
    /// AAC-ELD decoder without tearing down the Bluetooth ACL link (mirrors `airpod-windows`).
    pub async fn soft_restart(&self) -> Result<(), String> {
        if !self.is_running() {
            return Err("The audio stream ended. Reconnect AirPods.".into());
        }
        tracing::info!(
            handle = self.handle,
            seid = self.seid,
            "Direct USB fast stream restart (AVDTP SUSPEND -> START)"
        );
        self.reset_needed.store(true, Ordering::Release);
        self.pacing.set_paused(true);
        if let Err(error) = self.session.suspend(self.seid).await {
            self.pacing.set_paused(false);
            return Err(format!("AVDTP SUSPEND failed during soft restart: {error}"));
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        if let Err(error) = self.session.start(self.seid).await {
            self.pacing.set_paused(false);
            return Err(format!("AVDTP START failed during soft restart: {error}"));
        }
        self.reset_needed.store(true, Ordering::Release);
        self.pacing.request_flush();
        self.pacing.set_paused(false);
        self.adjust_generation.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    pub async fn stop(mut self, controller: &DirectController) {
        self.cleaned_up.store(true, Ordering::Release);
        if let Some(audio) = self.audio.take() {
            audio.abort();
            let _ = audio.await;
        }
        let _ = controller.hci.set_streaming(false).await;
        let _ = controller.hci.write_scan_enable(ScanEnable::PageOnly).await;
        let _ = self.session.close(self.seid).await;
        self.session.shutdown().await;
        let _ = controller.hci.disconnect(self.handle, 0x13).await;
    }
}

async fn wait_for_disconnect(
    events: &mut tokio::sync::broadcast::Receiver<ParsedHciEvent>,
    handle: u16,
    link_monitor: Option<&LinkMonitor>,
) {
    use tokio::sync::broadcast::error::RecvError;
    loop {
        match events.recv().await {
            Ok(ParsedHciEvent::DisconnectionComplete {
                status: 0,
                handle: closed,
                reason,
            }) if closed == handle => {
                let stats = link_monitor.map(LinkMonitor::stats);
                tracing::warn!(
                    handle,
                    reason = format_args!("0x{reason:02X}"),
                    acl_completed = stats.map(|s| s.total_completed).unwrap_or(0),
                    acl_inflight = stats.map(|s| s.inflight_packets).unwrap_or(0),
                    acl_p50_ms = stats.map(|s| s.p50_ms).unwrap_or(0.0),
                    acl_p95_ms = stats.map(|s| s.p95_ms).unwrap_or(0.0),
                    "HCI DisconnectionComplete received for active audio handle"
                );
                return;
            }
            Ok(ParsedHciEvent::EncryptionChange {
                handle: changed,
                enabled: 0,
                ..
            }) if changed == handle => {
                tracing::warn!(handle, "HCI encryption disabled on active audio handle");
                return;
            }
            Err(RecvError::Closed) => return,
            Err(RecvError::Lagged(skipped)) => {
                tracing::warn!(
                    handle,
                    skipped,
                    "HCI event stream lagged; stopping audio stream fail-closed"
                );
                return;
            }
            _ => {}
        }
    }
}

fn stereo_sbc_bitpool(caps: &SepCapabilities) -> Option<u8> {
    let [formats, parameters, minimum, maximum, ..] = caps.codec_info.as_slice() else {
        return None;
    };
    let bitpool = (*maximum).min(SbcConfig::high_quality_48k().bitpool);
    (caps.codec == Some(AudioCodec::Sbc)
        && (formats & 0x11) == 0x11
        && (parameters & 0x15) == 0x15
        && bitpool >= (*minimum).max(2))
    .then_some(bitpool)
}

enum StreamEncoder {
    Sbc(Box<SbcEncoder>),
    Eld(EldEncoder),
    Aac {
        encoder: AacLcEncoder,
        pending: Vec<i16>,
    },
}

enum EncodedPackets {
    Single(Vec<u8>),
    Fragments(Vec<Vec<u8>>),
}

impl EncodedPackets {
    fn as_slice(&self) -> &[Vec<u8>] {
        match self {
            Self::Single(packet) => std::slice::from_ref(packet),
            Self::Fragments(packets) => packets,
        }
    }
}

impl StreamEncoder {
    fn eld_bitrate(&self) -> Option<u32> {
        match self {
            Self::Sbc(_) | Self::Aac { .. } => None,
            Self::Eld(encoder) => Some(encoder.config().bitrate.bps()),
        }
    }

    fn codec(&self) -> AudioCodec {
        match self {
            Self::Sbc(_) => AudioCodec::Sbc,
            Self::Eld(_) => AudioCodec::AppleAacEld,
            Self::Aac { .. } => AudioCodec::Aac,
        }
    }

    fn reset(&mut self, rtp: &mut RtpFramer) -> Result<(), String> {
        match self {
            Self::Sbc(encoder) => encoder.reset(),
            Self::Eld(encoder) => {
                *encoder =
                    EldEncoder::new(encoder.config().clone()).map_err(|error| error.to_string())?;
                rtp.reset_eld_frames();
            }
            Self::Aac { encoder, pending } => {
                encoder.reset().map_err(|error| error.to_string())?;
                pending.clear();
            }
        }
        Ok(())
    }

    fn encode(
        &mut self,
        pcm: &[i16],
        rtp: &mut RtpFramer,
        media_mtu: usize,
    ) -> Result<Option<EncodedPackets>, String> {
        match self {
            Self::Sbc(encoder) => {
                let frames = encoder.encode_pcm(pcm);
                let count = frames.len() as u8;
                Ok((count > 0).then(|| {
                    EncodedPackets::Single(rtp.frame_sbc(
                        &frames.concat(),
                        count,
                        u32::from(count) * 128,
                    ))
                }))
            }
            Self::Eld(encoder) => {
                let access_unit = encoder
                    .encode_frame(pcm)
                    .map_err(|error| error.to_string())?;
                if access_unit.is_empty() {
                    return Ok(None);
                }
                rtp.frame_apple_eld_stereo(&access_unit)
                    .map(|packet| Some(EncodedPackets::Single(packet)))
                    .map_err(|error| error.to_string())
            }
            Self::Aac { encoder, pending } => {
                pending.extend_from_slice(pcm);
                let frame_samples = AacLcEncoder::FRAME_SAMPLES;
                if pending.len() < frame_samples {
                    return Ok(None);
                }
                let latm = encoder
                    .encode_frame(&pending[..frame_samples])
                    .map_err(|error| error.to_string())?;
                pending.drain(..frame_samples);
                if latm.is_empty() {
                    return Ok(None);
                }
                const RTP_TICKS: u32 = (AacLcEncoder::SAMPLES_PER_CHANNEL as u32 * 90_000)
                    / airbridge_audio::SAMPLE_RATE;
                rtp.frame_aac_fragments(&latm, RTP_TICKS, media_mtu)
                    .map(|packets| Some(EncodedPackets::Fragments(packets)))
                    .map_err(|error| error.to_string())
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn stream_pcm(
    session: Arc<AvdtpSession>,
    mut pacer: FramePacer,
    mut encoder: StreamEncoder,
    playback: PlaybackSettings,
    capture: Box<dyn AudioCaptureSource>,
    mut mic_updates: mpsc::Receiver<Option<AudioConsumer>>,
    reset_needed: Arc<AtomicBool>,
    adjust_generation: Arc<AtomicU64>,
    control_channel: Option<Arc<L2capChannel>>,
    tx_stalled: Arc<AtomicBool>,
) {
    let codec = encoder.codec();
    let mut rtp = RtpFramer::new(codec, rand::random());
    let media_mtu = session
        .media_outbound_mtu()
        .await
        .unwrap_or(usize::from(DEFAULT_L2CAP_MTU));
    if codec == AudioCodec::Aac {
        rtp = rtp.with_initial_clock(rand::random(), rand::random());
    }
    let mut filter = ParametricEq::with_control(airbridge_audio::SAMPLE_RATE, playback.eq);
    let mut mix =
        SidetoneAndDuckProcessor::with_control(airbridge_audio::SAMPLE_RATE, playback.sidetone);
    let mut paused = false;
    let mut mic = None;
    let mut mic_frame = [0; FRAME_SAMPLES];
    let pacer_ctl = pacer.control();
    let mut seen_adjust_gen = adjust_generation.load(Ordering::Acquire);
    // Schedule one initial post-connect buffer alignment once AVDTP DelayReport settles (~950 ms).
    let mut pending_plan_at: Option<std::time::Instant> =
        Some(std::time::Instant::now() + Duration::from_millis(950));
    let mut remaining_adjust_packets: i32 = 0;
    let mut staged_final_target_ms: Option<f32> = None;
    let mut pending_readback_at: Option<(std::time::Instant, u32)> = None;
    while capture.is_running() {
        while let Ok(replacement) = mic_updates.try_recv() {
            mic = replacement;
        }
        let cur_gen = adjust_generation.load(Ordering::Acquire);
        if cur_gen != seen_adjust_gen {
            seen_adjust_gen = cur_gen;
            remaining_adjust_packets = 0;
            staged_final_target_ms = None;
            pending_readback_at = None;
            pacer.set_pace_action(PaceAction::Normal);
            // Wait 250 ms for the AirPods to reply to our AACP 0x0B packet with a fresh DelayReport.
            pending_plan_at = Some(std::time::Instant::now() + Duration::from_millis(250));
        }
        if let Some(plan_at) = pending_plan_at {
            if std::time::Instant::now() >= plan_at {
                pending_plan_at = None;
                let final_target = pacer_ctl.target_ms().clamp(15.0, 250.0);
                if let Some(report) = session.latest_delay() {
                    if report.delay_ms > 0.5 && report.delay_ms < 500.0 {
                        // Staged drain guard (mirrors airpod-windows/bridge.py): dropping straight
                        // from >=90 ms (e.g. 150 ms) to <60 ms in one burst can shock the H2 PLL
                        // into a +90 ms snap-back. Step to 60 ms first, settle, then finish.
                        let (step_target, next_stage) =
                            if final_target < 60.0 && report.delay_ms >= 90.0 {
                                (60.0_f32, Some(final_target))
                            } else {
                                (final_target, None)
                            };
                        let drift_ms = (report.delay_ms - step_target).round() as i32;
                        if drift_ms.abs() > 5 {
                            if next_stage.is_some() {
                                if let Some(ref ch) = control_channel {
                                    let pkt = AacpFrame::ControlCommand {
                                        selector: control_selector::GAME_MODE_JITTER,
                                        values: 60u32.to_le_bytes(),
                                    }
                                    .encode();
                                    let _ = ch.send(&pkt).await;
                                }
                            }
                            let bounded = drift_ms.clamp(-180, 180);
                            remaining_adjust_packets = bounded;
                            staged_final_target_ms = next_stage;
                            tracing::info!(
                                target_ms = step_target,
                                final_target_ms = final_target,
                                staged = next_stage.is_some(),
                                observed_ms = report.delay_ms,
                                drift_packets = bounded,
                                "Direct USB bounded buffer drain/refill started"
                            );
                        }
                    }
                }
            }
        }
        if let Some((readback_at, target_u32)) = pending_readback_at {
            if std::time::Instant::now() >= readback_at {
                pending_readback_at = None;
                if let Some(ref ch) = control_channel {
                    let pkt = AacpFrame::ControlCommand {
                        selector: control_selector::GAME_MODE_JITTER,
                        values: target_u32.to_le_bytes(),
                    }
                    .encode();
                    let _ = ch.send(&pkt).await;
                    tracing::info!(
                        target_ms = target_u32,
                        "Direct USB post-adjust AACP 0x0B readback sent"
                    );
                }
            }
        }
        if remaining_adjust_packets > 0 {
            pacer.set_pace_action(PaceAction::DrainFast);
        } else if remaining_adjust_packets < 0 {
            pacer.set_pace_action(PaceAction::RefillSlow);
        } else {
            pacer.set_pace_action(PaceAction::Normal);
        }
        match pacer.next_frame() {
            PacerTick::Frame(mut frame) => {
                let adjust_finished = if remaining_adjust_packets > 0 {
                    remaining_adjust_packets -= 1;
                    remaining_adjust_packets == 0
                } else if remaining_adjust_packets < 0 {
                    remaining_adjust_packets += 1;
                    remaining_adjust_packets == 0
                } else {
                    false
                };
                if adjust_finished {
                    pacer.set_pace_action(PaceAction::Normal);
                    let now = std::time::Instant::now();
                    if let Some(next_final) = staged_final_target_ms.take() {
                        let next_u32 = next_final.round().clamp(15.0, 250.0) as u32;
                        pending_readback_at = Some((now + Duration::from_millis(350), next_u32));
                        pending_plan_at = Some(now + Duration::from_millis(600));
                    } else {
                        let target_u32 = pacer_ctl.target_ms().round().clamp(15.0, 250.0) as u32;
                        pending_readback_at = Some((now + Duration::from_millis(300), target_u32));
                    }
                }
                let needs_reset = reset_needed.swap(false, Ordering::AcqRel) || paused;
                if needs_reset {
                    let reset_result = tokio::task::spawn_blocking(move || {
                        let mut enc = encoder;
                        let mut framer = rtp;
                        enc.reset(&mut framer)?;
                        Ok::<_, String>((enc, framer))
                    })
                    .await;
                    match reset_result {
                        Ok(Ok((next_encoder, next_rtp))) => {
                            encoder = next_encoder;
                            rtp = next_rtp;
                        }
                        Ok(Err(error)) => {
                            tracing::warn!(%error, "Could not restart USB Bluetooth encoder");
                            return;
                        }
                        Err(error) => {
                            tracing::warn!(%error, "USB Bluetooth encoder reset task failed");
                            return;
                        }
                    }
                    filter.reset();
                    mix.reset();
                    paused = false;
                }
                filter.process_i16_in_place(&mut frame.pcm);
                let microphone = mic.as_mut().and_then(|source| {
                    let read = source.pop_up_to(&mut mic_frame);
                    mic_frame[read..].fill(0);
                    (read > 0).then_some(&mic_frame[..])
                });
                mix.process_i16_in_place_with_mic(&mut frame.pcm, microphone);
                apply_balance(
                    &mut frame.pcm,
                    f32::from_bits(playback.balance.load(Ordering::Relaxed)),
                );
                mix_audio_overlays(
                    &mut frame.pcm,
                    &playback.orbit_session,
                    &playback.chime_mixer,
                );
                match encoder.encode(&frame.pcm, &mut rtp, media_mtu) {
                    Ok(Some(packets)) => {
                        for packet in packets.as_slice() {
                            if let Err(error) = session.send_rtp_packet(packet, codec).await {
                                if error.to_string().contains("credits exhausted") {
                                    tx_stalled.store(true, Ordering::Release);
                                }
                                tracing::warn!(%error, "USB Bluetooth audio ended");
                                return;
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        tracing::warn!(%error, "USB Bluetooth audio encoding ended");
                        return;
                    }
                }
                tokio::time::sleep_until(pacer.next_deadline().into()).await;
            }
            PacerTick::WaitForJitter { .. } => tokio::time::sleep(Duration::from_millis(1)).await,
            PacerTick::Paused => {
                paused = true;
                reset_needed.store(true, Ordering::Release);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
}

fn mix_audio_overlays(
    pcm: &mut [i16; FRAME_SAMPLES],
    orbit_session: &Mutex<Option<OrbitingSpatialTestSession>>,
    chime_mixer: &Mutex<ChimeMixer>,
) {
    if let Ok(mut orbit_guard) = orbit_session.lock() {
        if let Some(orbit) = orbit_guard.as_mut() {
            let mut orbit_frame = [0i16; FRAME_SAMPLES];
            orbit.next_frame(&mut orbit_frame);
            for (dst, src) in pcm.iter_mut().zip(orbit_frame.iter()) {
                *dst = dst.saturating_add(*src);
            }
        }
    }
    if let Ok(mut mixer) = chime_mixer.lock() {
        mixer.mix_into_frame(pcm);
    }
}

fn apply_balance(pcm: &mut [i16], balance: f32) {
    if balance == 0.0 {
        return;
    }
    let (channel, gain) = if balance > 0.0 {
        (0, 1.0 - balance)
    } else {
        (1, 1.0 + balance)
    };
    for sample in pcm.iter_mut().skip(channel).step_by(2) {
        *sample = (f32::from(*sample) * gain).round() as i16;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_the_winusb_dongle_when_windows_keeps_another_for_itself() {
        assert_eq!(
            pick_dedicated_index(&[Some("BTHUSB"), Some("WinUSB")], true),
            Ok(1)
        );
        assert_eq!(pick_dedicated_index(&[Some("WinUSB")], true), Ok(0));
        assert!(pick_dedicated_index(&[Some("WinUSB"), Some("winusb")], true).is_err());
        assert!(pick_dedicated_index(&[Some("BTHUSB"), Some("BTHUSB")], true).is_err());
        assert!(pick_dedicated_index(&[None, None], false).is_err());
        assert!(pick_dedicated_index(&[], true).is_err());
    }

    #[test]
    fn select_adapter_candidate_supports_opt_in_unsupported_and_blocks_blacklisted() {
        let mk = |vid: u16,
                  pid: u16,
                  label: &str,
                  tier: AdapterSupportTier,
                  reason: Option<&str>,
                  driver: Option<&str>| {
            airbridge_bt::UsbAdapterInfo {
                kind: airbridge_bt::AdapterKind::GenericBluetoothHci,
                vendor_id: vid,
                product_id: pid,
                vid_pid: format!("{vid:04X}:{pid:04X}"),
                label: label.into(),
                bus_id: "bus-0".into(),
                device_address: 1,
                port_chain: vec![1],
                speed: airbridge_bt::usb_check::UsbSpeed::Full,
                controller_type: airbridge_bt::usb_check::UsbHostController::Ehci,
                usb3_controller: false,
                usb3_siblings_on_bus: 0,
                behind_hub: false,
                barrot_event_trim_quirk: false,
                hci_interface: 0,
                driver: driver.map(str::to_string),
                serial_number: None,
                support_tier: tier,
                incompatible_reason: reason.map(str::to_string),
            }
        };
        let sup = mk(
            0x33FA,
            0x0012,
            "UGREEN BT6.0",
            AdapterSupportTier::Supported,
            None,
            Some("WinUSB"),
        );
        let unsup = mk(
            0x2B89,
            0x6275,
            "Bluetooth Radio",
            AdapterSupportTier::Unsupported,
            None,
            Some("WinUSB"),
        );
        let incompat = mk(
            0x0489,
            0xE0E2,
            "Wireless_Device",
            AdapterSupportTier::Incompatible,
            Some("Onboard MediaTek"),
            Some("usbccgp"),
        );

        // Default prefers Supported when available.
        let picked = select_adapter_candidate(
            vec![incompat.clone(), unsup.clone(), sup.clone()],
            None,
            true,
        )
        .unwrap();
        assert_eq!(picked.vid_pid, "33FA:0012");

        // Explicit opt-in selects Unsupported even when Supported is present.
        let picked_unsup = select_adapter_candidate(
            vec![incompat.clone(), unsup.clone(), sup.clone()],
            Some("2B89:6275"),
            true,
        )
        .unwrap();
        assert_eq!(picked_unsup.vid_pid, "2B89:6275");

        // Falls back to Unsupported when no Supported adapter is connected.
        let fallback =
            select_adapter_candidate(vec![incompat.clone(), unsup.clone()], None, true).unwrap();
        assert_eq!(fallback.vid_pid, "2B89:6275");

        // Explicitly choosing a blacklisted adapter fails with its reason.
        let err =
            select_adapter_candidate(vec![incompat.clone(), sup.clone()], Some("0489:E0E2"), true)
                .unwrap_err();
        assert!(err.contains("incompatible") && err.contains("Onboard MediaTek"));

        // Only incompatible adapter present fails cleanly.
        let only_bad = select_adapter_candidate(vec![incompat], None, true).unwrap_err();
        assert!(only_bad.contains("0489:E0E2") && only_bad.contains("incompatible"));
    }

    #[test]
    fn standard_aac_selects_one_format_and_fragments_at_peer_mtu() {
        let mut caps = SepCapabilities {
            seid: 4,
            raw_capabilities: Vec::new(),
            codec: Some(AudioCodec::Aac),
            codec_info: vec![0x40, 0x01, 0x8c, 0x82, 0xee, 0x00],
            supports_delay_reporting: true,
        };
        assert_eq!(
            caps.aac_lc_stereo(),
            Some((AacLcObjectType::Mpeg4, 192_000))
        );
        let configured = ServiceCapability::aac_lc_codec(AacLcObjectType::Mpeg4, 192_000, false);
        assert_eq!(configured.data, [0, 2, 0x40, 0, 0x84, 0x02, 0xee, 0]);
        caps.codec_info[2] = 0x08;
        assert_eq!(caps.aac_lc_stereo(), None);

        let payload = vec![0x12; 700];
        let initial_timestamp = u32::MAX - 1919;
        let initial_sequence = u16::MAX - 1;
        let mut rtp = RtpFramer::new(AudioCodec::Aac, 7)
            .with_initial_clock(initial_sequence, initial_timestamp);
        let fragments = rtp.frame_aac_fragments(&payload, 1920, 300).unwrap();
        assert_eq!(fragments.len(), 3);
        for (index, frame) in fragments.iter().enumerate() {
            assert!(frame.len() <= 300);
            assert_eq!(frame[1] & 0x80 != 0, index == 2);
            assert_eq!(
                &frame[2..4],
                &initial_sequence.wrapping_add(index as u16).to_be_bytes()
            );
            assert_eq!(&frame[4..8], &initial_timestamp.to_be_bytes());
        }
        let assembled: Vec<u8> = fragments
            .into_iter()
            .flat_map(|frame| frame.into_iter().skip(12))
            .collect();
        assert_eq!(assembled, payload);
        assert_eq!(rtp.sequence_number(), 1);
        assert_eq!(rtp.timestamp(), 0);
    }

    #[test]
    fn usb_audio_uses_only_sbc_formats_supported_by_the_sink() {
        let mut caps = SepCapabilities {
            seid: 4,
            raw_capabilities: Vec::new(),
            codec: Some(AudioCodec::Sbc),
            codec_info: vec![0x11, 0x15, 2, 40],
            supports_delay_reporting: false,
        };
        assert_eq!(stereo_sbc_bitpool(&caps), Some(40));
        caps.codec_info[3] = 56;
        assert_eq!(stereo_sbc_bitpool(&caps), Some(53));
        caps.codec_info[0] = 0x21;
        assert_eq!(stereo_sbc_bitpool(&caps), None);
        caps.codec = Some(AudioCodec::AppleAacEld);
        assert_eq!(stereo_sbc_bitpool(&caps), None);
    }

    #[test]
    fn stereo_balance_attenuates_the_opposite_channel() {
        let mut frame = [1000, -1000, 1000, -1000];
        apply_balance(&mut frame, 0.25);
        assert_eq!(frame, [750, -1000, 750, -1000]);
        apply_balance(&mut frame, -1.0);
        assert_eq!(frame, [750, 0, 750, 0]);
    }

    #[tokio::test]
    async fn wait_for_disconnect_fails_closed_on_lagged_events() {
        let (tx, mut rx) = tokio::sync::broadcast::channel::<ParsedHciEvent>(1);
        tx.send(ParsedHciEvent::InquiryComplete { status: 0 })
            .unwrap();
        tx.send(ParsedHciEvent::InquiryComplete { status: 0 })
            .unwrap();
        tx.send(ParsedHciEvent::InquiryComplete { status: 0 })
            .unwrap();
        tokio::time::timeout(
            Duration::from_secs(1),
            wait_for_disconnect(&mut rx, 0x0042, None),
        )
        .await
        .expect("wait_for_disconnect must return immediately on RecvError::Lagged");
    }

    #[test]
    fn audio_overlays_mix_orbit_and_ping_into_live_pcm() {
        let orbit = Mutex::new(Some(OrbitingSpatialTestSession::new()));
        let mixer = Mutex::new(ChimeMixer::new());
        let mut frame = [0i16; FRAME_SAMPLES];
        mix_audio_overlays(&mut frame, &orbit, &mixer);
        assert!(frame.iter().any(|&s| s != 0));

        // Single-bud left ping isolates left channel and silences right channel.
        mixer
            .lock()
            .unwrap()
            .start_ping(airbridge_protocol::types::PingBudTarget::Left, 1);
        let mut ping_frame = [1000i16; FRAME_SAMPLES];
        mix_audio_overlays(&mut ping_frame, &orbit, &mixer);
        assert!(ping_frame.as_chunks::<2>().0.iter().all(|lr| lr[1] == 0));
        assert!(ping_frame.as_chunks::<2>().0.iter().any(|lr| lr[0] != 0));
    }
}
