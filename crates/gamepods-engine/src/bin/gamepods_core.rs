//! Minimal standalone headless CLI (`gamepods-core`) for probing USB Bluetooth adapters,
//! pairing AirPods, and streaming low-latency Gaming Mode audio directly from `gamepods-core`.

use std::path::PathBuf;
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex};

use clap::{Parser, Subcommand, ValueEnum};
use gamepods_audio::chime::ChimeMixer;
use gamepods_audio::eq::{EqConfig, EqControl};
use gamepods_audio::platform::native_platform;
use gamepods_audio::{EldEncoder, SidetoneControl};
use gamepods_bt::{inspect_usb_topology, BdAddr, KeyStore};
use gamepods_engine::{
    configure_realtime_audio_process, harden_process_dll_search_order, DirectUsbSession,
    GamingModeConnectOptions, MicrophoneSettings, PlaybackSettings,
};
use gamepods_protocol::aacp::effective_aacp_jitter_ms;
use gamepods_protocol::latency::AudioCodec;
use tokio::sync::watch;
use tracing::{error, info};

#[derive(Debug, Parser)]
#[command(
    name = "gamepods-core",
    version,
    about = "Open-source Rust core CLI for low-latency AirPods Gaming Mode audio over USB Bluetooth"
)]
struct Cli {
    /// Path to the JSON link-key store (defaults to `./gamepods-core-keys.json`).
    #[arg(long, global = true, default_value = "gamepods-core-keys.json")]
    keys: PathBuf,

    /// Optional preferred USB Bluetooth adapter (`VID:PID`, e.g. `33FA:0012`).
    #[arg(long, global = true)]
    adapter: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ModeArg {
    /// 30 ms H2 Gaming Mode jitter buffer (lowest latency).
    Gaming,
    /// 60 ms Balanced jitter buffer.
    Balanced,
    /// 150 ms normal/Eco jitter buffer.
    Eco,
}

impl ModeArg {
    const fn to_game_mode(self) -> (bool, u16) {
        match self {
            Self::Gaming => (true, 30),
            Self::Balanced => (true, 60),
            Self::Eco => (false, 150),
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CodecArg {
    /// Apple AAC-ELD (requires runtime-loaded FDK-AAC; falls back to SBC if unavailable).
    Eld,
    /// Standard A2DP AAC-LC (requires runtime-loaded FDK-AAC; falls back to SBC if unavailable).
    AacLc,
    /// Built-in pure-Rust SBC encoder (works everywhere with zero external libraries).
    Sbc,
}

impl CodecArg {
    const fn to_codec(self) -> AudioCodec {
        match self {
            Self::Eld => AudioCodec::AacEld,
            Self::AacLc => AudioCodec::Aac,
            Self::Sbc => AudioCodec::Sbc,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Inspect connected USB Bluetooth adapters, USB topology, FDK-AAC availability, and saved keys.
    Probe,
    /// Pair with AirPods by Bluetooth Classic MAC address (`AA:BB:CC:DD:EE:FF`) and start streaming.
    Pair {
        /// Bluetooth Classic MAC address of your AirPods (put case in pairing mode first).
        address: String,
        /// Latency mode (`gaming`, `balanced`, or `eco`).
        #[arg(long, value_enum, default_value_t = ModeArg::Gaming)]
        mode: ModeArg,
        /// Preferred audio codec (`eld`, `aac-lc`, or `sbc`).
        #[arg(long, value_enum, default_value_t = CodecArg::Eld)]
        codec: CodecArg,
        /// AAC-ELD target bitrate in bps (default 256000).
        #[arg(long, default_value_t = 256_000)]
        eld_bitrate: u32,
    },
    /// Connect to previously paired AirPods and stream live desktop audio until Ctrl+C.
    Stream {
        /// Bluetooth Classic MAC address of your paired AirPods (`AA:BB:CC:DD:EE:FF`).
        address: String,
        /// Latency mode (`gaming`, `balanced`, or `eco`).
        #[arg(long, value_enum, default_value_t = ModeArg::Gaming)]
        mode: ModeArg,
        /// Preferred audio codec (`eld`, `aac-lc`, or `sbc`).
        #[arg(long, value_enum, default_value_t = CodecArg::Eld)]
        codec: CodecArg,
        /// AAC-ELD target bitrate in bps (default 256000).
        #[arg(long, default_value_t = 256_000)]
        eld_bitrate: u32,
    },
}

#[tokio::main]
async fn main() {
    let _ = harden_process_dll_search_order();
    let rt = configure_realtime_audio_process();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    info!(
        priority_ok = rt.priority_ok,
        power_throttling_ok = rt.power_throttling_ok,
        timer_1ms_ok = rt.timer_1ms_ok,
        "gamepods-core initialized"
    );

    let result = match cli.command {
        Commands::Probe => run_probe(&cli.keys).await,
        Commands::Pair {
            address,
            mode,
            codec,
            eld_bitrate,
        } => {
            run_stream(
                &cli.keys,
                cli.adapter.as_deref(),
                &address,
                true,
                mode,
                codec,
                eld_bitrate,
            )
            .await
        }
        Commands::Stream {
            address,
            mode,
            codec,
            eld_bitrate,
        } => {
            run_stream(
                &cli.keys,
                cli.adapter.as_deref(),
                &address,
                false,
                mode,
                codec,
                eld_bitrate,
            )
            .await
        }
    };

    if let Err(err) = result {
        error!(%err, "gamepods-core failed");
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

async fn run_probe(keys_path: &std::path::Path) -> Result<(), String> {
    let topology = inspect_usb_topology()
        .await
        .map_err(|e| format!("USB topology probe failed: {e}"))?;
    let eld = EldEncoder::probe();
    println!("gamepods-core hardware probe");
    println!("============================");
    println!(
        "USB Bluetooth adapters ({}):",
        topology.bluetooth_adapters.len()
    );
    for adapter in &topology.bluetooth_adapters {
        println!(
            "  - {:04X}:{:04X}  {}  tier={:?}  driver={}",
            adapter.vendor_id,
            adapter.product_id,
            adapter.label,
            adapter.support_tier,
            adapter.driver.as_deref().unwrap_or("unknown"),
        );
    }
    if !topology.warnings.is_empty() {
        println!("Topology warnings:");
        for w in &topology.warnings {
            println!("  - [{:?}] {}", w.severity, w.message);
        }
    }
    let eld_detail = eld.library_path.as_deref().unwrap_or(eld.reason.as_str());
    println!(
        "FDK-AAC (AAC-ELD/AAC-LC): available={} ({eld_detail})",
        eld.available,
    );
    match KeyStore::open(keys_path) {
        Ok(store) => {
            let known = store.list_known_headsets(None);
            println!(
                "Saved headsets in {} ({}):",
                keys_path.display(),
                known.len()
            );
            for h in known {
                println!(
                    "  - {}  {}",
                    h.address,
                    h.name.as_deref().unwrap_or("(unnamed)")
                );
            }
        }
        Err(err) => {
            println!("KeyStore ({}): {err}", keys_path.display());
        }
    }
    Ok(())
}

async fn run_stream(
    keys_path: &std::path::Path,
    adapter: Option<&str>,
    address: &str,
    pairing: bool,
    mode: ModeArg,
    codec: CodecArg,
    eld_bitrate: u32,
) -> Result<(), String> {
    let peer: BdAddr = address
        .parse()
        .map_err(|e| format!("invalid MAC '{address}': {e}"))?;
    let (gm_enabled, gm_target_ms) = mode.to_game_mode();
    let effective_ms = effective_aacp_jitter_ms(gm_enabled, gm_target_ms);
    let (_mic_tx, mic_rx) = watch::channel(MicrophoneSettings::default());
    let eq = EqControl::new(EqConfig::default());
    let sidetone = SidetoneControl::new();
    let balance = Arc::new(AtomicU32::new(0.0f32.to_bits()));
    let chime_mixer = Arc::new(Mutex::new(ChimeMixer::new()));
    let orbit_session = Arc::new(Mutex::new(None));

    let mut session = DirectUsbSession::new(keys_path);
    let connected = session
        .connect_gaming_mode(
            GamingModeConnectOptions {
                peer,
                pairing,
                preferred_vid_pid: adapter,
                game_mode_enabled: gm_enabled,
                game_mode_target_ms: gm_target_ms,
            },
            || native_platform().capture,
            || PlaybackSettings {
                eq: eq.clone(),
                sidetone: sidetone.clone(),
                balance: Arc::clone(&balance),
                microphone: mic_rx.clone(),
                chime_mixer: Arc::clone(&chime_mixer),
                orbit_session: Arc::clone(&orbit_session),
                codec: codec.to_codec(),
                eld_bitrate,
                target_ms: effective_ms,
            },
        )
        .await?;

    let active_codec = session
        .stream
        .as_ref()
        .map(gamepods_engine::DirectStream::codec);
    println!(
        "Streaming to {connected} (codec={active_codec:?}, target_buffer={effective_ms} ms). Press Ctrl+C to stop."
    );

    tokio::signal::ctrl_c()
        .await
        .map_err(|e| format!("failed to listen for Ctrl+C: {e}"))?;
    println!("\nDisconnecting cleanly...");
    session.disconnect().await;
    Ok(())
}
