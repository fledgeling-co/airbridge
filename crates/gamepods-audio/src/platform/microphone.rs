use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{DeviceType, FromSample, SampleFormat, SizedSample, StreamConfig, I24, U24};

#[cfg(any(target_os = "linux", test))]
use crate::ring::SAMPLE_RATE;
use crate::ring::{AudioProducer, StereoResampler};

use super::PlatformError;

enum CaptureBackend {
    #[allow(dead_code)]
    Cpal(cpal::Stream),
    #[cfg(target_os = "linux")]
    Pulse {
        child: std::process::Child,
        worker: Option<std::thread::JoinHandle<()>>,
    },
}

impl Drop for CaptureBackend {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if let Self::Pulse { child, worker } = self {
            let _ = child.kill();
            let _ = child.wait();
            if let Some(handle) = worker.take() {
                let _ = handle.join();
            }
        }
    }
}

/// A host microphone stream. Holding this value keeps the input open.
pub struct MicrophoneCapture {
    _backend: CaptureBackend,
    healthy: Arc<AtomicBool>,
}

impl MicrophoneCapture {
    /// Resolve the configured microphone, or the current system input when no
    /// preference was saved. An unavailable preference never opens another input.
    pub fn validate(preferred: &str) -> Result<(), PlatformError> {
        match select_input(Some(preferred)) {
            Ok(_) => Ok(()),
            #[cfg(target_os = "linux")]
            Err(PlatformError::DeviceNotFound(_)) => validate_linux_pactl_input(preferred),
            Err(error) => Err(error),
        }
    }

    pub fn start(preferred: Option<&str>, producer: AudioProducer) -> Result<Self, PlatformError> {
        match select_input(preferred) {
            Ok(device) => start_cpal_device(device, producer),
            #[cfg(target_os = "linux")]
            Err(PlatformError::DeviceNotFound(_)) => start_linux_pactl_input(preferred, producer),
            Err(error) => Err(error),
        }
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }
}

fn start_cpal_device(
    device: cpal::Device,
    producer: AudioProducer,
) -> Result<MicrophoneCapture, PlatformError> {
    let supported = device.default_input_config().map_err(backend_error)?;
    let config = supported.config();
    let healthy = Arc::new(AtomicBool::new(true));
    let stream = match supported.sample_format() {
        SampleFormat::I8 => build_stream::<i8>(&device, config, producer, &healthy),
        SampleFormat::I16 => build_stream::<i16>(&device, config, producer, &healthy),
        SampleFormat::I24 => build_stream::<I24>(&device, config, producer, &healthy),
        SampleFormat::I32 => build_stream::<i32>(&device, config, producer, &healthy),
        SampleFormat::I64 => build_stream::<i64>(&device, config, producer, &healthy),
        SampleFormat::U8 => build_stream::<u8>(&device, config, producer, &healthy),
        SampleFormat::U16 => build_stream::<u16>(&device, config, producer, &healthy),
        SampleFormat::U24 => build_stream::<U24>(&device, config, producer, &healthy),
        SampleFormat::U32 => build_stream::<u32>(&device, config, producer, &healthy),
        SampleFormat::U64 => build_stream::<u64>(&device, config, producer, &healthy),
        SampleFormat::F32 => build_stream::<f32>(&device, config, producer, &healthy),
        SampleFormat::F64 => build_stream::<f64>(&device, config, producer, &healthy),
        format => {
            return Err(PlatformError::Unsupported(format!(
                "desktop microphone sample format {format:?}"
            )));
        }
    }?;
    stream.play().map_err(backend_error)?;
    Ok(MicrophoneCapture {
        _backend: CaptureBackend::Cpal(stream),
        healthy,
    })
}

fn select_input(preferred: Option<&str>) -> Result<cpal::Device, PlatformError> {
    let host = cpal::default_host();
    if let Some(preferred) = preferred {
        let mut named = None;
        let mut ambiguous = false;
        for device in host.input_devices().map_err(backend_error)? {
            let Some(name) = microphone_name(&device) else {
                continue;
            };
            if device
                .id()
                .is_ok_and(|id| id.id() == preferred || id.to_string() == preferred)
            {
                return Ok(device);
            }
            if name == preferred {
                ambiguous |= named.replace(device).is_some();
            }
        }
        if ambiguous {
            return Err(PlatformError::Backend(
                "Multiple audio inputs share the selected microphone name.".into(),
            ));
        }
        named.ok_or_else(|| PlatformError::DeviceNotFound(preferred.into()))
    } else {
        host.default_input_device()
            .filter(|device| microphone_name(device).is_some())
            .ok_or_else(|| PlatformError::DeviceNotFound("no default desktop microphone".into()))
    }
}

/// Returns `true` when `name` matches a virtual loopback/monitor/tap input rather than a real
/// microphone. Shared across platform `DesktopMicManager` implementations and `MicrophoneCapture`
/// so listed microphones and capturable microphones stay consistent.
pub(crate) fn is_loopback_microphone_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".monitor")
        || [
            "loopback",
            "blackhole",
            "soundflower",
            "process tap",
            "stereo mix",
        ]
        .iter()
        .any(|tag| lower.contains(tag))
}

fn microphone_name(device: &cpal::Device) -> Option<String> {
    let desc = device.description().ok()?;
    let loopback =
        desc.device_type() == DeviceType::Virtual || is_loopback_microphone_name(desc.name());
    (!loopback).then(|| desc.name().to_owned())
}

fn build_stream<S: SizedSample>(
    device: &cpal::Device,
    config: StreamConfig,
    mut producer: AudioProducer,
    healthy: &Arc<AtomicBool>,
) -> Result<cpal::Stream, PlatformError>
where
    f32: FromSample<S>,
{
    let ch = usize::from(config.channels).max(1);
    let mut resampler = StereoResampler::new(config.sample_rate, ch);
    let healthy = Arc::clone(healthy);
    device
        .build_input_stream(
            config,
            move |samples: &[S], _| {
                resampler.process_frames_to_producer(samples.len() / ch, &mut producer, |f| {
                    let frame = &samples[f * ch..(f + 1) * ch];
                    match frame.len() {
                        0 => (0.0, 0.0),
                        1 => {
                            let s = frame[0].to_sample::<f32>();
                            (s, s)
                        }
                        _ => (frame[0].to_sample::<f32>(), frame[1].to_sample::<f32>()),
                    }
                });
            },
            move |_error| {
                // Real-time audio callback: record error state atomically without logging/allocating.
                healthy.store(false, Ordering::Release);
            },
            None,
        )
        .map_err(backend_error)
}

fn backend_error(error: cpal::Error) -> PlatformError {
    PlatformError::Backend(format!("Desktop microphone: {error}"))
}

/// Parsed non-monitor PulseAudio / PipeWire input source from `pactl list sources`.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PactlSource {
    pub name: String,
    pub description: String,
    pub sample_rate: u32,
    pub channels: u16,
    pub is_default: bool,
    pub alsa_card_name: Option<String>,
    pub alsa_id: Option<String>,
    pub alsa_card: Option<String>,
    pub alsa_device: Option<String>,
    pub device_description: Option<String>,
}

#[cfg(any(target_os = "linux", test))]
fn is_linux_monitor_source(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("monitor") || is_loopback_microphone_name(&lower)
}

/// Parses `pactl list sources` stdout into non-monitor microphone sources, preserving ALSA
/// card/device properties so callers can map `pactl` source IDs cleanly to `parec` or ALSA `cpal`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_pactl_sources(stdout: &str, default_source: Option<&str>) -> Vec<PactlSource> {
    #[derive(Default)]
    struct Builder {
        name: Option<String>,
        description: Option<String>,
        sample_rate: u32,
        channels: u16,
        alsa_card_name: Option<String>,
        alsa_id: Option<String>,
        alsa_card: Option<String>,
        alsa_device: Option<String>,
        device_description: Option<String>,
        in_properties: bool,
        in_other_section: bool,
    }

    impl Builder {
        fn reset(&mut self) {
            self.name = None;
            self.description = None;
            self.sample_rate = SAMPLE_RATE;
            self.channels = 1;
            self.alsa_card_name = None;
            self.alsa_id = None;
            self.alsa_card = None;
            self.alsa_device = None;
            self.device_description = None;
            self.in_properties = false;
            self.in_other_section = false;
        }

        fn flush(&mut self, out: &mut Vec<PactlSource>, default_source: Option<&str>) {
            if let Some(name) = self.name.take() {
                let description = self.description.take().unwrap_or_else(|| name.clone());
                if !is_linux_monitor_source(&name) && !is_linux_monitor_source(&description) {
                    out.push(PactlSource {
                        is_default: default_source == Some(name.as_str()),
                        name,
                        description,
                        sample_rate: self.sample_rate,
                        channels: self.channels,
                        alsa_card_name: self.alsa_card_name.take(),
                        alsa_id: self.alsa_id.take(),
                        alsa_card: self.alsa_card.take(),
                        alsa_device: self.alsa_device.take(),
                        device_description: self.device_description.take(),
                    });
                }
            }
            self.reset();
        }
    }

    let mut out = Vec::new();
    let mut cur = Builder::default();
    cur.reset();

    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Source #") {
            cur.flush(&mut out, default_source);
            continue;
        }
        if trimmed == "Properties:" {
            cur.in_properties = true;
            cur.in_other_section = false;
            continue;
        }
        if trimmed == "Ports:" || trimmed == "Formats:" {
            cur.in_properties = false;
            cur.in_other_section = true;
            continue;
        }
        if cur.in_properties {
            if let Some((key, val)) = trimmed.split_once(" = ") {
                let value = val.trim().trim_matches('"').to_string();
                if value.is_empty() {
                    continue;
                }
                match key.trim() {
                    "alsa.card_name" => cur.alsa_card_name = Some(value),
                    "alsa.id" => cur.alsa_id = Some(value),
                    "alsa.card" | "api.alsa.pcm.card" => {
                        if cur.alsa_card.is_none() {
                            cur.alsa_card = Some(value);
                        }
                    }
                    "alsa.device" | "api.alsa.pcm.device" => {
                        if cur.alsa_device.is_none() {
                            cur.alsa_device = Some(value);
                        }
                    }
                    "device.description" => cur.device_description = Some(value),
                    _ => {}
                }
            }
            continue;
        }
        if cur.in_other_section {
            continue;
        }
        if cur.name.is_none() {
            if let Some(rest) = trimmed.strip_prefix("Name:") {
                let val = rest.trim();
                if !val.is_empty() {
                    cur.name = Some(val.to_string());
                }
                continue;
            }
        }
        if cur.description.is_none() {
            if let Some(rest) = trimmed.strip_prefix("Description:") {
                let val = rest.trim();
                if !val.is_empty() {
                    cur.description = Some(val.to_string());
                }
                continue;
            }
        }
        if let Some(rest) = trimmed.strip_prefix("Sample Specification:") {
            for tok in rest.split_whitespace() {
                if let Some(ch) = tok.strip_suffix("ch").and_then(|s| s.parse().ok()) {
                    cur.channels = ch;
                } else if let Some(hz) = tok.strip_suffix("Hz").and_then(|s| s.parse().ok()) {
                    cur.sample_rate = hz;
                }
            }
        }
    }
    cur.flush(&mut out, default_source);
    out
}

/// Resolves a user-selected microphone identifier (`pactl` source `Name:` or `Description:`)
/// against parsed non-monitor `pactl` sources.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn resolve_pactl_source<'a>(
    sources: &'a [PactlSource],
    preferred: &str,
) -> Result<&'a PactlSource, PlatformError> {
    if let Some(exact) = sources.iter().find(|s| s.name == preferred) {
        return Ok(exact);
    }
    let mut by_desc = None;
    let mut ambiguous = false;
    for source in sources {
        if source.description == preferred {
            ambiguous |= by_desc.replace(source).is_some();
        }
    }
    if ambiguous {
        return Err(PlatformError::Backend(
            "Multiple audio inputs share the selected microphone name.".into(),
        ));
    }
    by_desc.ok_or_else(|| PlatformError::DeviceNotFound(preferred.into()))
}

/// Maps a [`PactlSource`] to an ALSA `cpal` `(id, name)` candidate when `parec` is unavailable.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn match_pactl_source_to_cpal(
    source: &PactlSource,
    candidates: &[(String, String)],
) -> Option<usize> {
    if let Some(idx) = candidates
        .iter()
        .position(|(id, name)| id == &source.name || name == &source.description)
    {
        return Some(idx);
    }

    let prefer_rank = |id: &str| -> u8 {
        let lower = id.to_ascii_lowercase();
        if lower.starts_with("plughw:") {
            0
        } else if lower.starts_with("sysdefault:") {
            1
        } else if lower.starts_with("front:") || lower.starts_with("default:") {
            2
        } else if lower.starts_with("hw:") {
            3
        } else {
            4
        }
    };

    if let (Some(card), Some(dev)) = (source.alsa_card.as_deref(), source.alsa_device.as_deref()) {
        let suffix = format!(":{card},{dev}");
        let mut best: Option<(u8, usize)> = None;
        for (idx, (id, name)) in candidates.iter().enumerate() {
            if id.ends_with(&suffix) || name.ends_with(&suffix) {
                let rank = prefer_rank(id);
                if best.is_none_or(|(best_rank, _)| rank < best_rank) {
                    best = Some((rank, idx));
                }
            }
        }
        if let Some((_, idx)) = best {
            return Some(idx);
        }
    }

    if let Some(alsa_id) = source.alsa_id.as_deref() {
        let card_tag = format!("card={}", alsa_id.to_ascii_lowercase());
        let mut best: Option<(u8, usize)> = None;
        for (idx, (id, name)) in candidates.iter().enumerate() {
            let id_lower = id.to_ascii_lowercase();
            let name_lower = name.to_ascii_lowercase();
            if id_lower.contains(&card_tag) || name_lower.contains(&card_tag) {
                let rank = prefer_rank(id);
                if best.is_none_or(|(best_rank, _)| rank < best_rank) {
                    best = Some((rank, idx));
                }
            }
        }
        if let Some((_, idx)) = best {
            return Some(idx);
        }
    }

    for needle in [
        source.alsa_card_name.as_deref(),
        source.device_description.as_deref(),
        Some(source.description.as_str()),
    ]
    .into_iter()
    .flatten()
    {
        let needle_lower = needle.to_ascii_lowercase();
        if needle_lower.is_empty() {
            continue;
        }
        let mut best: Option<(u8, usize)> = None;
        let mut matched_cards = std::collections::BTreeSet::new();
        for (idx, (id, name)) in candidates.iter().enumerate() {
            if id.to_ascii_lowercase().contains(&needle_lower)
                || name.to_ascii_lowercase().contains(&needle_lower)
            {
                matched_cards.insert(name.as_str());
                let rank = prefer_rank(id);
                if best.is_none_or(|(best_rank, _)| rank < best_rank) {
                    best = Some((rank, idx));
                }
            }
        }
        if matched_cards.len() == 1 {
            if let Some((_, idx)) = best {
                return Some(idx);
            }
        }
    }

    None
}

#[cfg(target_os = "linux")]
pub(crate) fn query_pactl_sources() -> Option<Vec<PactlSource>> {
    use std::process::Command;

    let out = Command::new("pactl")
        .env("LC_ALL", "C")
        .args(["list", "sources"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let default_source = Command::new("pactl")
        .env("LC_ALL", "C")
        .args(["get-default-source"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());

    let text = String::from_utf8_lossy(&out.stdout);
    Some(parse_pactl_sources(&text, default_source.as_deref()))
}

#[cfg(target_os = "linux")]
fn parec_is_available() -> bool {
    use std::os::unix::fs::PermissionsExt;

    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| {
        let candidate = dir.join("parec");
        candidate
            .metadata()
            .is_ok_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o111) != 0)
    })
}

#[cfg(target_os = "linux")]
fn select_cpal_input_for_pactl_source(source: &PactlSource) -> Result<cpal::Device, PlatformError> {
    let host = cpal::default_host();
    let mut devices = Vec::new();
    let mut pairs = Vec::new();
    for device in host.input_devices().map_err(backend_error)? {
        let Some(name) = microphone_name(&device) else {
            continue;
        };
        let id = device
            .id()
            .map(|i| i.to_string())
            .unwrap_or_else(|_| name.clone());
        pairs.push((id, name));
        devices.push(device);
    }
    match_pactl_source_to_cpal(source, &pairs)
        .map(|idx| devices.swap_remove(idx))
        .ok_or_else(|| PlatformError::DeviceNotFound(source.name.clone()))
}

#[cfg(target_os = "linux")]
fn validate_linux_pactl_input(preferred: &str) -> Result<(), PlatformError> {
    let Some(sources) = query_pactl_sources() else {
        return Err(PlatformError::DeviceNotFound(preferred.into()));
    };
    let source = resolve_pactl_source(&sources, preferred)?;
    if parec_is_available() {
        return Ok(());
    }
    select_cpal_input_for_pactl_source(source).map(|_| ())
}

#[cfg(target_os = "linux")]
enum PulseStartError {
    NotFound(AudioProducer),
    Failed(PlatformError),
}

#[cfg(target_os = "linux")]
fn start_pulse_microphone(
    source_name: &str,
    mut producer: AudioProducer,
    healthy: &Arc<AtomicBool>,
) -> Result<CaptureBackend, PulseStartError> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    if source_name.is_empty() || source_name.contains('\0') || source_name.contains('\n') {
        return Err(PulseStartError::Failed(PlatformError::DeviceNotFound(
            source_name.into(),
        )));
    }

    let mut child = match Command::new("parec")
        .args([
            "--raw",
            "--format=s16le",
            "--rate=48000",
            "--channels=2",
            "--latency-msec=10",
        ])
        .arg(format!("--device={source_name}"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(PulseStartError::NotFound(producer));
        }
        Err(err) => {
            return Err(PulseStartError::Failed(PlatformError::Backend(format!(
                "Desktop microphone: could not start PulseAudio capture: {err}"
            ))));
        }
    };

    let Some(mut output) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(PulseStartError::Failed(PlatformError::Backend(
            "Desktop microphone: parec stdout unavailable".into(),
        )));
    };

    let worker_healthy = Arc::clone(healthy);
    let (ready_tx, ready_rx) = mpsc::channel();
    let worker = match std::thread::Builder::new()
        .name("gamepods-linux-mic".into())
        .spawn(move || {
            let mut bytes = [0_u8; 1920];
            let mut pcm = [0_i16; 960];
            let mut ready = Some(ready_tx);
            while output.read_exact(&mut bytes).is_ok() {
                for (sample, pair) in pcm.iter_mut().zip(bytes.as_chunks::<2>().0.iter()) {
                    *sample = i16::from_le_bytes([pair[0], pair[1]]);
                }
                producer.push_i16(&pcm);
                if let Some(tx) = ready.take() {
                    let _ = tx.send(());
                }
            }
            worker_healthy.store(false, Ordering::Release);
        }) {
        Ok(worker) => worker,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(PulseStartError::Failed(PlatformError::Backend(format!(
                "Desktop microphone: could not spawn reader thread: {err}"
            ))));
        }
    };

    match ready_rx.recv_timeout(Duration::from_millis(500)) {
        Ok(()) => Ok(CaptureBackend::Pulse {
            child,
            worker: Some(worker),
        }),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = worker.join();
            Err(PulseStartError::Failed(PlatformError::Backend(format!(
                "Desktop microphone: PulseAudio source `{source_name}` closed immediately"
            ))))
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            if child.try_wait().ok().flatten().is_some() {
                let _ = worker.join();
                return Err(PulseStartError::Failed(PlatformError::Backend(format!(
                    "Desktop microphone: PulseAudio source `{source_name}` exited before streaming"
                ))));
            }
            Ok(CaptureBackend::Pulse {
                child,
                worker: Some(worker),
            })
        }
    }
}

#[cfg(target_os = "linux")]
fn start_linux_pactl_input(
    preferred: Option<&str>,
    producer: AudioProducer,
) -> Result<MicrophoneCapture, PlatformError> {
    let Some(sources) = query_pactl_sources() else {
        return Err(PlatformError::DeviceNotFound(
            preferred
                .unwrap_or("no default desktop microphone")
                .to_string(),
        ));
    };
    let source = match preferred {
        Some(pref) => resolve_pactl_source(&sources, pref)?,
        None => sources
            .iter()
            .find(|s| s.is_default)
            .ok_or_else(|| PlatformError::DeviceNotFound("no default desktop microphone".into()))?,
    };
    let healthy = Arc::new(AtomicBool::new(true));
    match start_pulse_microphone(&source.name, producer, &healthy) {
        Ok(backend) => Ok(MicrophoneCapture {
            _backend: backend,
            healthy,
        }),
        Err(PulseStartError::NotFound(producer)) => {
            let device = select_cpal_input_for_pactl_source(source)?;
            start_cpal_device(device, producer)
        }
        Err(PulseStartError::Failed(err)) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_PACTL_SOURCES: &str = "\
Source #42
\tState: SUSPENDED
\tName: alsa_input.usb-Blue_Microphones_Yeti_Stereo_Microphone-00.analog-stereo
\tDescription: Yeti Stereo Microphone Analog Stereo
\tDriver: PipeWire
\tSample Specification: s16le 2ch 48000Hz
\tProperties:
\t\talsa.card = \"2\"
\t\talsa.card_name = \"Yeti Stereo Microphone\"
\t\talsa.device = \"0\"
\t\talsa.id = \"Microphone\"
\t\tdevice.description = \"Yeti Stereo Microphone\"
\tPorts:
\t\tanalog-input-mic: Microphone (type: Mic, priority: 8700, availability unknown)

Source #43
\tState: IDLE
\tName: alsa_output.pci-0000_00_1f.3.analog-stereo.monitor
\tDescription: Monitor of Built-in Audio Analog Stereo
\tDriver: PipeWire
\tSample Specification: float32le 2ch 48000Hz

Source #44
\tState: IDLE
\tName: alsa_input.pci-0000_00_1f.3.analog-stereo
\tDescription: Built-in Audio Analog Stereo
\tDriver: PipeWire
\tSample Specification: s16le 2ch 44100Hz
\tProperties:
\t\talsa.card = \"0\"
\t\talsa.card_name = \"HDA Intel PCH\"
\t\talsa.device = \"0\"
\t\talsa.id = \"PCH\"
";

    #[test]
    fn pactl_source_parser_filters_monitors_and_resolves_by_id_or_description() {
        let sources = parse_pactl_sources(
            SAMPLE_PACTL_SOURCES,
            Some("alsa_input.usb-Blue_Microphones_Yeti_Stereo_Microphone-00.analog-stereo"),
        );
        assert_eq!(sources.len(), 2);
        assert_eq!(
            sources[0].name,
            "alsa_input.usb-Blue_Microphones_Yeti_Stereo_Microphone-00.analog-stereo"
        );
        assert_eq!(
            sources[0].description,
            "Yeti Stereo Microphone Analog Stereo"
        );
        assert_eq!(sources[0].sample_rate, 48_000);
        assert_eq!(sources[0].channels, 2);
        assert!(sources[0].is_default);
        assert_eq!(sources[0].alsa_card.as_deref(), Some("2"));
        assert_eq!(sources[0].alsa_device.as_deref(), Some("0"));
        assert_eq!(sources[0].alsa_id.as_deref(), Some("Microphone"));
        assert!(!sources[1].is_default);
        assert_eq!(sources[1].sample_rate, 44_100);

        // Resolvable by `pactl` source ID (returned by `LinuxDesktopMicManager::list_microphones`).
        let by_id = resolve_pactl_source(
            &sources,
            "alsa_input.usb-Blue_Microphones_Yeti_Stereo_Microphone-00.analog-stereo",
        )
        .expect("resolve by pactl ID");
        assert_eq!(by_id.description, "Yeti Stereo Microphone Analog Stereo");

        // Resolvable by `Description:` display name.
        let by_desc = resolve_pactl_source(&sources, "Built-in Audio Analog Stereo")
            .expect("resolve by description");
        assert_eq!(by_desc.name, "alsa_input.pci-0000_00_1f.3.analog-stereo");

        // Monitor source and unknown IDs are rejected with DeviceNotFound.
        assert!(matches!(
            resolve_pactl_source(
                &sources,
                "alsa_output.pci-0000_00_1f.3.analog-stereo.monitor"
            ),
            Err(PlatformError::DeviceNotFound(_))
        ));
        assert!(matches!(
            resolve_pactl_source(&sources, "nonexistent-mic"),
            Err(PlatformError::DeviceNotFound(_))
        ));
    }

    #[test]
    fn pactl_source_maps_to_cpal_alsa_candidates_when_parec_is_absent() {
        let sources = parse_pactl_sources(SAMPLE_PACTL_SOURCES, None);
        let cpal_candidates = vec![
            (
                "hw:CARD=PCH,DEV=0".to_string(),
                "HDA Intel PCH, ALC1220 Analog".to_string(),
            ),
            (
                "hw:CARD=Microphone,DEV=0".to_string(),
                "Yeti Stereo Microphone, USB Audio".to_string(),
            ),
            (
                "plughw:CARD=Microphone,DEV=0".to_string(),
                "Yeti Stereo Microphone, USB Audio".to_string(),
            ),
        ];
        // Prefers `plughw:` over raw `hw:` for the matching ALSA card.
        assert_eq!(
            match_pactl_source_to_cpal(&sources[0], &cpal_candidates),
            Some(2)
        );
        assert_eq!(
            match_pactl_source_to_cpal(&sources[1], &cpal_candidates),
            Some(0)
        );
    }

    #[test]
    fn pactl_source_resolver_rejects_ambiguous_descriptions() {
        let dup = format!(
            "{SAMPLE_PACTL_SOURCES}\n\
Source #45\n\
\tName: alsa_input.usb-Blue_Microphones_Yeti_Stereo_Microphone-01.analog-stereo\n\
\tDescription: Yeti Stereo Microphone Analog Stereo\n\
\tSample Specification: s16le 2ch 48000Hz\n"
        );
        let sources = parse_pactl_sources(&dup, None);
        assert!(matches!(
            resolve_pactl_source(&sources, "Yeti Stereo Microphone Analog Stereo"),
            Err(PlatformError::Backend(_))
        ));
        // Exact unique ID still resolves cleanly despite duplicate descriptions.
        assert!(resolve_pactl_source(
            &sources,
            "alsa_input.usb-Blue_Microphones_Yeti_Stereo_Microphone-01.analog-stereo"
        )
        .is_ok());
    }
}
