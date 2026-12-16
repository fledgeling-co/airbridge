use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{DeviceType, FromSample, SampleFormat, SizedSample, StreamConfig, I24, U24};

use crate::ring::{AudioProducer, StereoResampler};

use super::PlatformError;

/// A host microphone stream. Holding this value keeps the input open.
pub struct MicrophoneCapture {
    _stream: cpal::Stream,
    healthy: Arc<AtomicBool>,
}

impl MicrophoneCapture {
    /// Resolve the configured microphone, or the current system input when no
    /// preference was saved. An unavailable preference never opens another input.
    pub fn validate(preferred: &str) -> Result<(), PlatformError> {
        select_input(Some(preferred)).map(|_| ())
    }

    pub fn start(preferred: Option<&str>, producer: AudioProducer) -> Result<Self, PlatformError> {
        let device = select_input(preferred)?;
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
        Ok(Self {
            _stream: stream,
            healthy,
        })
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }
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
