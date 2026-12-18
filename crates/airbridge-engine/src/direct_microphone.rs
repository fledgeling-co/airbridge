use std::time::Duration;

use airbridge_audio::platform::microphone::MicrophoneCapture;
use airbridge_audio::{AudioConsumer, AudioProducer, AudioRingBuffer};
use tokio::sync::{mpsc, watch};

#[derive(Clone, Default, PartialEq)]
pub struct MicrophoneSettings {
    pub preferred: Option<String>,
    pub enabled: bool,
}

pub async fn monitor_microphone(
    settings: watch::Receiver<MicrophoneSettings>,
    playing: watch::Receiver<bool>,
    updates: mpsc::Sender<Option<AudioConsumer>>,
) {
    monitor_input(
        settings,
        playing,
        updates,
        |preferred, producer| {
            MicrophoneCapture::start(preferred, producer).map_err(|error| error.to_string())
        },
        MicrophoneCapture::is_healthy,
    )
    .await;
}

async fn monitor_input<T: Send + 'static>(
    mut settings: watch::Receiver<MicrophoneSettings>,
    mut playing: watch::Receiver<bool>,
    updates: mpsc::Sender<Option<AudioConsumer>>,
    open: impl Fn(Option<&str>, AudioProducer) -> Result<T, String> + Send + Copy + 'static,
    is_healthy: fn(&T) -> bool,
) {
    let mut capture = None;
    let mut current = MicrophoneSettings::default();
    let mut last_error = None;
    loop {
        let mut desired = settings.borrow_and_update().clone();
        desired.enabled &= *playing.borrow_and_update();
        let healthy = capture.as_ref().is_some_and(is_healthy);
        if current != desired || (desired.enabled && !healthy) {
            if capture.take().is_some() && updates.send(None).await.is_err() {
                return;
            }
            if current != desired {
                last_error = None;
            }
            current = desired;
            if current.enabled {
                let preferred = current.preferred.clone();
                let (producer, consumer) = AudioRingBuffer::with_duration_ms(40);
                let opened =
                    tokio::task::spawn_blocking(move || open(preferred.as_deref(), producer))
                        .await
                        .map_err(|error| error.to_string())
                        .and_then(|result| result);
                let (Ok(config_changed), Ok(playback_changed)) =
                    (settings.has_changed(), playing.has_changed())
                else {
                    return;
                };
                if config_changed || playback_changed {
                    continue;
                }
                match opened {
                    Ok(stream) => {
                        if updates.send(Some(consumer)).await.is_err() {
                            return;
                        }
                        capture = Some(stream);
                        last_error = None;
                    }
                    Err(error) if last_error.as_ref() != Some(&error) => {
                        tracing::warn!(%error, "USB playback will continue without a desktop microphone");
                        last_error = Some(error);
                    }
                    Err(_) => {}
                }
            }
        }

        tokio::select! {
            result = settings.changed() => if result.is_err() { return; },
            result = playing.changed() => if result.is_err() { return; },
            _ = tokio::time::sleep(Duration::from_secs(3)), if current.enabled => {}
            _ = updates.closed() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use airbridge_audio::{SidetoneAndDuckProcessor, FRAME_SAMPLES, SAMPLE_RATE};

    use super::*;

    #[tokio::test]
    async fn sidetone_captures_only_during_enabled_playback() {
        struct Fixture;
        static OPENS: AtomicUsize = AtomicUsize::new(0);
        static CLOSES: AtomicUsize = AtomicUsize::new(0);
        impl Drop for Fixture {
            fn drop(&mut self) {
                CLOSES.fetch_add(1, Ordering::Relaxed);
            }
        }
        let (settings, config) = watch::channel(MicrophoneSettings {
            preferred: Some("Desk mic".into()),
            enabled: false,
        });
        let (playing, active) = watch::channel(true);
        let (updates, mut receiver) = mpsc::channel(2);
        let worker = tokio::spawn(monitor_input(
            config,
            active,
            updates,
            |preferred, mut producer| {
                assert_eq!(preferred, Some("Desk mic"));
                OPENS.fetch_add(1, Ordering::Relaxed);
                producer.push_i16(&[10_000; FRAME_SAMPLES]);
                Ok(Fixture)
            },
            |_| true,
        ));
        tokio::task::yield_now().await;
        assert_eq!(OPENS.load(Ordering::Relaxed), 0);
        settings.send_modify(|state| state.enabled = true);
        let mut mic = next_update(&mut receiver).await.expect("attached mic");
        let mut input = [0; FRAME_SAMPLES];
        assert!(mic.pop_exact(&mut input));
        let mut audio = [0; FRAME_SAMPLES];
        let mut mixer = SidetoneAndDuckProcessor::new(SAMPLE_RATE);
        mixer.control().set_sidetone_enabled(true);
        mixer.process_i16_in_place_with_mic(&mut audio, Some(&input));
        assert!(audio.iter().any(|sample| *sample > 0));

        playing.send_replace(false);
        assert!(next_update(&mut receiver).await.is_none());
        assert_eq!(CLOSES.load(Ordering::Relaxed), 1);
        playing.send_replace(true);
        assert!(next_update(&mut receiver).await.is_some());
        assert_eq!(OPENS.load(Ordering::Relaxed), 2);
        settings.send_modify(|state| state.enabled = false);
        assert!(next_update(&mut receiver).await.is_none());
        assert_eq!(CLOSES.load(Ordering::Relaxed), 2);
        drop(settings);
        worker.await.expect("microphone task stopped");
    }

    async fn next_update(
        receiver: &mut mpsc::Receiver<Option<AudioConsumer>>,
    ) -> Option<AudioConsumer> {
        tokio::time::timeout(Duration::from_secs(3), receiver.recv())
            .await
            .expect("microphone update")
            .expect("microphone worker")
    }
}
