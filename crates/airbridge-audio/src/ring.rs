//! Lock-free single-producer single-consumer (SPSC) PCM ring buffer built on `rtrb`,
//! plus real-time-safe stereo resampling and RMS energy measurement.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

use rtrb::{Consumer, Producer, RingBuffer};

/// Canonical pipeline sample rate (48 kHz).
pub const SAMPLE_RATE: u32 = 48_000;
/// Canonical channel count (stereo interleaved L, R).
pub const CHANNELS: usize = 2;
/// Nominal pacing frame duration in milliseconds.
pub const FRAME_DURATION_MS: f64 = 10.0;
/// Stereo frames per 10 ms tick at 48 kHz.
pub const FRAME_SAMPLES_PER_CHANNEL: usize = 480;
/// Interleaved `i16` samples per 10 ms stereo frame (`480 * 2 = 960`).
pub const FRAME_SAMPLES: usize = FRAME_SAMPLES_PER_CHANNEL * CHANNELS;
/// Byte length of one 10 ms stereo `i16` PCM frame (`960 * 2 = 1920`).
pub const FRAME_BYTES: usize = FRAME_SAMPLES * std::mem::size_of::<i16>();
/// Default ring buffer capacity in milliseconds (`200 ms` = 20 frames).
pub const DEFAULT_RING_CAPACITY_MS: usize = 200;

/// Atomic lock-free counters shared across producer, consumer, and telemetry readers.
#[derive(Debug, Default)]
pub struct AudioMetrics {
    pushed_samples: AtomicU64,
    popped_samples: AtomicU64,
    overrun_samples: AtomicU64,
    underrun_frames: AtomicU64,
    flushed_samples: AtomicU64,
    last_rms_bits: AtomicU32,
}

/// Snapshot of [`AudioMetrics`] for reporting/diagnostics.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioMetricsSnapshot {
    pub pushed_samples: u64,
    pub popped_samples: u64,
    pub overrun_samples: u64,
    pub underrun_frames: u64,
    pub flushed_samples: u64,
    pub last_rms: f32,
    pub last_rms_dbfs: f32,
}

impl AudioMetrics {
    /// Creates zeroed metrics.
    pub fn new() -> Self {
        Self::default()
    }

    /// Captures a relaxed point-in-time snapshot.
    pub fn snapshot(&self) -> AudioMetricsSnapshot {
        let rms = f32::from_bits(self.last_rms_bits.load(Ordering::Relaxed));
        AudioMetricsSnapshot {
            pushed_samples: self.pushed_samples.load(Ordering::Relaxed),
            popped_samples: self.popped_samples.load(Ordering::Relaxed),
            overrun_samples: self.overrun_samples.load(Ordering::Relaxed),
            underrun_frames: self.underrun_frames.load(Ordering::Relaxed),
            flushed_samples: self.flushed_samples.load(Ordering::Relaxed),
            last_rms: rms,
            last_rms_dbfs: rms_to_dbfs(rms),
        }
    }

    pub(crate) fn add_pushed(&self, count: usize) {
        self.pushed_samples
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    pub(crate) fn add_popped(&self, count: usize) {
        self.popped_samples
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    pub(crate) fn add_overrun(&self, count: usize) {
        self.overrun_samples
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    pub(crate) fn inc_underrun(&self) {
        self.underrun_frames.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn add_flushed(&self, count: usize) {
        self.flushed_samples
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    pub(crate) fn set_last_rms(&self, rms: f32) {
        self.last_rms_bits.store(rms.to_bits(), Ordering::Relaxed);
    }
}

/// Factory for creating a paired lock-free [`AudioProducer`] and [`AudioConsumer`].
pub struct AudioRingBuffer;

impl AudioRingBuffer {
    /// Creates a new SPSC ring buffer holding at least `capacity_samples` interleaved `i16` values.
    /// The capacity is rounded up to at least one full stereo frame (`FRAME_SAMPLES`) and aligned
    /// to stereo pairs so L/R channel alignment is never split.
    #[allow(clippy::new_ret_no_self)]
    pub fn new(capacity_samples: usize) -> (AudioProducer, AudioConsumer) {
        let aligned = capacity_samples.max(FRAME_SAMPLES);
        let aligned = if aligned.is_multiple_of(CHANNELS) {
            aligned
        } else {
            aligned + 1
        };
        let (producer, consumer) = RingBuffer::<i16>::new(aligned);
        let metrics = Arc::new(AudioMetrics::new());
        (
            AudioProducer {
                producer,
                capacity: aligned,
                metrics: Arc::clone(&metrics),
            },
            AudioConsumer {
                consumer,
                capacity: aligned,
                metrics,
            },
        )
    }

    /// Creates a new SPSC ring buffer sized for `duration_ms` of 48 kHz stereo PCM.
    pub fn with_duration_ms(duration_ms: usize) -> (AudioProducer, AudioConsumer) {
        let frames_per_ms = (SAMPLE_RATE as usize) / 1000;
        let samples = duration_ms.max(10) * frames_per_ms * CHANNELS;
        Self::new(samples)
    }
}

/// Lock-free producer side pushed by OS audio capture callbacks.
pub struct AudioProducer {
    producer: Producer<i16>,
    capacity: usize,
    metrics: Arc<AudioMetrics>,
}

impl AudioProducer {
    /// Pushes interleaved stereo `i16` samples without blocking.
    ///
    /// Samples are written in stereo pairs so L/R alignment is preserved even on partial overflow.
    /// Returns the number of `i16` samples written; any remainder is recorded as overrun.
    pub fn push_i16(&mut self, samples: &[i16]) -> usize {
        let aligned_in = samples.len() - (samples.len() % CHANNELS);
        if aligned_in == 0 {
            return 0;
        }
        let free = self.producer.slots();
        let to_write = aligned_in.min(free - (free % CHANNELS));
        if to_write > 0 {
            if let Ok(mut chunk) = self.producer.write_chunk(to_write) {
                let (first, second) = chunk.as_mut_slices();
                let n1 = first.len();
                first.copy_from_slice(&samples[..n1]);
                if !second.is_empty() {
                    second.copy_from_slice(&samples[n1..to_write]);
                }
                chunk.commit_all();
                self.metrics.add_pushed(to_write);
            }
        }
        let dropped = aligned_in.saturating_sub(to_write);
        if dropped > 0 {
            self.metrics.add_overrun(dropped);
        }
        to_write
    }

    /// Converts normalized `[-1.0, 1.0]` interleaved stereo `f32` samples to `i16` and pushes
    /// them lock-free into the ring buffer.
    pub fn push_f32(&mut self, samples: &[f32]) -> usize {
        let aligned_in = samples.len() - (samples.len() % CHANNELS);
        if aligned_in == 0 {
            return 0;
        }
        let free = self.producer.slots();
        let to_write = aligned_in.min(free - (free % CHANNELS));
        if to_write > 0 {
            if let Ok(mut chunk) = self.producer.write_chunk(to_write) {
                let (first, second) = chunk.as_mut_slices();
                let n1 = first.len();
                for (dst, &src) in first.iter_mut().zip(&samples[..n1]) {
                    *dst = f32_to_i16(src);
                }
                for (dst, &src) in second.iter_mut().zip(&samples[n1..to_write]) {
                    *dst = f32_to_i16(src);
                }
                chunk.commit_all();
                self.metrics.add_pushed(to_write);
            }
        }
        let dropped = aligned_in.saturating_sub(to_write);
        if dropped > 0 {
            self.metrics.add_overrun(dropped);
        }
        to_write
    }

    /// Number of free `i16` sample slots currently available.
    pub fn free_samples(&self) -> usize {
        self.producer.slots()
    }

    /// Total capacity in interleaved `i16` samples.
    pub fn capacity_samples(&self) -> usize {
        self.capacity
    }

    /// Approximate number of buffered `i16` samples currently queued.
    pub fn buffered_samples(&self) -> usize {
        self.capacity.saturating_sub(self.producer.slots())
    }

    /// Approximate buffered duration in milliseconds.
    pub fn buffered_ms(&self) -> f64 {
        samples_to_ms(self.buffered_samples())
    }

    /// Returns `true` if the paired [`AudioConsumer`] has been dropped.
    pub fn is_abandoned(&self) -> bool {
        self.producer.is_abandoned()
    }

    /// Shared atomic metrics handle.
    pub fn metrics(&self) -> &Arc<AudioMetrics> {
        &self.metrics
    }
}

/// Lock-free consumer side read by the real-time frame pacer.
pub struct AudioConsumer {
    consumer: Consumer<i16>,
    capacity: usize,
    metrics: Arc<AudioMetrics>,
}

impl AudioConsumer {
    /// Pops exactly `dst.len()` samples if available; returns `false` without consuming
    /// anything if fewer than `dst.len()` samples are queued.
    pub fn pop_exact(&mut self, dst: &mut [i16]) -> bool {
        let needed = dst.len();
        if needed == 0 {
            return true;
        }
        if self.consumer.slots() < needed {
            return false;
        }
        if let Ok(chunk) = self.consumer.read_chunk(needed) {
            let (first, second) = chunk.as_slices();
            let n1 = first.len();
            dst[..n1].copy_from_slice(first);
            if !second.is_empty() {
                dst[n1..needed].copy_from_slice(second);
            }
            chunk.commit_all();
            self.metrics.add_popped(needed);
            true
        } else {
            false
        }
    }

    /// Pops up to `dst.len()` samples (aligned to stereo pairs) and returns the sample count read.
    pub fn pop_up_to(&mut self, dst: &mut [i16]) -> usize {
        let avail = self.consumer.slots();
        let max_aligned = dst.len() - (dst.len() % CHANNELS);
        let to_read = max_aligned.min(avail - (avail % CHANNELS));
        if to_read == 0 {
            return 0;
        }
        if let Ok(chunk) = self.consumer.read_chunk(to_read) {
            let (first, second) = chunk.as_slices();
            let n1 = first.len();
            dst[..n1].copy_from_slice(first);
            if !second.is_empty() {
                dst[n1..to_read].copy_from_slice(second);
            }
            chunk.commit_all();
            self.metrics.add_popped(to_read);
            to_read
        } else {
            0
        }
    }

    /// Discards up to `max_samples` queued samples (aligned to stereo pairs) in O(1) with
    /// zero heap allocation and zero copies. Returns the number of samples discarded.
    pub fn discard(&mut self, max_samples: usize) -> usize {
        let avail = self.consumer.slots();
        let max_aligned = max_samples - (max_samples % CHANNELS);
        let to_discard = max_aligned.min(avail - (avail % CHANNELS));
        if to_discard == 0 {
            return 0;
        }
        if let Ok(chunk) = self.consumer.read_chunk(to_discard) {
            let n = chunk.len();
            chunk.commit_all();
            self.metrics.add_flushed(n);
            n
        } else {
            0
        }
    }

    /// Drains all currently queued samples without blocking. Used on `AVDTP SUSPEND` / wake flush.
    pub fn clear(&mut self) -> usize {
        let avail = self.consumer.slots();
        if avail == 0 {
            return 0;
        }
        if let Ok(chunk) = self.consumer.read_chunk(avail) {
            let n = chunk.len();
            chunk.commit_all();
            self.metrics.add_flushed(n);
            n
        } else {
            0
        }
    }

    /// Number of interleaved `i16` samples currently available to read.
    pub fn available_samples(&self) -> usize {
        self.consumer.slots()
    }

    /// Number of complete 10 ms frames currently available.
    pub fn available_frames(&self) -> usize {
        self.consumer.slots() / FRAME_SAMPLES
    }

    /// Total ring capacity in interleaved `i16` samples.
    pub fn capacity_samples(&self) -> usize {
        self.capacity
    }

    /// Buffered duration in milliseconds.
    pub fn buffered_ms(&self) -> f64 {
        samples_to_ms(self.consumer.slots())
    }

    /// Returns `true` if the paired [`AudioProducer`] has been dropped.
    pub fn is_abandoned(&self) -> bool {
        self.consumer.is_abandoned()
    }

    /// Shared atomic metrics handle.
    pub fn metrics(&self) -> &Arc<AudioMetrics> {
        &self.metrics
    }
}

/// Converts interleaved stereo sample count at 48 kHz to milliseconds.
#[inline]
pub fn samples_to_ms(interleaved_samples: usize) -> f64 {
    let stereo_frames = interleaved_samples as f64 / CHANNELS as f64;
    (stereo_frames * 1000.0) / SAMPLE_RATE as f64
}

/// Converts a normalized `f32` audio sample (`[-1.0, 1.0]`) to `i16` with clamping.
#[inline]
pub fn f32_to_i16(sample: f32) -> i16 {
    if !sample.is_finite() {
        return 0;
    }
    let clamped = sample.clamp(-1.0, 1.0);
    if clamped >= 1.0 {
        i16::MAX
    } else if clamped <= -1.0 {
        i16::MIN
    } else {
        (clamped * 32768.0)
            .round()
            .clamp(i16::MIN as f32, i16::MAX as f32) as i16
    }
}

/// Computes normalized RMS energy (`0.0..=1.0`) of an `i16` PCM slice.
pub fn compute_rms_i16(samples: &[i16]) -> f32 {
    if samples.is_empty() {
        return 0.0;
    }
    let sum_sq: f64 = samples
        .iter()
        .map(|&s| {
            let v = s as f64 / 32768.0;
            v * v
        })
        .sum();
    (sum_sq / samples.len() as f64).sqrt() as f32
}

/// Converts linear normalized RMS (`0.0..=1.0`) to decibels relative to full scale (dBFS).
pub fn rms_to_dbfs(rms: f32) -> f32 {
    if rms <= 1e-6 {
        -120.0
    } else {
        20.0 * rms.log10()
    }
}

/// Streaming linear resampler & channel adapter converting arbitrary OS capture formats
/// (`src_rate`, `src_channels`) into canonical 48 kHz stereo `i16` PCM.
#[derive(Debug, Clone)]
pub struct StereoResampler {
    src_rate: u32,
    dst_rate: u32,
    src_channels: usize,
    phase: f64,
    prev_frame: [f32; 2],
    has_prev: bool,
}

impl StereoResampler {
    /// Creates a resampler targeting `SAMPLE_RATE` (48 kHz) stereo output.
    pub fn new(src_rate: u32, src_channels: usize) -> Self {
        Self::with_target_rate(src_rate, src_channels, SAMPLE_RATE)
    }

    /// Creates a resampler targeting an explicit output sample rate.
    pub fn with_target_rate(src_rate: u32, src_channels: usize, dst_rate: u32) -> Self {
        Self {
            src_rate: src_rate.max(1),
            dst_rate: dst_rate.max(1),
            src_channels: src_channels.max(1),
            phase: 0.0,
            prev_frame: [0.0, 0.0],
            has_prev: false,
        }
    }

    /// Resets internal interpolation state.
    pub fn reset(&mut self) {
        self.phase = 0.0;
        self.prev_frame = [0.0, 0.0];
        self.has_prev = false;
    }

    /// Converts interleaved `f32` input samples (`src_channels` per frame) into 48 kHz stereo `i16`
    /// samples appended to `out`.
    pub fn process_f32(&mut self, input: &[f32], out: &mut Vec<i16>) {
        let ch = self.src_channels;
        self.process_frames(input.len() / ch, out, |f| {
            extract_stereo_f32(&input[f * ch..(f + 1) * ch])
        });
    }

    /// Converts interleaved `i16` input samples into 48 kHz stereo `i16` samples appended to `out`
    /// without intermediate heap allocations.
    pub fn process_i16(&mut self, input: &[i16], out: &mut Vec<i16>) {
        if self.src_rate == self.dst_rate && self.src_channels == CHANNELS {
            let aligned = input.len() - (input.len() % CHANNELS);
            if aligned > 0 {
                self.prev_frame = [
                    input[aligned - 2] as f32 / 32768.0,
                    input[aligned - 1] as f32 / 32768.0,
                ];
                self.has_prev = true;
            }
            out.extend_from_slice(&input[..aligned]);
            return;
        }
        let ch = self.src_channels;
        self.process_frames(input.len() / ch, out, |f| {
            extract_stereo_i16(&input[f * ch..(f + 1) * ch])
        });
    }

    /// Zero-allocation real-time path: resamples interleaved `f32` samples directly into
    /// `producer` using a fixed stack chunk buffer (never allocates on the audio callback thread).
    pub fn process_f32_to_producer(&mut self, input: &[f32], producer: &mut AudioProducer) {
        let ch = self.src_channels;
        self.process_frames_to_producer(input.len() / ch, producer, |f| {
            extract_stereo_f32(&input[f * ch..(f + 1) * ch])
        });
    }

    /// Zero-allocation real-time path: resamples interleaved `i16` samples directly into
    /// `producer` using a fixed stack chunk buffer (never allocates on the audio callback thread).
    pub fn process_i16_to_producer(&mut self, input: &[i16], producer: &mut AudioProducer) {
        if self.src_rate == self.dst_rate && self.src_channels == CHANNELS {
            let aligned = input.len() - (input.len() % CHANNELS);
            if aligned > 0 {
                self.prev_frame = [
                    input[aligned - 2] as f32 / 32768.0,
                    input[aligned - 1] as f32 / 32768.0,
                ];
                self.has_prev = true;
                let _ = producer.push_i16(&input[..aligned]);
            }
            return;
        }
        let ch = self.src_channels;
        self.process_frames_to_producer(input.len() / ch, producer, |f| {
            extract_stereo_i16(&input[f * ch..(f + 1) * ch])
        });
    }

    /// Zero-allocation real-time path: resamples interleaved `u16` samples directly into
    /// `producer` using a fixed stack chunk buffer (never allocates on the audio callback thread).
    pub fn process_u16_to_producer(&mut self, input: &[u16], producer: &mut AudioProducer) {
        let ch = self.src_channels;
        self.process_frames_to_producer(input.len() / ch, producer, |f| {
            let frame = &input[f * ch..(f + 1) * ch];
            match frame.len() {
                0 => (0.0, 0.0),
                1 => {
                    let s = (frame[0] as f32 - 32768.0) / 32768.0;
                    (s, s)
                }
                _ => (
                    (frame[0] as f32 - 32768.0) / 32768.0,
                    (frame[1] as f32 - 32768.0) / 32768.0,
                ),
            }
        });
    }

    /// Zero-allocation real-time path accepting a per-frame stereo extractor closure and streaming
    /// resampled 48 kHz stereo `i16` PCM into `producer` via a fixed 512-sample stack chunk.
    pub fn process_frames_to_producer<F>(
        &mut self,
        frames: usize,
        producer: &mut AudioProducer,
        extract: F,
    ) where
        F: Fn(usize) -> (f32, f32),
    {
        if frames == 0 {
            return;
        }

        const CHUNK_SAMPLES: usize = 512;
        let mut chunk = [0i16; CHUNK_SAMPLES];
        let mut len = 0usize;

        let mut emit = |l: f32, r: f32| {
            chunk[len] = f32_to_i16(l);
            chunk[len + 1] = f32_to_i16(r);
            len += 2;
            if len == CHUNK_SAMPLES {
                let _ = producer.push_i16(&chunk);
                len = 0;
            }
        };

        if self.src_rate == self.dst_rate {
            for f in 0..frames {
                let (l, r) = extract(f);
                emit(l, r);
            }
            if len > 0 {
                let _ = producer.push_i16(&chunk[..len]);
            }
            let last = extract(frames - 1);
            self.prev_frame = [last.0, last.1];
            self.has_prev = true;
            return;
        }

        let step = self.src_rate as f64 / self.dst_rate as f64;
        if !self.has_prev {
            let first = extract(0);
            self.prev_frame = [first.0, first.1];
            self.has_prev = true;
        }

        let total = frames as f64;
        while self.phase < total {
            let idx = self.phase.floor() as isize;
            let frac = (self.phase - idx as f64) as f32;
            let a = if idx <= 0 {
                self.prev_frame
            } else {
                let (l, r) = extract((idx - 1) as usize);
                [l, r]
            };
            let b_idx = (idx.max(0) as usize).min(frames - 1);
            let (bl, br) = extract(b_idx);

            let l = a[0] + (bl - a[0]) * frac;
            let r = a[1] + (br - a[1]) * frac;
            emit(l, r);
            self.phase += step;
        }

        if len > 0 {
            let _ = producer.push_i16(&chunk[..len]);
        }
        self.phase -= total;
        let last = extract(frames - 1);
        self.prev_frame = [last.0, last.1];
    }

    fn process_frames<F>(&mut self, frames: usize, out: &mut Vec<i16>, extract: F)
    where
        F: Fn(usize) -> (f32, f32),
    {
        if frames == 0 {
            return;
        }

        // Fast path: already at target rate.
        if self.src_rate == self.dst_rate {
            out.reserve(frames * CHANNELS);
            for f in 0..frames {
                let (l, r) = extract(f);
                out.push(f32_to_i16(l));
                out.push(f32_to_i16(r));
            }
            let last = extract(frames - 1);
            self.prev_frame = [last.0, last.1];
            self.has_prev = true;
            return;
        }

        let step = self.src_rate as f64 / self.dst_rate as f64;
        let est_out = ((frames as f64 / step).ceil() as usize + 2) * CHANNELS;
        out.reserve(est_out);

        // Linear interpolation across [prev_frame (idx -1), frame 0, ..., frame frames-1].
        if !self.has_prev {
            let first = extract(0);
            self.prev_frame = [first.0, first.1];
            self.has_prev = true;
        }

        let total = frames as f64;
        while self.phase < total {
            let idx = self.phase.floor() as isize;
            let frac = (self.phase - idx as f64) as f32;
            let a = if idx <= 0 {
                self.prev_frame
            } else {
                let (l, r) = extract((idx - 1) as usize);
                [l, r]
            };
            let b_idx = (idx.max(0) as usize).min(frames - 1);
            let (bl, br) = extract(b_idx);

            let l = a[0] + (bl - a[0]) * frac;
            let r = a[1] + (br - a[1]) * frac;
            out.push(f32_to_i16(l));
            out.push(f32_to_i16(r));
            self.phase += step;
        }

        self.phase -= total;
        let last = extract(frames - 1);
        self.prev_frame = [last.0, last.1];
    }
}

#[inline]
fn extract_stereo_f32(frame: &[f32]) -> (f32, f32) {
    match frame.len() {
        0 => (0.0, 0.0),
        1 => (frame[0], frame[0]),
        _ => (frame[0], frame[1]),
    }
}

#[inline]
fn extract_stereo_i16(frame: &[i16]) -> (f32, f32) {
    match frame.len() {
        0 => (0.0, 0.0),
        1 => {
            let s = frame[0] as f32 / 32768.0;
            (s, s)
        }
        _ => (frame[0] as f32 / 32768.0, frame[1] as f32 / 32768.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_push_pop_preserves_order_and_metrics() {
        let (mut tx, mut rx) = AudioRingBuffer::with_duration_ms(50);
        let frame: Vec<i16> = (0..FRAME_SAMPLES as i16).collect();
        assert_eq!(tx.push_i16(&frame), FRAME_SAMPLES);
        assert_eq!(rx.available_frames(), 1);
        assert!((rx.buffered_ms() - 10.0).abs() < 1e-6);

        let mut out = vec![0i16; FRAME_SAMPLES];
        assert!(rx.pop_exact(&mut out));
        assert_eq!(out, frame);
        assert_eq!(rx.available_samples(), 0);

        let snap = rx.metrics().snapshot();
        assert_eq!(snap.pushed_samples, FRAME_SAMPLES as u64);
        assert_eq!(snap.popped_samples, FRAME_SAMPLES as u64);
        assert_eq!(snap.overrun_samples, 0);
    }

    #[test]
    fn ring_overflow_preserves_stereo_alignment() {
        let (mut tx, rx) = AudioRingBuffer::new(FRAME_SAMPLES);
        let big = vec![123i16; FRAME_SAMPLES * 2];
        let written = tx.push_i16(&big);
        assert_eq!(written, FRAME_SAMPLES);
        assert_eq!(
            tx.metrics().snapshot().overrun_samples,
            FRAME_SAMPLES as u64
        );
        assert_eq!(rx.available_samples() % CHANNELS, 0);
    }

    #[test]
    fn ring_clear_flushes_everything() {
        let (mut tx, mut rx) = AudioRingBuffer::with_duration_ms(100);
        tx.push_f32(&vec![0.5f32; FRAME_SAMPLES * 3]);
        assert_eq!(rx.available_frames(), 3);
        let flushed = rx.clear();
        assert_eq!(flushed, FRAME_SAMPLES * 3);
        assert_eq!(rx.available_samples(), 0);
        assert_eq!(
            rx.metrics().snapshot().flushed_samples,
            (FRAME_SAMPLES * 3) as u64
        );
    }

    #[test]
    fn resampler_44100_mono_to_48000_stereo() {
        let mut r = StereoResampler::new(44_100, 1);
        let input = vec![0.25f32; 441];
        let mut out = Vec::new();
        r.process_f32(&input, &mut out);
        // 10 ms at 44.1 kHz -> ~480 stereo frames = 960 samples.
        assert!((out.len() as isize - FRAME_SAMPLES as isize).abs() <= 4);
        assert_eq!(out.len() % 2, 0);
        // Constant 0.25 -> ~8192 on both L and R.
        for pair in out.as_chunks::<2>().0 {
            assert_eq!(pair[0], pair[1]);
            assert!((pair[0] - 8192).abs() <= 2);
        }
    }

    #[test]
    fn resampler_i16_matches_f32_across_rates_and_channels() {
        // 44.1 kHz mono i16 -> 48 kHz stereo i16.
        let mut r_i16 = StereoResampler::new(44_100, 1);
        let mut r_f32 = StereoResampler::new(44_100, 1);
        let input_i16: Vec<i16> = (0..441)
            .map(|i| ((i as i16).wrapping_mul(37)) % 16_000)
            .collect();
        let input_f32: Vec<f32> = input_i16.iter().map(|&s| s as f32 / 32768.0).collect();

        let mut out_i16 = Vec::new();
        let mut out_f32 = Vec::new();
        r_i16.process_i16(&input_i16, &mut out_i16);
        r_f32.process_f32(&input_f32, &mut out_f32);
        assert_eq!(out_i16, out_f32);

        // 48 kHz mono i16 -> 48 kHz stereo i16.
        let mut mono48 = StereoResampler::new(SAMPLE_RATE, 1);
        let mut mono_out = Vec::new();
        mono48.process_i16(&[1_000, -2_000, i16::MIN, i16::MAX], &mut mono_out);
        assert_eq!(
            mono_out,
            vec![
                1_000,
                1_000,
                -2_000,
                -2_000,
                i16::MIN,
                i16::MIN,
                i16::MAX,
                i16::MAX
            ]
        );

        // 48 kHz stereo i16 fast path drops trailing odd sample.
        let mut stereo48 = StereoResampler::new(SAMPLE_RATE, CHANNELS);
        let mut stereo_out = Vec::new();
        stereo48.process_i16(&[10, 20, 30, 40, 50], &mut stereo_out);
        assert_eq!(stereo_out, vec![10, 20, 30, 40]);
    }

    #[test]
    fn rms_and_dbfs_math() {
        assert_eq!(compute_rms_i16(&[0; 100]), 0.0);
        assert_eq!(rms_to_dbfs(0.0), -120.0);
        let half_scale = vec![16384i16; 480];
        let rms = compute_rms_i16(&half_scale);
        assert!((rms - 0.5).abs() < 1e-4);
        assert!((rms_to_dbfs(rms) - (-6.0206)).abs() < 0.05);
    }

    #[test]
    fn consumer_discard_preserves_alignment_and_zero_alloc_resampler_matches_vec() {
        let (mut tx, mut rx) = AudioRingBuffer::new(16_384);
        let data: Vec<i16> = (0..200).collect();
        tx.push_i16(&data);
        // Odd discard count rounds down to stereo pair alignment.
        assert_eq!(rx.discard(101), 100);
        assert_eq!(rx.metrics().snapshot().flushed_samples, 100);
        let mut rest = vec![0i16; 100];
        assert!(rx.pop_exact(&mut rest));
        assert_eq!(rest, (100..200).collect::<Vec<i16>>());

        // Large 6-channel >4096-sample callback block resampled via stack chunks matches Vec path.
        let mut r_vec = StereoResampler::new(44_100, 6);
        let mut r_rt = StereoResampler::new(44_100, 6);
        let block: Vec<f32> = (0..(1_024 * 6))
            .map(|i| ((i as f32 * 0.017).sin()) * 0.6)
            .collect();
        let mut expected = Vec::new();
        r_vec.process_f32(&block, &mut expected);
        r_rt.process_f32_to_producer(&block, &mut tx);
        let mut actual = vec![0i16; expected.len()];
        assert!(rx.pop_exact(&mut actual));
        assert_eq!(actual, expected);
    }
}
