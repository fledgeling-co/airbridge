//! Clean-room pure-Rust Bluetooth A2DP SBC (Subband Codec) encoder.
//!
//! Implements the Bluetooth SIG A2DP SBC bitstream specification (syncword `0x9C`,
//! CRC-8 polynomial `0x1D` / init `0x0F`, 4- or 8-subband cosine-modulated PQMF analysis
//! filterbank, Joint Stereo mid/side subband coding, Loudness/SNR bit allocation,
//! and mid-tread symmetric subband quantization) with zero C or GPL dependencies.

#![allow(clippy::needless_range_loop)]

use std::f64::consts::PI;

use super::CodecError;

/// Bluetooth A2DP SBC frame syncword (`0x9C`).
pub const SBC_SYNCWORD: u8 = 0x9C;

/// SBC CRC-8 generator polynomial (`x^8 + x^4 + x^3 + x^2 + 1`).
const SBC_CRC8_POLY: u8 = 0x1D;
/// SBC CRC-8 initial shift register value.
const SBC_CRC8_INIT: u8 = 0x0F;

/// A2DP Table 12.12 loudness offset values for 4 subbands `[freq_idx][subband]`.
const LOUDNESS_OFFSET_4: [[i32; 4]; 4] = [
    [-1, 0, 0, 0], // 16 kHz
    [-2, 0, 0, 1], // 32 kHz
    [-2, 0, 0, 1], // 44.1 kHz
    [-2, 0, 0, 1], // 48 kHz
];

/// A2DP Table 12.13 loudness offset values for 8 subbands `[freq_idx][subband]`.
const LOUDNESS_OFFSET_8: [[i32; 8]; 4] = [
    [-2, 0, 0, 0, 0, 0, 0, 1], // 16 kHz
    [-3, 0, 0, 0, 0, 0, 1, 2], // 32 kHz
    [-4, 0, 0, 0, 0, 0, 1, 2], // 44.1 kHz
    [-4, 0, 0, 0, 0, 0, 1, 2], // 48 kHz
];

/// Supported SBC sampling frequencies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SbcSampleRate {
    Khz16 = 0,
    Khz32 = 1,
    Khz44_1 = 2,
    Khz48 = 3,
}

impl SbcSampleRate {
    pub const fn hz(self) -> u32 {
        match self {
            Self::Khz16 => 16_000,
            Self::Khz32 => 32_000,
            Self::Khz44_1 => 44_100,
            Self::Khz48 => 48_000,
        }
    }

    pub const fn a2dp_bit(self) -> u8 {
        match self {
            Self::Khz16 => 0x80,
            Self::Khz32 => 0x40,
            Self::Khz44_1 => 0x20,
            Self::Khz48 => 0x10,
        }
    }
}

/// Supported SBC block counts per frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SbcBlocks {
    B4 = 0,
    B8 = 1,
    B12 = 2,
    B16 = 3,
}

impl SbcBlocks {
    pub const fn count(self) -> usize {
        match self {
            Self::B4 => 4,
            Self::B8 => 8,
            Self::B12 => 12,
            Self::B16 => 16,
        }
    }

    pub const fn a2dp_bit(self) -> u8 {
        match self {
            Self::B4 => 0x80,
            Self::B8 => 0x40,
            Self::B12 => 0x20,
            Self::B16 => 0x10,
        }
    }
}

/// Supported SBC channel modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SbcChannelMode {
    Mono = 0,
    DualChannel = 1,
    Stereo = 2,
    JointStereo = 3,
}

impl SbcChannelMode {
    pub const fn channels(self) -> usize {
        match self {
            Self::Mono => 1,
            Self::DualChannel | Self::Stereo | Self::JointStereo => 2,
        }
    }

    pub const fn a2dp_bit(self) -> u8 {
        match self {
            Self::Mono => 0x08,
            Self::DualChannel => 0x04,
            Self::Stereo => 0x02,
            Self::JointStereo => 0x01,
        }
    }
}

/// Supported SBC bit-allocation methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SbcAllocationMethod {
    Loudness = 0,
    Snr = 1,
}

impl SbcAllocationMethod {
    pub const fn a2dp_bit(self) -> u8 {
        match self {
            Self::Loudness => 0x01,
            Self::Snr => 0x02,
        }
    }
}

/// Supported SBC subband counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SbcSubbands {
    S4 = 0,
    S8 = 1,
}

impl SbcSubbands {
    pub const fn count(self) -> usize {
        match self {
            Self::S4 => 4,
            Self::S8 => 8,
        }
    }

    pub const fn a2dp_bit(self) -> u8 {
        match self {
            Self::S4 => 0x08,
            Self::S8 => 0x04,
        }
    }
}

/// Configuration parameters for [`SbcEncoder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SbcConfig {
    pub sample_rate: SbcSampleRate,
    pub blocks: SbcBlocks,
    pub channel_mode: SbcChannelMode,
    pub allocation: SbcAllocationMethod,
    pub subbands: SbcSubbands,
    pub bitpool: u8,
}

impl SbcConfig {
    /// Standard high-quality AirPods/A2DP SBC profile:
    /// 48 kHz, Joint Stereo, 8 subbands, 16 blocks, Loudness, bitpool 53 (119 B/frame, 357 kbps).
    pub const fn high_quality_48k() -> Self {
        Self {
            sample_rate: SbcSampleRate::Khz48,
            blocks: SbcBlocks::B16,
            channel_mode: SbcChannelMode::JointStereo,
            allocation: SbcAllocationMethod::Loudness,
            subbands: SbcSubbands::S8,
            bitpool: 53,
        }
    }

    /// Low-bitrate / Eco SBC profile:
    /// 48 kHz, Joint Stereo, 8 subbands, 16 blocks, Loudness, bitpool 27 (67 B/frame, 201 kbps).
    pub const fn eco_48k() -> Self {
        Self {
            sample_rate: SbcSampleRate::Khz48,
            blocks: SbcBlocks::B16,
            channel_mode: SbcChannelMode::JointStereo,
            allocation: SbcAllocationMethod::Loudness,
            subbands: SbcSubbands::S8,
            bitpool: 27,
        }
    }

    /// Validates bitpool bounds per Bluetooth A2DP Section 12.9.
    pub fn validate(&self) -> Result<(), CodecError> {
        let sb = self.subbands.count();
        let max_bp = match self.channel_mode {
            SbcChannelMode::Mono | SbcChannelMode::DualChannel => (16 * sb).min(250),
            SbcChannelMode::Stereo | SbcChannelMode::JointStereo => (32 * sb).min(250),
        };
        if self.bitpool < 2 || (self.bitpool as usize) > max_bp {
            return Err(CodecError::InvalidConfig(format!(
                "SBC bitpool {} out of valid range 2..={max_bp}",
                self.bitpool
            )));
        }
        Ok(())
    }

    /// Number of PCM samples per channel encoded into a single SBC frame (`blocks * subbands`).
    pub const fn samples_per_channel(&self) -> usize {
        self.blocks.count() * self.subbands.count()
    }

    /// Total interleaved `i16` PCM samples expected by [`SbcEncoder::encode_frame`].
    pub const fn pcm_i16_len(&self) -> usize {
        self.samples_per_channel() * self.channel_mode.channels()
    }

    /// Exact encoded frame byte length per Bluetooth A2DP Section 12.9.
    pub const fn frame_length(&self) -> usize {
        let sb = self.subbands.count();
        let ch = self.channel_mode.channels();
        let blk = self.blocks.count();
        let bp = self.bitpool as usize;
        let payload_bits = match self.channel_mode {
            SbcChannelMode::Mono => blk * bp,
            SbcChannelMode::DualChannel => blk * 2 * bp,
            SbcChannelMode::Stereo => blk * bp,
            SbcChannelMode::JointStereo => sb + blk * bp,
        };
        4 + (4 * sb * ch) / 8 + payload_bits.div_ceil(8)
    }

    /// Resulting CBR bitrate in bits per second.
    pub const fn bitrate_bps(&self) -> u32 {
        let frame_bits = (self.frame_length() as u64) * 8;
        let rate = self.sample_rate.hz() as u64;
        let spf = self.samples_per_channel() as u64;
        ((frame_bits * rate) / spf) as u32
    }

    /// Builds the 4-byte A2DP SBC Media Codec Specific Information Element.
    pub const fn a2dp_codec_info(&self) -> [u8; 4] {
        [
            self.sample_rate.a2dp_bit() | self.channel_mode.a2dp_bit(),
            self.blocks.a2dp_bit() | self.subbands.a2dp_bit() | self.allocation.a2dp_bit(),
            2,
            self.bitpool,
        ]
    }
}

/// Clean-room Bluetooth A2DP SBC encoder.
pub struct SbcEncoder {
    config: SbcConfig,
    /// Signed PQMF analysis window coefficients `C[0..10*M]` (length 40 or 80).
    window: [f64; 80],
    /// Cosine analysis matrix `M[sb][i] = cos((sb + 0.5) * (i - M/2) * pi / M)`.
    matrix: [[f64; 16]; 8],
    /// Per-channel PQMF shift registers `X[ch][0..10*M]`.
    x_buf: [[f64; 80]; 2],
    /// Streaming PCM residue for arbitrary chunk sizes (e.g., 480 stereo frames = 10 ms).
    pending_pcm: Vec<i16>,
}

impl SbcEncoder {
    /// Creates a new SBC encoder with the given configuration.
    pub fn new(config: SbcConfig) -> Result<Self, CodecError> {
        config.validate()?;
        let m = config.subbands.count();
        let window = build_pqmf_analysis_window(m);
        let matrix = build_analysis_matrix(m);
        Ok(Self {
            config,
            window,
            matrix,
            x_buf: [[0.0; 80]; 2],
            pending_pcm: Vec::with_capacity(config.pcm_i16_len() * 2),
        })
    }

    /// Returns the active [`SbcConfig`].
    pub const fn config(&self) -> SbcConfig {
        self.config
    }

    /// Dynamically updates the target bitpool (e.g. switching between 53 and 27)
    /// without resetting the polyphase filterbank state.
    pub fn set_bitpool(&mut self, bitpool: u8) -> Result<(), CodecError> {
        let mut next = self.config;
        next.bitpool = bitpool;
        next.validate()?;
        self.config = next;
        Ok(())
    }

    /// Resets filterbank delay lines and any buffered streaming PCM samples.
    pub fn reset(&mut self) {
        self.x_buf = [[0.0; 80]; 2];
        self.pending_pcm.clear();
    }

    /// Feeds an arbitrary number of interleaved PCM samples (e.g., 960 samples for a 10 ms
    /// stereo tick at 48 kHz) and emits every complete SBC frame produced.
    pub fn encode_pcm(&mut self, pcm: &[i16]) -> Vec<Vec<u8>> {
        self.pending_pcm.extend_from_slice(pcm);
        let frame_samples = self.config.pcm_i16_len();
        let mut frames = Vec::with_capacity(self.pending_pcm.len() / frame_samples);
        let mut offset = 0;
        while offset + frame_samples <= self.pending_pcm.len() {
            // Copy slice out to avoid aliasing `&mut self`.
            let mut chunk = [0i16; 16 * 8 * 2];
            chunk[..frame_samples]
                .copy_from_slice(&self.pending_pcm[offset..offset + frame_samples]);
            if let Ok(encoded) = self.encode_frame(&chunk[..frame_samples]) {
                frames.push(encoded);
            }
            offset += frame_samples;
        }
        if offset > 0 {
            self.pending_pcm.drain(..offset);
        }
        frames
    }

    /// Encodes exactly one SBC frame (`config.pcm_i16_len()` interleaved `i16` samples).
    pub fn encode_frame(&mut self, pcm: &[i16]) -> Result<Vec<u8>, CodecError> {
        let expected = self.config.pcm_i16_len();
        if pcm.len() != expected {
            return Err(CodecError::InvalidFrameLength {
                expected,
                actual: pcm.len(),
            });
        }

        let nrof_channels = self.config.channel_mode.channels();
        let nrof_subbands = self.config.subbands.count();
        let nrof_blocks = self.config.blocks.count();
        let is_joint = self.config.channel_mode == SbcChannelMode::JointStereo;

        // 1. Polyphase analysis filterbank: PCM -> sb_samples[blk][ch][sb].
        let mut sb_samples = [[[0.0f64; 8]; 2]; 16];
        for blk in 0..nrof_blocks {
            for ch in 0..nrof_channels {
                let mut block_in = [0.0f64; 8];
                for s in 0..nrof_subbands {
                    let frame_idx = blk * nrof_subbands + s;
                    block_in[s] = pcm[frame_idx * nrof_channels + ch] as f64;
                }
                self.analyze_block(
                    ch,
                    &block_in[..nrof_subbands],
                    &mut sb_samples[blk][ch][..nrof_subbands],
                );
            }
        }

        // 2. Compute scale factors and decide Joint Stereo per subband.
        let mut scale_factors = [[0u8; 8]; 2];
        for ch in 0..nrof_channels {
            for sb in 0..nrof_subbands {
                let max_abs = (0..nrof_blocks)
                    .map(|blk| sb_samples[blk][ch][sb].abs())
                    .fold(0.0f64, f64::max);
                scale_factors[ch][sb] = compute_scale_factor(max_abs);
            }
        }

        let mut join = [false; 8];
        if is_joint {
            // Highest subband (nrof_subbands - 1) is never joined; its header bit is RFA=0.
            for sb in 0..(nrof_subbands - 1) {
                let mut mid = [0.0f64; 16];
                let mut side = [0.0f64; 16];
                let mut max_m = 0.0f64;
                let mut max_s = 0.0f64;
                for blk in 0..nrof_blocks {
                    let l = sb_samples[blk][0][sb];
                    let r = sb_samples[blk][1][sb];
                    let m_val = 0.5 * (l + r);
                    let s_val = 0.5 * (l - r);
                    mid[blk] = m_val;
                    side[blk] = s_val;
                    max_m = max_m.max(m_val.abs());
                    max_s = max_s.max(s_val.abs());
                }
                let sf_m = compute_scale_factor(max_m);
                let sf_s = compute_scale_factor(max_s);
                if (sf_m + sf_s) < (scale_factors[0][sb] + scale_factors[1][sb]) {
                    join[sb] = true;
                    scale_factors[0][sb] = sf_m;
                    scale_factors[1][sb] = sf_s;
                    for blk in 0..nrof_blocks {
                        sb_samples[blk][0][sb] = mid[blk];
                        sb_samples[blk][1][sb] = side[blk];
                    }
                }
            }
        }

        // 3. Bit allocation per Bluetooth A2DP Section 12.6.3.
        let bits = allocate_bits(&self.config, &scale_factors);

        // 4. Pack SBC header, CRC-8, join flags, scale factors, and quantized subband samples.
        let frame_len = self.config.frame_length();
        let header_b1 = ((self.config.sample_rate as u8) << 6)
            | ((self.config.blocks as u8) << 4)
            | ((self.config.channel_mode as u8) << 2)
            | ((self.config.allocation as u8) << 1)
            | (self.config.subbands as u8);

        let crc = compute_header_crc8(
            header_b1,
            self.config.bitpool,
            is_joint,
            nrof_channels,
            nrof_subbands,
            &join,
            &scale_factors,
        );

        let mut writer = BitWriter::with_capacity(frame_len);
        writer.write_bits(SBC_SYNCWORD as u32, 8);
        writer.write_bits(header_b1 as u32, 8);
        writer.write_bits(self.config.bitpool as u32, 8);
        writer.write_bits(crc as u32, 8);

        if is_joint {
            for &j in &join[..nrof_subbands - 1] {
                writer.write_bits(u32::from(j), 1);
            }
            writer.write_bits(0, 1); // RFA bit
        }

        for ch in 0..nrof_channels {
            for sb in 0..nrof_subbands {
                writer.write_bits(scale_factors[ch][sb] as u32, 4);
            }
        }

        for blk in 0..nrof_blocks {
            for ch in 0..nrof_channels {
                for sb in 0..nrof_subbands {
                    let b = bits[ch][sb];
                    if b > 0 {
                        let q = quantize_sample(sb_samples[blk][ch][sb], scale_factors[ch][sb], b);
                        writer.write_bits(q, b);
                    }
                }
            }
        }

        let bytes = writer.finish();
        debug_assert_eq!(bytes.len(), frame_len);
        Ok(bytes)
    }

    /// Executes one polyphase analysis filterbank step (4 or 8 new samples -> 4 or 8 subbands).
    fn analyze_block(&mut self, ch: usize, input: &[f64], out_sb: &mut [f64]) {
        let m = input.len();
        let l = 10 * m;
        let x = &mut self.x_buf[ch];

        // Shift delay line by M samples.
        for i in (m..l).rev() {
            x[i] = x[i - m];
        }
        // Load M newest samples in reversed order (`X[M-1] = input[0]`, `X[0] = input[M-1]`).
        for i in 0..m {
            x[m - 1 - i] = input[i];
        }

        // Windowing + partial folding into `Y[0..2*M]`.
        let two_m = 2 * m;
        let mut y = [0.0f64; 16];
        for i in 0..two_m {
            let mut acc = 0.0;
            for j in 0..5 {
                let idx = i + j * two_m;
                acc += self.window[idx] * x[idx];
            }
            y[i] = acc;
        }

        // Cosine matrixing into `M` subband samples.
        for k in 0..m {
            let row = &self.matrix[k];
            let mut sum = 0.0;
            for i in 0..two_m {
                sum += row[i] * y[i];
            }
            out_sb[k] = sum;
        }
    }
}

/// Computes the Bluetooth A2DP SBC scale factor (`0..=15`) such that `2^(sf+1) > max_abs`.
#[inline]
fn compute_scale_factor(max_abs: f64) -> u8 {
    let scaled = max_abs.floor() as u32;
    if scaled < 2 {
        0
    } else {
        let sf = 31 - scaled.leading_zeros();
        sf.min(15) as u8
    }
}

/// Mid-tread symmetric quantizer matching A2DP Section 12.6.5 dequantization.
#[inline]
fn quantize_sample(sample: f64, scale_factor: u8, bits: u8) -> u32 {
    let levels = ((1u32 << bits) - 1) as f64;
    let range = (1u32 << (scale_factor + 1)) as f64;
    let normalized = (sample / range + 1.0) * 0.5;
    let q = (normalized * levels).floor();
    let max_code = (1u32 << bits) - 2;
    if q <= 0.0 {
        0
    } else if q >= max_code as f64 {
        max_code
    } else {
        q as u32
    }
}

/// Computes bit allocation `bits[ch][sb]` per Bluetooth A2DP Section 12.6.3.
fn allocate_bits(config: &SbcConfig, scale_factors: &[[u8; 8]; 2]) -> [[u8; 8]; 2] {
    let nrof_subbands = config.subbands.count();
    let freq_idx = config.sample_rate as usize;
    let mut bits = [[0u8; 8]; 2];

    let calc_bitneed = |sf: u8, sb: usize| -> i32 {
        match config.allocation {
            SbcAllocationMethod::Snr => sf as i32,
            SbcAllocationMethod::Loudness => {
                if sf == 0 {
                    -5
                } else {
                    let offset = match config.subbands {
                        SbcSubbands::S4 => LOUDNESS_OFFSET_4[freq_idx][sb],
                        SbcSubbands::S8 => LOUDNESS_OFFSET_8[freq_idx][sb],
                    };
                    let loudness = sf as i32 - offset;
                    if loudness > 0 {
                        loudness / 2
                    } else {
                        loudness
                    }
                }
            }
        }
    };

    match config.channel_mode {
        SbcChannelMode::Mono | SbcChannelMode::DualChannel => {
            let nrof_channels = config.channel_mode.channels();
            for ch in 0..nrof_channels {
                let mut bitneed = [0i32; 8];
                let mut max_bitneed = 0i32;
                for sb in 0..nrof_subbands {
                    bitneed[sb] = calc_bitneed(scale_factors[ch][sb], sb);
                    if bitneed[sb] > max_bitneed {
                        max_bitneed = bitneed[sb];
                    }
                }
                bits[ch] = distribute_channel_bits(
                    &bitneed,
                    max_bitneed,
                    nrof_subbands,
                    config.bitpool as i32,
                );
            }
        }
        SbcChannelMode::Stereo | SbcChannelMode::JointStereo => {
            let mut bitneed = [[0i32; 8]; 2];
            let mut max_bitneed = 0i32;
            for ch in 0..2 {
                for sb in 0..nrof_subbands {
                    bitneed[ch][sb] = calc_bitneed(scale_factors[ch][sb], sb);
                    if bitneed[ch][sb] > max_bitneed {
                        max_bitneed = bitneed[ch][sb];
                    }
                }
            }
            bits =
                distribute_stereo_bits(&bitneed, max_bitneed, nrof_subbands, config.bitpool as i32);
        }
    }

    bits
}

fn distribute_channel_bits(
    bitneed: &[i32; 8],
    max_bitneed: i32,
    nrof_subbands: usize,
    bitpool: i32,
) -> [u8; 8] {
    let mut bitcount = 0i32;
    let mut slicecount = 0i32;
    let mut bitslice = max_bitneed + 1;

    loop {
        bitslice -= 1;
        bitcount += slicecount;
        slicecount = 0;
        for &bn in &bitneed[..nrof_subbands] {
            if bn > bitslice + 1 && bn < bitslice + 16 {
                slicecount += 1;
            } else if bn == bitslice + 1 {
                slicecount += 2;
            }
        }
        if bitcount + slicecount >= bitpool {
            break;
        }
    }

    if bitcount + slicecount == bitpool {
        bitcount += slicecount;
        bitslice -= 1;
    }

    let mut bits = [0u8; 8];
    for sb in 0..nrof_subbands {
        if bitneed[sb] < bitslice + 2 {
            bits[sb] = 0;
        } else {
            bits[sb] = (bitneed[sb] - bitslice).min(16) as u8;
        }
    }

    let mut sb = 0;
    while bitcount < bitpool && sb < nrof_subbands {
        if bits[sb] >= 2 && bits[sb] < 16 {
            bits[sb] += 1;
            bitcount += 1;
        } else if bitneed[sb] == bitslice + 1 && bitpool > bitcount + 1 {
            bits[sb] = 2;
            bitcount += 2;
        }
        sb += 1;
    }

    let mut sb = 0;
    while bitcount < bitpool && sb < nrof_subbands {
        if bits[sb] < 16 {
            bits[sb] += 1;
            bitcount += 1;
        }
        sb += 1;
    }

    bits
}

fn distribute_stereo_bits(
    bitneed: &[[i32; 8]; 2],
    max_bitneed: i32,
    nrof_subbands: usize,
    bitpool: i32,
) -> [[u8; 8]; 2] {
    let mut bitcount = 0i32;
    let mut slicecount = 0i32;
    let mut bitslice = max_bitneed + 1;

    loop {
        bitslice -= 1;
        bitcount += slicecount;
        slicecount = 0;
        for ch in 0..2 {
            for sb in 0..nrof_subbands {
                let bn = bitneed[ch][sb];
                if bn > bitslice + 1 && bn < bitslice + 16 {
                    slicecount += 1;
                } else if bn == bitslice + 1 {
                    slicecount += 2;
                }
            }
        }
        if bitcount + slicecount >= bitpool {
            break;
        }
    }

    if bitcount + slicecount == bitpool {
        bitcount += slicecount;
        bitslice -= 1;
    }

    let mut bits = [[0u8; 8]; 2];
    for ch in 0..2 {
        for sb in 0..nrof_subbands {
            if bitneed[ch][sb] < bitslice + 2 {
                bits[ch][sb] = 0;
            } else {
                bits[ch][sb] = (bitneed[ch][sb] - bitslice).min(16) as u8;
            }
        }
    }

    let mut sb = 0;
    let mut ch = 0;
    while bitcount < bitpool && sb < nrof_subbands {
        if bits[ch][sb] >= 2 && bits[ch][sb] < 16 {
            bits[ch][sb] += 1;
            bitcount += 1;
        } else if bitneed[ch][sb] == bitslice + 1 && bitpool > bitcount + 1 {
            bits[ch][sb] = 2;
            bitcount += 2;
        }
        if ch == 1 {
            ch = 0;
            sb += 1;
        } else {
            ch = 1;
        }
    }

    let mut sb = 0;
    let mut ch = 0;
    while bitcount < bitpool && sb < nrof_subbands {
        if bits[ch][sb] < 16 {
            bits[ch][sb] += 1;
            bitcount += 1;
        }
        if ch == 1 {
            ch = 0;
            sb += 1;
        } else {
            ch = 1;
        }
    }

    bits
}

/// Computes SBC CRC-8 over header bytes 1..2, optional join+RFA bits, and all 4-bit scale factors.
pub fn compute_header_crc8(
    header_b1: u8,
    bitpool: u8,
    is_joint: bool,
    nrof_channels: usize,
    nrof_subbands: usize,
    join: &[bool; 8],
    scale_factors: &[[u8; 8]; 2],
) -> u8 {
    let mut crc = SBC_CRC8_INIT;
    crc = crc8_update_bits(crc, header_b1 as u32, 8);
    crc = crc8_update_bits(crc, bitpool as u32, 8);
    if is_joint {
        for &j in &join[..nrof_subbands - 1] {
            crc = crc8_update_bits(crc, u32::from(j), 1);
        }
        crc = crc8_update_bits(crc, 0, 1); // RFA
    }
    for ch in 0..nrof_channels {
        for sb in 0..nrof_subbands {
            crc = crc8_update_bits(crc, scale_factors[ch][sb] as u32, 4);
        }
    }
    crc
}

#[inline]
fn crc8_update_bits(mut crc: u8, value: u32, nbits: u8) -> u8 {
    for shift in (0..nbits).rev() {
        let bit = ((value >> shift) & 1) as u8;
        let msb = (crc >> 7) ^ bit;
        crc <<= 1;
        if msb != 0 {
            crc ^= SBC_CRC8_POLY;
        }
    }
    crc
}

/// Analytically computes the near-perfect-reconstruction (NPR) Kaiser-windowed sinc
/// PQMF prototype filter for `M = 4` (40 taps) or `M = 8` (80 taps) normalized to exact
/// Bluetooth A2DP unity reconstruction gain.
fn build_pqmf_analysis_window(m: usize) -> [f64; 80] {
    let l = 10 * m;
    let half = (l / 2) as f64;
    let (fc, beta) = match m {
        4 => (0.0753_f64, 8.5_f64),
        _ => (0.0378_f64, 9.0_f64),
    };
    let i0_beta = bessel_i0(beta);
    let mut proto = [0.0f64; 80];
    for (n, slot) in proto.iter_mut().take(l).enumerate() {
        let t = n as f64 - half;
        let sinc = if t.abs() < 1e-12 {
            2.0 * fc
        } else {
            (2.0 * PI * fc * t).sin() / (PI * t)
        };
        let r = t / half;
        let w = if r.abs() <= 1.0 {
            bessel_i0(beta * (1.0 - r * r).max(0.0).sqrt()) / i0_beta
        } else {
            0.0
        };
        *slot = sinc * w;
    }

    // Normalize prototype energy so standard A2DP synthesis (`D[n] = -M * C[n]`) achieves
    // exact unity passband gain (`peak_impulse = 1.0`).
    // For any phase branch `r` (`1 <= r < M`), `n1 + n2 = L` aligns across `j = 0..10` with
    // cosine orthogonality factor `M / 2` and synthesis scaling `M`, yielding exact peak
    // `(M^2 / 2) * sum_{j=0..10} proto[j * M + 1]^2`.
    let branch_energy: f64 = (0..10)
        .map(|j| {
            let v = proto[j * m + 1];
            v * v
        })
        .sum();
    let peak = (0.5 * (m as f64) * (m as f64) * branch_energy).max(1e-12);
    let scale = 1.0 / peak.sqrt();
    let two_m = 2 * m;

    let mut window = [0.0f64; 80];
    for n in 0..l {
        let sign = if (n / two_m).is_multiple_of(2) {
            1.0
        } else {
            -1.0
        };
        window[n] = sign * proto[n] * scale;
    }
    window
}

fn build_analysis_matrix(m: usize) -> [[f64; 16]; 8] {
    let mut mat = [[0.0f64; 16]; 8];
    let half_m = m as f64 * 0.5;
    let two_m = 2 * m;
    for (k, row) in mat.iter_mut().take(m).enumerate() {
        for (i, cell) in row.iter_mut().take(two_m).enumerate() {
            *cell = ((k as f64 + 0.5) * (i as f64 - half_m) * PI / m as f64).cos();
        }
    }
    mat
}

/// Zeroth-order modified Bessel function of the first kind `I_0(x)`.
fn bessel_i0(x: f64) -> f64 {
    let mut sum = 1.0;
    let mut term = 1.0;
    let half_x = 0.5 * x;
    for k in 1..35 {
        let ratio = half_x / k as f64;
        term *= ratio * ratio;
        sum += term;
        if term < 1e-16 * sum {
            break;
        }
    }
    sum
}

/// MSB-first bitstream writer.
struct BitWriter {
    buf: Vec<u8>,
    acc: u32,
    bits_in_acc: u8,
}

impl BitWriter {
    fn with_capacity(bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(bytes),
            acc: 0,
            bits_in_acc: 0,
        }
    }

    #[inline]
    fn write_bits(&mut self, value: u32, count: u8) {
        debug_assert!(count <= 24);
        let mask = if count == 32 {
            u32::MAX
        } else {
            (1u32 << count) - 1
        };
        self.acc = (self.acc << count) | (value & mask);
        self.bits_in_acc += count;
        while self.bits_in_acc >= 8 {
            self.bits_in_acc -= 8;
            self.buf.push(((self.acc >> self.bits_in_acc) & 0xFF) as u8);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits_in_acc > 0 {
            let pad = 8 - self.bits_in_acc;
            self.buf.push(((self.acc << pad) & 0xFF) as u8);
        }
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Clean-room SBC bitstream reader + synthesis decoder for round-trip verification.
    struct BitReader<'a> {
        data: &'a [u8],
        bit_pos: usize,
    }

    impl<'a> BitReader<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self { data, bit_pos: 0 }
        }

        fn read_bits(&mut self, count: u8) -> u32 {
            let mut v = 0u32;
            for _ in 0..count {
                let byte = self.data[self.bit_pos / 8];
                let shift = 7 - (self.bit_pos % 8);
                v = (v << 1) | u32::from((byte >> shift) & 1);
                self.bit_pos += 1;
            }
            v
        }
    }

    struct TestSbcDecoder {
        v_buf: [[f64; 160]; 2],
        window: [f64; 80],
    }

    impl TestSbcDecoder {
        fn new(m: usize) -> Self {
            Self {
                v_buf: [[0.0; 160]; 2],
                window: build_pqmf_analysis_window(m),
            }
        }

        fn decode_frame(&mut self, frame: &[u8]) -> (SbcConfig, [bool; 8], Vec<i16>) {
            assert_eq!(frame[0], SBC_SYNCWORD);
            let b1 = frame[1];
            let bitpool = frame[2];
            let crc_read = frame[3];

            let sample_rate = match (b1 >> 6) & 0x03 {
                0 => SbcSampleRate::Khz16,
                1 => SbcSampleRate::Khz32,
                2 => SbcSampleRate::Khz44_1,
                _ => SbcSampleRate::Khz48,
            };
            let blocks = match (b1 >> 4) & 0x03 {
                0 => SbcBlocks::B4,
                1 => SbcBlocks::B8,
                2 => SbcBlocks::B12,
                _ => SbcBlocks::B16,
            };
            let channel_mode = match (b1 >> 2) & 0x03 {
                0 => SbcChannelMode::Mono,
                1 => SbcChannelMode::DualChannel,
                2 => SbcChannelMode::Stereo,
                _ => SbcChannelMode::JointStereo,
            };
            let allocation = if (b1 >> 1) & 1 == 0 {
                SbcAllocationMethod::Loudness
            } else {
                SbcAllocationMethod::Snr
            };
            let subbands = if b1 & 1 == 0 {
                SbcSubbands::S4
            } else {
                SbcSubbands::S8
            };
            let cfg = SbcConfig {
                sample_rate,
                blocks,
                channel_mode,
                allocation,
                subbands,
                bitpool,
            };
            assert_eq!(frame.len(), cfg.frame_length());

            let m = subbands.count();
            let ch_count = channel_mode.channels();
            let blk_count = blocks.count();
            let is_joint = channel_mode == SbcChannelMode::JointStereo;

            let mut reader = BitReader::new(&frame[4..]);
            let mut join = [false; 8];
            if is_joint {
                for j in join.iter_mut().take(m - 1) {
                    *j = reader.read_bits(1) != 0;
                }
                assert_eq!(reader.read_bits(1), 0, "RFA bit must be 0");
            }

            let mut sf = [[0u8; 8]; 2];
            for ch in 0..ch_count {
                for sb in 0..m {
                    sf[ch][sb] = reader.read_bits(4) as u8;
                }
            }

            let crc_calc = compute_header_crc8(b1, bitpool, is_joint, ch_count, m, &join, &sf);
            assert_eq!(crc_read, crc_calc, "CRC-8 mismatch");

            let bits = allocate_bits(&cfg, &sf);
            let mut sb_samples = [[[0.0f64; 8]; 2]; 16];
            for blk in 0..blk_count {
                for ch in 0..ch_count {
                    for sb in 0..m {
                        let b = bits[ch][sb];
                        if b > 0 {
                            let q = reader.read_bits(b) as f64;
                            let levels = ((1u32 << b) - 1) as f64;
                            let scale = (1u32 << (sf[ch][sb] + 1)) as f64;
                            sb_samples[blk][ch][sb] = scale * ((q * 2.0 + 1.0) / levels - 1.0);
                        }
                    }
                }
            }

            if is_joint {
                for blk in 0..blk_count {
                    for sb in 0..(m - 1) {
                        if join[sb] {
                            let mid = sb_samples[blk][0][sb];
                            let side = sb_samples[blk][1][sb];
                            sb_samples[blk][0][sb] = mid + side;
                            sb_samples[blk][1][sb] = mid - side;
                        }
                    }
                }
            }

            // Standard A2DP synthesis filterbank.
            let l = 10 * m;
            let two_m = 2 * m;
            let mut pcm = vec![0i16; blk_count * m * ch_count];
            for blk in 0..blk_count {
                for ch in 0..ch_count {
                    let v = &mut self.v_buf[ch];
                    for i in (two_m..(2 * l)).rev() {
                        v[i] = v[i - two_m];
                    }
                    for i in 0..two_m {
                        let mut acc = 0.0;
                        for k in 0..m {
                            acc += ((k as f64 + 0.5) * (i as f64 + m as f64 * 0.5) * PI / m as f64)
                                .cos()
                                * sb_samples[blk][ch][k];
                        }
                        v[i] = acc;
                    }
                    let mut u = [0.0f64; 80];
                    for j in 0..5 {
                        for i in 0..m {
                            u[two_m * j + i] = v[4 * m * j + i];
                            u[two_m * j + m + i] = v[4 * m * j + 3 * m + i];
                        }
                    }
                    let mut w = [0.0f64; 80];
                    for n in 0..l {
                        w[n] = u[n] * (-(m as f64) * self.window[n]);
                    }
                    for i in 0..m {
                        let mut s = 0.0;
                        for j in 0..10 {
                            s += w[i + m * j];
                        }
                        let frame_idx = blk * m + i;
                        pcm[frame_idx * ch_count + ch] = s.round().clamp(-32768.0, 32767.0) as i16;
                    }
                }
            }

            (cfg, join, pcm)
        }
    }

    #[test]
    fn sbc_frame_sizes_match_a2dp_spec() {
        let hq = SbcConfig::high_quality_48k();
        assert_eq!(hq.frame_length(), 119);
        assert_eq!(hq.samples_per_channel(), 128);
        assert_eq!(hq.bitrate_bps(), 357_000);

        let eco = SbcConfig::eco_48k();
        assert_eq!(eco.frame_length(), 67);
        assert_eq!(eco.bitrate_bps(), 201_000);
    }

    #[test]
    fn sbc_roundtrip_1khz_stereo_high_snr() {
        let cfg = SbcConfig::high_quality_48k();
        let mut enc = SbcEncoder::new(cfg).unwrap();
        let mut dec = TestSbcDecoder::new(8);

        let total_frames = 20;
        let spf = cfg.samples_per_channel();
        let mut input_all = Vec::with_capacity(total_frames * spf * 2);
        let mut decoded_all = Vec::with_capacity(total_frames * spf * 2);

        for f in 0..total_frames {
            let mut pcm = vec![0i16; spf * 2];
            for i in 0..spf {
                let t = (f * spf + i) as f64 / 48_000.0;
                let l = (2.0 * PI * 1000.0 * t).sin() * 20_000.0;
                let r = (2.0 * PI * 2200.0 * t).sin() * 18_000.0;
                pcm[2 * i] = l.round() as i16;
                pcm[2 * i + 1] = r.round() as i16;
            }
            input_all.extend_from_slice(&pcm);
            let frame = enc.encode_frame(&pcm).unwrap();
            assert_eq!(frame.len(), 119);
            let (_, _, out) = dec.decode_frame(&frame);
            decoded_all.extend_from_slice(&out);
        }

        // Measure stereo reconstruction SNR accounting for the 73-sample PQMF filterbank delay.
        let delay = 73usize;
        let mut sig_energy = 0.0f64;
        let mut err_energy = 0.0f64;
        for t in 300..(total_frames * spf - 100) {
            for ch in 0..2 {
                let x = input_all[2 * t + ch] as f64;
                let y = decoded_all[2 * (t + delay) + ch] as f64;
                sig_energy += x * x;
                err_energy += (x - y) * (x - y);
            }
        }
        let snr_db = 10.0 * (sig_energy / err_energy.max(1.0)).log10();
        assert!(
            snr_db > 30.0,
            "expected SBC round-trip SNR > 30 dB, got {snr_db:.2} dB"
        );
    }

    #[test]
    fn sbc_joint_stereo_engages_for_correlated_signal() {
        let mut enc = SbcEncoder::new(SbcConfig::high_quality_48k()).unwrap();
        let mut dec = TestSbcDecoder::new(8);
        let spf = enc.config().samples_per_channel();

        // Identical L and R signal should engage Joint Stereo on subbands carrying energy.
        let mut pcm = vec![0i16; spf * 2];
        for i in 0..spf {
            let s = ((2.0 * PI * 1500.0 * i as f64 / 48_000.0).sin() * 24_000.0) as i16;
            pcm[2 * i] = s;
            pcm[2 * i + 1] = s;
        }
        let _ = enc.encode_frame(&pcm).unwrap();
        let frame = enc.encode_frame(&pcm).unwrap();
        let (_, join, _) = dec.decode_frame(&frame);
        assert!(
            join[..7].iter().any(|&j| j),
            "expected Joint Stereo to engage for identical L/R channels"
        );
    }

    #[test]
    fn sbc_streaming_10ms_chunks_exact_frame_count() {
        let mut enc = SbcEncoder::new(SbcConfig::eco_48k()).unwrap();
        // 16 ticks of 10 ms (480 stereo frames each) = 7680 stereo frames = 60 SBC frames exactly.
        let chunk = vec![0i16; 960];
        let mut total_emitted = 0;
        for _ in 0..16 {
            let frames = enc.encode_pcm(&chunk);
            for f in &frames {
                assert_eq!(f.len(), 67);
            }
            total_emitted += frames.len();
        }
        assert_eq!(total_emitted, 60);
    }

    #[test]
    fn sbc_dynamic_bitpool_switch_and_4_subbands() {
        let mut enc = SbcEncoder::new(SbcConfig::high_quality_48k()).unwrap();
        let pcm = vec![1000i16; 256];
        assert_eq!(enc.encode_frame(&pcm).unwrap().len(), 119);
        enc.set_bitpool(27).unwrap();
        assert_eq!(enc.encode_frame(&pcm).unwrap().len(), 67);
        assert!(enc.set_bitpool(1).is_err());

        let cfg4 = SbcConfig {
            sample_rate: SbcSampleRate::Khz48,
            blocks: SbcBlocks::B16,
            channel_mode: SbcChannelMode::JointStereo,
            allocation: SbcAllocationMethod::Snr,
            subbands: SbcSubbands::S4,
            bitpool: 32,
        };
        let mut enc4 = SbcEncoder::new(cfg4).unwrap();
        let mut dec4 = TestSbcDecoder::new(4);
        let f4 = enc4
            .encode_frame(&vec![500i16; cfg4.pcm_i16_len()])
            .unwrap();
        assert_eq!(f4.len(), cfg4.frame_length());
        let _ = dec4.decode_frame(&f4);
    }
}
