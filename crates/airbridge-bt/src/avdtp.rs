//! Minimal AVDTP 1.3 Source (`PSM 0x0019`), Delay Reporting (`1/10 ms` units),
//! and RTP media packet framing for SBC, AAC, and Apple vendor AAC-ELD (`0x004C` / `0x8001`)
//! with flushable ACL flag support for non-ELD codecs.

use crate::error::{BtError, BtResult};
use crate::l2cap::{psm, L2capChannel, L2capManager, DEFAULT_L2CAP_MTU};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

/// Default AVDTP signaling request timeout.
pub const AVDTP_SIGNAL_TIMEOUT: Duration = Duration::from_secs(5);

/// Apple Inc. Bluetooth SIG Vendor ID (`0x0000004C`).
pub const APPLE_VENDOR_ID: u32 = 0x0000_004C;
/// Apple vendor A2DP AAC-ELD version 1, Accessory Design Guidelines §52.4.1.1.
pub const APPLE_CODEC_ID_AAC_ELD: u16 = 0x8001;

/// Standard AVDTP 1.3 Signal Identifiers.
pub mod signals {
    pub const DISCOVER: u8 = 0x01;
    pub const GET_CAPABILITIES: u8 = 0x02;
    pub const SET_CONFIGURATION: u8 = 0x03;
    pub const GET_CONFIGURATION: u8 = 0x04;
    pub const RECONFIGURE: u8 = 0x05;
    pub const OPEN: u8 = 0x06;
    pub const START: u8 = 0x07;
    pub const CLOSE: u8 = 0x08;
    pub const SUSPEND: u8 = 0x09;
    pub const ABORT: u8 = 0x0A;
    pub const GET_ALL_CAPABILITIES: u8 = 0x0C;
    pub const DELAY_REPORT: u8 = 0x0D;
}

/// AVDTP Service Capability categories.
pub mod service_cat {
    pub const MEDIA_TRANSPORT: u8 = 0x01;
    pub const REPORTING: u8 = 0x02;
    pub const RECOVERY: u8 = 0x03;
    pub const CONTENT_PROTECTION: u8 = 0x04;
    pub const HEADER_COMPRESSION: u8 = 0x05;
    pub const MULTIPLEXING: u8 = 0x06;
    pub const MEDIA_CODEC: u8 = 0x07;
    pub const DELAY_REPORTING: u8 = 0x08;
}

/// A2DP Media Codec Type values (`service_cat::MEDIA_CODEC`).
pub mod codec_type {
    pub const SBC: u8 = 0x00;
    pub const MPEG_2_4_AAC: u8 = 0x02;
    pub const VENDOR_SPECIFIC: u8 = 0xFF;
}

/// AVDTP Message Types (2-bit field in byte 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageType {
    Command = 0x00,
    GeneralReject = 0x01,
    ResponseAccept = 0x02,
    ResponseReject = 0x03,
}

impl MessageType {
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0x00 => Self::Command,
            0x01 => Self::GeneralReject,
            0x02 => Self::ResponseAccept,
            _ => Self::ResponseReject,
        }
    }
}

/// Decoded single-packet AVDTP signaling message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvdtpSignal {
    /// 4-bit transaction label (`0..=15`).
    pub tx_label: u8,
    /// Message type (`Command`, `ResponseAccept`, `ResponseReject`, `GeneralReject`).
    pub msg_type: MessageType,
    /// 6-bit AVDTP signal identifier.
    pub signal_id: u8,
    /// Signal parameter bytes.
    pub params: Vec<u8>,
}

impl AvdtpSignal {
    /// Construct a new single-packet AVDTP signal.
    pub fn new(tx_label: u8, msg_type: MessageType, signal_id: u8, params: Vec<u8>) -> Self {
        Self {
            tx_label: tx_label & 0x0F,
            msg_type,
            signal_id: signal_id & 0x3F,
            params,
        }
    }

    /// Encode to AVDTP wire bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + self.params.len());
        let b0 = ((self.tx_label & 0x0F) << 4) | (self.msg_type as u8 & 0x03);
        out.push(b0);
        if self.msg_type != MessageType::GeneralReject || self.signal_id != 0 {
            out.push(self.signal_id & 0x3F);
        }
        out.extend_from_slice(&self.params);
        out
    }

    /// Decode a single-packet AVDTP signaling PDU.
    pub fn from_bytes(raw: &[u8]) -> BtResult<Self> {
        if raw.is_empty() {
            return Err(BtError::Avdtp("empty AVDTP signal".into()));
        }
        let tx_label = (raw[0] >> 4) & 0x0F;
        let pkt_type = (raw[0] >> 2) & 0x03;
        if pkt_type != 0x00 {
            return Err(BtError::Avdtp(format!(
                "unsupported fragmented AVDTP signal packet type {pkt_type}"
            )));
        }
        let msg_type = MessageType::from_bits(raw[0] & 0x03);
        if raw.len() == 1 && msg_type == MessageType::GeneralReject {
            return Ok(Self {
                tx_label,
                msg_type,
                signal_id: 0,
                params: Vec::new(),
            });
        }
        if raw.len() < 2 {
            return Err(BtError::Avdtp(format!(
                "truncated AVDTP signal ({} bytes)",
                raw.len()
            )));
        }
        let signal_id = raw[1] & 0x3F;
        Ok(Self {
            tx_label,
            msg_type,
            signal_id,
            params: raw[2..].to_vec(),
        })
    }
}

/// Discovered remote AVDTP Stream End-Point (SEP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SepInfo {
    /// 6-bit Stream Endpoint ID (`1..=62`).
    pub seid: u8,
    /// Whether this SEP is currently in use.
    pub in_use: bool,
    /// Media type (`0x00` = Audio, `0x01` = Video, `0x02` = Multimedia).
    pub media_type: u8,
    /// `true` for Sink (`TSEP = 1`), `false` for Source (`TSEP = 0`).
    pub is_sink: bool,
}

impl SepInfo {
    /// Encode as a 2-byte AVDTP Discover response entry.
    pub const fn to_bytes(self) -> [u8; 2] {
        let b0 = ((self.seid & 0x3F) << 2) | ((self.in_use as u8) << 1);
        let b1 = ((self.media_type & 0x0F) << 4) | ((self.is_sink as u8) << 3);
        [b0, b1]
    }

    /// Parse all 2-byte SEP entries from a `Discover` response payload.
    pub fn decode_list(raw: &[u8]) -> Vec<Self> {
        raw.as_chunks::<2>()
            .0
            .iter()
            .map(|c| Self {
                seid: (c[0] >> 2) & 0x3F,
                in_use: (c[0] & 0x02) != 0,
                media_type: (c[1] >> 4) & 0x0F,
                is_sink: (c[1] & 0x08) != 0,
            })
            .collect()
    }
}

/// Supported A2DP audio codecs in `airbridge-bt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioCodec {
    /// Standard A2DP SBC (`codec_type = 0x00`). Uses flushable ACL packets.
    Sbc,
    /// Standard MPEG-2,4 AAC (`codec_type = 0x02`). Uses flushable ACL packets.
    Aac,
    /// Apple Vendor-Specific AAC-ELD (`vendor_id = 0x004C`, `codec_id = 0x8001`).
    /// Must NEVER be flushed (uses `PacketBoundaryFlag::FirstNonFlushable`)!
    AppleAacEld,
}

impl AudioCodec {
    /// Returns `true` if ACL media packets for this codec should carry the flushable PB flag (`0x02`).
    ///
    /// Non-ELD codecs (SBC, AAC) support controller auto-flush to drop stale packets on RF stalls;
    /// Apple AAC-ELD uses non-flushable ACL packets to preserve decoder prediction state.
    pub const fn is_flushable(self) -> bool {
        match self {
            Self::Sbc | Self::Aac => true,
            Self::AppleAacEld => false,
        }
    }

    /// Default RTP payload type for this codec (`96` dynamic payload type per A2DP/RFC 3550).
    pub const fn default_rtp_payload_type(self) -> u8 {
        96
    }

    /// Local Source SEID assigned to this codec.
    pub const fn local_seid(self) -> u8 {
        match self {
            Self::AppleAacEld => 1,
            Self::Aac => 2,
            Self::Sbc => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AacLcObjectType {
    Mpeg2,
    Mpeg4,
}

const AAC_MPEG2_LC: u8 = 1 << 7;
const AAC_MPEG4_LC: u8 = 1 << 6;
const AAC_48KHZ_STEREO: u8 = (1 << 7) | (1 << 2);
const AAC_BITRATE_MASK: u32 = 0x007F_FFFF;

/// Single parsed AVDTP Service Capability TLV `[category, losc, data...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceCapability {
    pub category: u8,
    pub data: Vec<u8>,
}

impl ServiceCapability {
    /// Encode a list of capabilities to AVDTP wire bytes.
    pub fn encode_list(caps: &[Self]) -> Vec<u8> {
        let mut out = Vec::new();
        for c in caps {
            out.push(c.category);
            out.push(c.data.len() as u8);
            out.extend_from_slice(&c.data);
        }
        out
    }

    /// Decode a sequence of AVDTP service capabilities.
    pub fn decode_list(mut raw: &[u8]) -> BtResult<Vec<Self>> {
        let mut caps = Vec::new();
        while !raw.is_empty() {
            if raw.len() < 2 {
                return Err(BtError::Avdtp("truncated AVDTP capability header".into()));
            }
            let category = raw[0];
            let losc = raw[1] as usize;
            if raw.len() < 2 + losc {
                return Err(BtError::Avdtp(format!(
                    "truncated AVDTP capability 0x{category:02X}: need {losc}, got {}",
                    raw.len() - 2
                )));
            }
            caps.push(Self {
                category,
                data: raw[2..2 + losc].to_vec(),
            });
            raw = &raw[2 + losc..];
        }
        Ok(caps)
    }

    /// Build a standard `MediaTransport` capability (`0x01, 0x00`).
    pub fn media_transport() -> Self {
        Self {
            category: service_cat::MEDIA_TRANSPORT,
            data: Vec::new(),
        }
    }

    /// Build an AVDTP 1.3 `DelayReporting` capability (`0x08, 0x00`).
    pub fn delay_reporting() -> Self {
        Self {
            category: service_cat::DELAY_REPORTING,
            data: Vec::new(),
        }
    }

    /// Build an SBC Media Codec capability (48 kHz, Joint Stereo, 16 blocks, 8 subbands, Loudness, bitpool `min..=max`).
    pub fn sbc_codec(min_bitpool: u8, max_bitpool: u8) -> Self {
        Self {
            category: service_cat::MEDIA_CODEC,
            data: vec![
                0x00, // Media Type = Audio
                codec_type::SBC,
                0x11, // 48 kHz (0x10) | Joint Stereo (0x01)
                0x15, // 16 blocks (0x10) | 8 subbands (0x04) | Loudness (0x01)
                min_bitpool,
                max_bitpool,
            ],
        }
    }

    /// Build a 48 kHz stereo MPEG-2 AAC-LC Media Codec capability.
    pub fn aac_codec(bitrate_bps: u32, vbr: bool) -> Self {
        Self::aac_lc_codec(AacLcObjectType::Mpeg2, bitrate_bps, vbr)
    }

    pub fn aac_lc_codec(object: AacLcObjectType, bitrate_bps: u32, vbr: bool) -> Self {
        let [_, high, mid, low] =
            (bitrate_bps.min(AAC_BITRATE_MASK) | (u32::from(vbr) << 23)).to_be_bytes();
        let object = match object {
            AacLcObjectType::Mpeg2 => AAC_MPEG2_LC,
            AacLcObjectType::Mpeg4 => AAC_MPEG4_LC,
        };
        Self {
            category: service_cat::MEDIA_CODEC,
            data: vec![
                0x00, // Media Type = Audio
                codec_type::MPEG_2_4_AAC,
                object,
                0,
                AAC_48KHZ_STEREO,
                high,
                mid,
                low,
            ],
        }
    }

    /// Build an Apple Vendor-Specific AAC-ELD (`0x004C` / `0x8001`) Media Codec capability.
    pub fn apple_aac_eld_codec(extra_vendor_params: &[u8]) -> Self {
        let mut data = Vec::with_capacity(8 + extra_vendor_params.len());
        data.push(0x00); // Media Type = Audio
        data.push(codec_type::VENDOR_SPECIFIC);
        data.extend_from_slice(&APPLE_VENDOR_ID.to_le_bytes());
        data.extend_from_slice(&APPLE_CODEC_ID_AAC_ELD.to_le_bytes());
        data.extend_from_slice(extra_vendor_params);
        Self {
            category: service_cat::MEDIA_CODEC,
            data,
        }
    }

    /// Build the Apple 480-sample, 48 kHz stereo mode with VBR allowed.
    pub fn apple_aac_eld_stereo(max_bitrate: u32) -> Self {
        let [_, high, mid, low] = (max_bitrate.min(0x007F_FFFF) | 0x0080_0000).to_be_bytes();
        Self::apple_aac_eld_codec(&[0, 0x80, 0, 0x84, 0, high, mid, low])
    }
}

/// Parsed summary of a remote SEP's capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SepCapabilities {
    pub seid: u8,
    pub raw_capabilities: Vec<ServiceCapability>,
    pub codec: Option<AudioCodec>,
    pub codec_info: Vec<u8>,
    pub supports_delay_reporting: bool,
}

impl SepCapabilities {
    /// The 48 kHz stereo AAC-LC object and advertised maximum bitrate. Zero means unspecified.
    pub fn aac_lc_stereo(&self) -> Option<(AacLcObjectType, u32)> {
        let [objects, _, format, high, mid, low] = self.codec_info.as_slice() else {
            return None;
        };
        if self.codec != Some(AudioCodec::Aac) || format & AAC_48KHZ_STEREO != AAC_48KHZ_STEREO {
            return None;
        }
        let object = if objects & AAC_MPEG2_LC != 0 {
            AacLcObjectType::Mpeg2
        } else if objects & AAC_MPEG4_LC != 0 {
            AacLcObjectType::Mpeg4
        } else {
            return None;
        };
        Some((object, u32::from_be_bytes([0, high & 0x7f, *mid, *low])))
    }

    /// The peer's maximum bitrate for Apple's 480-sample 48 kHz stereo mode.
    pub fn apple_aac_eld_stereo_limit(&self) -> Option<u32> {
        if self.codec != Some(AudioCodec::AppleAacEld) || !self.supports_delay_reporting {
            return None;
        }
        let [_, _, _, _, _, _, 0, blocks, 0, format, 0, high, mid, low] =
            self.codec_info.as_slice()
        else {
            return None;
        };
        let bitrate = u32::from_be_bytes([0, high & 0x7F, *mid, *low]);
        (blocks & 0x80 != 0 && format & 0x84 == 0x84 && high & 0x80 != 0 && bitrate >= 96_000)
            .then_some(bitrate)
    }

    /// Parse `GetCapabilities` / `GetAllCapabilities` payload into structured [`SepCapabilities`].
    pub fn parse(seid: u8, raw: &[u8]) -> BtResult<Self> {
        let caps = ServiceCapability::decode_list(raw)?;
        let mut codec = None;
        let mut codec_info = Vec::new();
        let mut supports_delay_reporting = false;

        for cap in &caps {
            match cap.category {
                service_cat::DELAY_REPORTING => {
                    supports_delay_reporting = true;
                }
                service_cat::MEDIA_CODEC if cap.data.len() >= 2 => {
                    let ctype = cap.data[1];
                    codec_info = cap.data[2..].to_vec();
                    codec = match ctype {
                        codec_type::SBC => Some(AudioCodec::Sbc),
                        codec_type::MPEG_2_4_AAC => Some(AudioCodec::Aac),
                        codec_type::VENDOR_SPECIFIC if cap.data.len() >= 8 => {
                            let vid = u32::from_le_bytes([
                                cap.data[2],
                                cap.data[3],
                                cap.data[4],
                                cap.data[5],
                            ]);
                            let cid = u16::from_le_bytes([cap.data[6], cap.data[7]]);
                            if vid == APPLE_VENDOR_ID && cid == APPLE_CODEC_ID_AAC_ELD {
                                Some(AudioCodec::AppleAacEld)
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                }
                _ => {}
            }
        }

        Ok(Self {
            seid,
            raw_capabilities: caps,
            codec,
            codec_info,
            supports_delay_reporting,
        })
    }
}

/// Delay report received from an AVDTP 1.3 Sink (e.g. AirPods reporting internal playback buffer delay).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DelayReportInfo {
    /// Remote/local SEID referenced in the `DelayReport` command.
    pub seid: u8,
    /// Raw AVDTP delay value in 1/10 millisecond units (e.g. `1500` = `150.0 ms`).
    pub delay_tenths_ms: u16,
    /// Converted playback delay in milliseconds (`delay_tenths_ms as f32 / 10.0`).
    pub delay_ms: f32,
}

impl DelayReportInfo {
    /// Construct from raw AVDTP 1/10 ms units.
    pub fn from_tenths_ms(seid: u8, delay_tenths_ms: u16) -> Self {
        Self {
            seid,
            delay_tenths_ms,
            delay_ms: f32::from(delay_tenths_ms) / 10.0,
        }
    }
}

/// Callback invoked whenever a `DelayReport` command arrives from the AirPods sink.
pub type DelayReportCallback = Arc<dyn Fn(DelayReportInfo) + Send + Sync>;

/// AVDTP stream lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvdtpStreamState {
    Idle,
    Discovered,
    Configured,
    Open,
    Streaming,
    Suspended,
    Closed,
}

/// Payload header framing for generic AAC-ELD RTP experiments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EldRtpMode {
    /// RFC 3640 4-byte AU-header section (`[0x00, 0x10, (len >> 5), ((len & 0x1F) << 3)]`) + raw AU.
    Rfc3640AuHeader,
    /// Raw AAC-ELD Access Unit immediately following the 12-byte RTP header.
    RawAu,
}

/// RTP packet framer for SBC, AAC, and Apple vendor AAC-ELD media payloads.
#[derive(Debug, Clone)]
pub struct RtpFramer {
    codec: AudioCodec,
    payload_type: u8,
    sequence_number: u16,
    timestamp: u32,
    ssrc: u32,
    eld_mode: EldRtpMode,
    eld_frame_sequence: u16,
}

impl RtpFramer {
    /// Create a new RTP framer for `codec` with a deterministic initial SSRC.
    pub fn new(codec: AudioCodec, ssrc: u32) -> Self {
        Self {
            codec,
            payload_type: codec.default_rtp_payload_type(),
            sequence_number: 0,
            timestamp: 0,
            ssrc,
            eld_mode: EldRtpMode::Rfc3640AuHeader,
            eld_frame_sequence: 1,
        }
    }

    /// Select the Apple AAC-ELD RTP payload header format.
    pub fn with_eld_mode(mut self, mode: EldRtpMode) -> Self {
        self.eld_mode = mode;
        self
    }

    /// Override the 7-bit RTP payload type.
    pub fn with_payload_type(mut self, pt: u8) -> Self {
        self.payload_type = pt & 0x7F;
        self
    }

    /// Set the initial RTP sequence number and timestamp.
    pub fn with_initial_clock(mut self, sequence_number: u16, timestamp: u32) -> Self {
        self.sequence_number = sequence_number;
        self.timestamp = timestamp;
        self
    }

    /// Return the configured [`AudioCodec`].
    pub const fn codec(&self) -> AudioCodec {
        self.codec
    }

    /// Returns `true` if ACL packets carrying frames from this framer should set the flushable PB flag.
    pub const fn is_flushable(&self) -> bool {
        self.codec.is_flushable()
    }

    /// Current RTP sequence number (next packet to emit).
    pub const fn sequence_number(&self) -> u16 {
        self.sequence_number
    }

    /// Current RTP timestamp (next packet to emit).
    pub const fn timestamp(&self) -> u32 {
        self.timestamp
    }

    /// Build an RTP packet carrying one or more concatenated SBC frames (`samples_advance = 128 * frame_count` typical).
    pub fn frame_sbc(
        &mut self,
        sbc_frames: &[u8],
        frame_count: u8,
        samples_advance: u32,
    ) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(13 + sbc_frames.len());
        self.write_rtp_header(&mut pkt, false);
        // A2DP SBC media payload header: F=0, S=0, L=0, NumFrames = frame_count & 0x0F.
        pkt.push(frame_count & 0x0F);
        pkt.extend_from_slice(sbc_frames);
        self.advance(samples_advance);
        pkt
    }

    /// Build one RTP packet carrying a complete AAC LATM AudioMuxElement.
    pub fn frame_aac(&mut self, latm_payload: &[u8], samples_advance: u32) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(12 + latm_payload.len());
        self.write_rtp_header(&mut pkt, true);
        pkt.extend_from_slice(latm_payload);
        self.advance(samples_advance);
        pkt
    }

    /// Packetize one AAC LATM element within the media MTU. RFC 3016 uses one timestamp across
    /// the fragments and sets the marker on the final fragment.
    pub fn frame_aac_fragments(
        &mut self,
        latm_payload: &[u8],
        timestamp_advance: u32,
        media_mtu: usize,
    ) -> BtResult<Vec<Vec<u8>>> {
        const RTP_HEADER_LEN: usize = 12;
        if media_mtu <= RTP_HEADER_LEN || latm_payload.is_empty() {
            return Err(BtError::InvalidState(
                "Invalid AAC payload or media MTU".into(),
            ));
        }
        let chunks = latm_payload.chunks(media_mtu - RTP_HEADER_LEN);
        let count = chunks.len();
        let mut packets = Vec::with_capacity(count);
        for (index, chunk) in chunks.enumerate() {
            let mut packet = Vec::with_capacity(RTP_HEADER_LEN + chunk.len());
            self.write_rtp_header(&mut packet, index + 1 == count);
            packet.extend_from_slice(chunk);
            self.advance(0);
            packets.push(packet);
        }
        self.timestamp = self.timestamp.wrapping_add(timestamp_advance);
        Ok(packets)
    }

    /// Build an RTP packet carrying an Apple AAC-ELD Access Unit (`samples_advance = 480` for 10 ms @ 48 kHz).
    pub fn frame_apple_aac_eld(&mut self, au_payload: &[u8], samples_advance: u32) -> Vec<u8> {
        let extra = match self.eld_mode {
            EldRtpMode::Rfc3640AuHeader => 4,
            EldRtpMode::RawAu => 0,
        };
        let mut pkt = Vec::with_capacity(12 + extra + au_payload.len());
        self.write_rtp_header(&mut pkt, true);
        if self.eld_mode == EldRtpMode::Rfc3640AuHeader {
            let au_len = au_payload.len().min(0x1FFF) as u16;
            // AU-headers-length = 16 bits (0x0010); AU-header = 13-bit AU-size << 3 | 3-bit AU-index(0).
            pkt.extend_from_slice(&16u16.to_be_bytes());
            pkt.extend_from_slice(&(au_len << 3).to_be_bytes());
        }
        pkt.extend_from_slice(au_payload);
        self.advance(samples_advance);
        pkt
    }

    /// Frame one raw 480-sample AAC-ELD access unit for an Apple vendor A2DP sink.
    ///
    /// The Apple sequence and complete-frame-size fields match the on-air layout
    /// documented by USBPods and the field opcodes in Apple's Accessory Design Guidelines.
    pub fn frame_apple_eld_stereo(&mut self, access_unit: &[u8]) -> BtResult<Vec<u8>> {
        if access_unit.is_empty() || access_unit.len() > 2_047 {
            return Err(BtError::Avdtp("invalid AAC-ELD access unit length".into()));
        }
        let mut packet = Vec::with_capacity(16 + access_unit.len());
        self.write_rtp_header(&mut packet, false);
        packet.extend_from_slice(&(0xB000 | self.eld_frame_sequence).to_be_bytes());
        packet.extend_from_slice(&(0x1000 | access_unit.len() as u16).to_be_bytes());
        packet.extend_from_slice(access_unit);
        self.eld_frame_sequence = (self.eld_frame_sequence + 1) & 0x0FFF;
        self.advance(480);
        Ok(packet)
    }

    /// A suspend/start resets the AAC-ELD frame counter at the receiver.
    pub fn reset_eld_frames(&mut self) {
        self.eld_frame_sequence = 1;
    }

    /// Frame an audio payload according to the configured [`AudioCodec`], returning `(rtp_packet, flushable)`.
    pub fn frame_auto(
        &mut self,
        payload: &[u8],
        sbc_frame_count: u8,
        samples_advance: u32,
    ) -> (Vec<u8>, bool) {
        let pkt = match self.codec {
            AudioCodec::Sbc => self.frame_sbc(payload, sbc_frame_count, samples_advance),
            AudioCodec::Aac => self.frame_aac(payload, samples_advance),
            AudioCodec::AppleAacEld => self.frame_apple_aac_eld(payload, samples_advance),
        };
        (pkt, self.codec.is_flushable())
    }

    fn write_rtp_header(&self, out: &mut Vec<u8>, marker: bool) {
        out.push(0x80); // V=2, P=0, X=0, CC=0
        out.push(((u8::from(marker)) << 7) | (self.payload_type & 0x7F));
        out.extend_from_slice(&self.sequence_number.to_be_bytes());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.ssrc.to_be_bytes());
    }

    fn advance(&mut self, samples: u32) {
        self.sequence_number = self.sequence_number.wrapping_add(1);
        self.timestamp = self.timestamp.wrapping_add(samples);
    }
}

/// Asynchronous AVDTP 1.3 Source session managing signaling and media transport channels.
pub struct AvdtpSession {
    sig_channel: Arc<L2capChannel>,
    media_channel: Arc<Mutex<Option<Arc<L2capChannel>>>>,
    next_tx_label: AtomicU8,
    pending: Arc<Mutex<HashMap<u8, oneshot::Sender<AvdtpSignal>>>>,
    state: Arc<RwLock<AvdtpStreamState>>,
    configured_codec: Arc<RwLock<Option<AudioCodec>>>,
    configured_remote_seid: Arc<RwLock<Option<u8>>>,
    latest_delay: Arc<RwLock<Option<DelayReportInfo>>>,
    delay_cb: Arc<RwLock<Option<DelayReportCallback>>>,
    delay_rx: Mutex<Option<mpsc::Receiver<DelayReportInfo>>>,
    rx_task: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for AvdtpSession {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.rx_task.try_lock() {
            if let Some(h) = guard.take() {
                h.abort();
            }
        }
    }
}

impl AvdtpSession {
    /// Start an AVDTP 1.3 Source session on an already-open AVDTP signaling `L2capChannel` (`PSM 0x0019`).
    pub fn new(
        sig_channel: L2capChannel,
        delay_callback: Option<DelayReportCallback>,
    ) -> Arc<Self> {
        let sig_channel = Arc::new(sig_channel);
        let media_channel = Arc::new(Mutex::new(None));
        let pending = Arc::new(Mutex::new(HashMap::new()));
        let state = Arc::new(RwLock::new(AvdtpStreamState::Idle));
        let configured_codec = Arc::new(RwLock::new(None));
        let configured_remote_seid = Arc::new(RwLock::new(None));
        let latest_delay = Arc::new(RwLock::new(None));
        let delay_cb = Arc::new(RwLock::new(delay_callback));
        let (delay_tx, delay_rx) = mpsc::channel(64);

        let task = spawn_avdtp_sig_loop(
            sig_channel.clone(),
            media_channel.clone(),
            pending.clone(),
            state.clone(),
            configured_codec.clone(),
            configured_remote_seid.clone(),
            latest_delay.clone(),
            delay_cb.clone(),
            delay_tx,
        );

        Arc::new(Self {
            sig_channel,
            media_channel,
            next_tx_label: AtomicU8::new(1),
            pending,
            state,
            configured_codec,
            configured_remote_seid,
            latest_delay,
            delay_cb,
            delay_rx: Mutex::new(Some(delay_rx)),
            rx_task: Mutex::new(Some(task)),
        })
    }

    /// Connect outbound AVDTP signaling (`PSM 0x0019`) via [`L2capManager`] and start an [`AvdtpSession`].
    pub async fn connect(
        l2cap: &Arc<L2capManager>,
        acl_handle: u16,
        delay_callback: Option<DelayReportCallback>,
    ) -> BtResult<Arc<Self>> {
        let sig = l2cap
            .open_channel(acl_handle, psm::AVDTP, DEFAULT_L2CAP_MTU)
            .await?;
        Ok(Self::new(sig, delay_callback))
    }

    /// Shut down the background AVDTP signaling task and wake any pending command waiters.
    pub async fn shutdown(&self) {
        if let Some(h) = self.rx_task.lock().await.take() {
            h.abort();
        }
        self.pending.lock().await.clear();
    }

    /// Register or replace the `DelayReport` callback.
    pub fn set_delay_callback(&self, cb: DelayReportCallback) {
        if let Ok(mut guard) = self.delay_cb.write() {
            *guard = Some(cb);
        }
    }

    /// Take the stream of received [`DelayReportInfo`] notifications.
    pub async fn take_delay_receiver(&self) -> Option<mpsc::Receiver<DelayReportInfo>> {
        self.delay_rx.lock().await.take()
    }

    /// Return the latest reported sink delay (`DelayReport`), if any.
    pub fn latest_delay(&self) -> Option<DelayReportInfo> {
        self.latest_delay.read().ok().and_then(|g| *g)
    }

    /// Current AVDTP stream state.
    pub fn state(&self) -> AvdtpStreamState {
        self.state
            .read()
            .map(|s| *s)
            .unwrap_or(AvdtpStreamState::Idle)
    }

    /// Return the currently configured audio codec, if any.
    pub fn configured_codec(&self) -> Option<AudioCodec> {
        self.configured_codec.read().ok().and_then(|g| *g)
    }

    /// Attach an already-opened AVDTP Media Transport `L2capChannel`.
    pub async fn attach_media_channel(&self, channel: L2capChannel) {
        *self.media_channel.lock().await = Some(Arc::new(channel));
    }

    /// AVDTP `Discover` (`0x01`) — enumerate remote Sink/Source Stream End-Points.
    pub async fn discover(&self) -> BtResult<Vec<SepInfo>> {
        let rsp = self.send_command(signals::DISCOVER, vec![]).await?;
        let seps = SepInfo::decode_list(&rsp.params);
        if let Ok(mut s) = self.state.write() {
            if *s == AvdtpStreamState::Idle {
                *s = AvdtpStreamState::Discovered;
            }
        }
        Ok(seps)
    }

    /// AVDTP `GetCapabilities` (`0x02`) for a remote SEID.
    pub async fn get_capabilities(&self, acp_seid: u8) -> BtResult<SepCapabilities> {
        let rsp = self
            .send_command(signals::GET_CAPABILITIES, vec![(acp_seid & 0x3F) << 2])
            .await?;
        SepCapabilities::parse(acp_seid, &rsp.params)
    }

    /// AVDTP 1.3 `GetAllCapabilities` (`0x0C`) for a remote SEID, automatically falling back
    /// to `GetCapabilities` (`0x02`) if rejected by an older sink.
    pub async fn get_all_capabilities(&self, acp_seid: u8) -> BtResult<SepCapabilities> {
        match self
            .send_command(signals::GET_ALL_CAPABILITIES, vec![(acp_seid & 0x3F) << 2])
            .await
        {
            Ok(rsp) => SepCapabilities::parse(acp_seid, &rsp.params),
            Err(BtError::Avdtp(_)) => {
                debug!(
                    acp_seid,
                    "GetAllCapabilities rejected; falling back to GetCapabilities"
                );
                self.get_capabilities(acp_seid).await
            }
            Err(e) => Err(e),
        }
    }

    /// AVDTP `SetConfiguration` (`0x03`) with Media Transport + Media Codec + optional Delay Reporting.
    pub async fn set_configuration(
        &self,
        acp_seid: u8,
        codec: AudioCodec,
        codec_cap: ServiceCapability,
        enable_delay_reporting: bool,
    ) -> BtResult<()> {
        let int_seid = codec.local_seid();
        let mut caps = vec![ServiceCapability::media_transport(), codec_cap];
        if enable_delay_reporting {
            caps.push(ServiceCapability::delay_reporting());
        }
        let encoded_caps = ServiceCapability::encode_list(&caps);
        let mut params = Vec::with_capacity(2 + encoded_caps.len());
        params.push((acp_seid & 0x3F) << 2);
        params.push((int_seid & 0x3F) << 2);
        params.extend_from_slice(&encoded_caps);

        self.send_command(signals::SET_CONFIGURATION, params)
            .await?;
        if let Ok(mut c) = self.configured_codec.write() {
            *c = Some(codec);
        }
        if let Ok(mut r) = self.configured_remote_seid.write() {
            *r = Some(acp_seid);
        }
        if let Ok(mut s) = self.state.write() {
            *s = AvdtpStreamState::Configured;
        }
        Ok(())
    }

    /// AVDTP `Open` (`0x06`) — transitions stream to Open state ready for media L2CAP channel.
    pub async fn open(&self, acp_seid: u8) -> BtResult<()> {
        self.send_command(signals::OPEN, vec![(acp_seid & 0x3F) << 2])
            .await?;
        if let Ok(mut s) = self.state.write() {
            *s = AvdtpStreamState::Open;
        }
        Ok(())
    }

    /// Convenience helper: send AVDTP `Open` (`0x06`) and immediately open the second `PSM 0x0019`
    /// L2CAP Media Transport channel via [`L2capManager`].
    pub async fn open_with_media(
        &self,
        l2cap: &Arc<L2capManager>,
        acp_seid: u8,
        media_mtu: u16,
    ) -> BtResult<()> {
        self.open(acp_seid).await?;
        let media = l2cap
            .open_channel(self.sig_channel.acl_handle(), psm::AVDTP, media_mtu)
            .await?;
        self.attach_media_channel(media).await;
        Ok(())
    }

    /// AVDTP `Start` (`0x07`) — begins (or resumes from Suspend) media streaming.
    pub async fn start(&self, acp_seid: u8) -> BtResult<()> {
        self.send_command(signals::START, vec![(acp_seid & 0x3F) << 2])
            .await?;
        if let Ok(mut s) = self.state.write() {
            *s = AvdtpStreamState::Streaming;
        }
        Ok(())
    }

    /// AVDTP `Suspend` (`0x09`) — pauses streaming (used for unworn AirPods standby).
    pub async fn suspend(&self, acp_seid: u8) -> BtResult<()> {
        self.send_command(signals::SUSPEND, vec![(acp_seid & 0x3F) << 2])
            .await?;
        if let Ok(mut s) = self.state.write() {
            *s = AvdtpStreamState::Suspended;
        }
        Ok(())
    }

    /// AVDTP `Close` (`0x08`) — closes stream and releases the attached media channel.
    pub async fn close(&self, acp_seid: u8) -> BtResult<()> {
        self.send_command(signals::CLOSE, vec![(acp_seid & 0x3F) << 2])
            .await?;
        if let Some(media) = self.media_channel.lock().await.take() {
            let _ = media.close().await;
        }
        if let Ok(mut s) = self.state.write() {
            *s = AvdtpStreamState::Closed;
        }
        Ok(())
    }

    /// AVDTP `Abort` (`0x0A`) — unconditionally resets stream state.
    pub async fn abort(&self, acp_seid: u8) -> BtResult<()> {
        let _ = self
            .send_command(signals::ABORT, vec![(acp_seid & 0x3F) << 2])
            .await;
        let media = self.media_channel.lock().await.take();
        if let Some(media) = media {
            let _ = media.close().await;
        }
        if let Ok(mut codec) = self.configured_codec.write() {
            *codec = None;
        }
        if let Ok(mut remote) = self.configured_remote_seid.write() {
            *remote = None;
        }
        if let Ok(mut s) = self.state.write() {
            *s = AvdtpStreamState::Idle;
        }
        Ok(())
    }

    /// Return the peer's receive MTU on the configured Media Transport channel.
    pub async fn media_outbound_mtu(&self) -> Option<usize> {
        self.media_channel
            .lock()
            .await
            .as_ref()
            .map(|channel| usize::from(channel.remote_mtu()))
    }

    /// Send an RTP-framed media packet over the Media Transport channel using the codec's
    /// appropriate ACL flushable policy (`true` for SBC/AAC, `false` for Apple AAC-ELD).
    pub async fn send_rtp_packet(&self, rtp_packet: &[u8], codec: AudioCodec) -> BtResult<()> {
        let media = {
            let guard = self.media_channel.lock().await;
            guard.as_ref().cloned().ok_or_else(|| {
                BtError::InvalidState("AVDTP media transport channel is not open".into())
            })?
        };
        media
            .send_with_flushable(rtp_packet, codec.is_flushable())
            .await
    }

    async fn send_command(&self, signal_id: u8, params: Vec<u8>) -> BtResult<AvdtpSignal> {
        let tx_label = self.next_tx_label.fetch_add(1, Ordering::Relaxed) & 0x0F;
        let (tx, rx) = oneshot::channel();
        self.pending.lock().await.insert(tx_label, tx);

        let sig = AvdtpSignal::new(tx_label, MessageType::Command, signal_id, params);
        if let Err(e) = self.sig_channel.send(&sig.to_bytes()).await {
            self.pending.lock().await.remove(&tx_label);
            return Err(e);
        }

        let rsp = match tokio::time::timeout(AVDTP_SIGNAL_TIMEOUT, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => {
                return Err(BtError::ChannelClosed(format!(
                    "AVDTP signal 0x{signal_id:02X} channel closed"
                )))
            }
            Err(_) => {
                self.pending.lock().await.remove(&tx_label);
                return Err(BtError::Timeout(format!(
                    "AVDTP signal 0x{signal_id:02X} timed out"
                )));
            }
        };

        match rsp.msg_type {
            MessageType::ResponseAccept => Ok(rsp),
            MessageType::ResponseReject => {
                let err_code = rsp.params.last().copied().unwrap_or(0xFF);
                Err(BtError::Avdtp(format!(
                    "AVDTP signal 0x{signal_id:02X} rejected with error 0x{err_code:02X}"
                )))
            }
            MessageType::GeneralReject => Err(BtError::Avdtp(format!(
                "AVDTP signal 0x{signal_id:02X} general reject"
            ))),
            MessageType::Command => Err(BtError::Avdtp(
                "unexpected AVDTP command in response waiter".into(),
            )),
        }
    }
}

fn local_source_seps() -> [SepInfo; 3] {
    [
        SepInfo {
            seid: AudioCodec::AppleAacEld.local_seid(),
            in_use: false,
            media_type: 0x00,
            is_sink: false,
        },
        SepInfo {
            seid: AudioCodec::Aac.local_seid(),
            in_use: false,
            media_type: 0x00,
            is_sink: false,
        },
        SepInfo {
            seid: AudioCodec::Sbc.local_seid(),
            in_use: false,
            media_type: 0x00,
            is_sink: false,
        },
    ]
}

fn local_sep_capabilities(seid: u8, include_delay_reporting: bool) -> Option<Vec<u8>> {
    let mut caps = vec![ServiceCapability::media_transport()];
    match seid {
        1 => caps.push(ServiceCapability::apple_aac_eld_stereo(320_000)),
        2 => {
            let mut aac = ServiceCapability::aac_codec(256_000, false);
            aac.data[2] |= AAC_MPEG4_LC;
            caps.push(aac);
        }
        3 => caps.push(ServiceCapability::sbc_codec(2, 53)),
        _ => return None,
    }
    if include_delay_reporting {
        caps.push(ServiceCapability::delay_reporting());
    }
    Some(ServiceCapability::encode_list(&caps))
}

#[allow(clippy::too_many_arguments)]
fn spawn_avdtp_sig_loop(
    sig_channel: Arc<L2capChannel>,
    media_channel: Arc<Mutex<Option<Arc<L2capChannel>>>>,
    pending: Arc<Mutex<HashMap<u8, oneshot::Sender<AvdtpSignal>>>>,
    state: Arc<RwLock<AvdtpStreamState>>,
    configured_codec: Arc<RwLock<Option<AudioCodec>>>,
    configured_remote_seid: Arc<RwLock<Option<u8>>>,
    latest_delay: Arc<RwLock<Option<DelayReportInfo>>>,
    delay_cb: Arc<RwLock<Option<DelayReportCallback>>>,
    delay_tx: mpsc::Sender<DelayReportInfo>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(raw) = sig_channel.recv().await {
            let sig = match AvdtpSignal::from_bytes(&raw) {
                Ok(s) => s,
                Err(e) => {
                    warn!("ignoring malformed AVDTP PDU: {e}");
                    continue;
                }
            };

            match sig.msg_type {
                MessageType::ResponseAccept
                | MessageType::ResponseReject
                | MessageType::GeneralReject => {
                    if let Some(tx) = pending.lock().await.remove(&sig.tx_label) {
                        let _ = tx.send(sig);
                    }
                }
                MessageType::Command => {
                    let rsp = handle_incoming_avdtp_command(
                        &sig,
                        &media_channel,
                        &state,
                        &configured_codec,
                        &configured_remote_seid,
                        &latest_delay,
                        &delay_cb,
                        &delay_tx,
                    )
                    .await;
                    if let Err(e) = sig_channel.send(&rsp.to_bytes()).await {
                        warn!("failed to send AVDTP response: {e}");
                        break;
                    }
                }
            }
        }
        pending.lock().await.clear();
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_incoming_avdtp_command(
    sig: &AvdtpSignal,
    media_channel: &Arc<Mutex<Option<Arc<L2capChannel>>>>,
    state: &Arc<RwLock<AvdtpStreamState>>,
    configured_codec: &Arc<RwLock<Option<AudioCodec>>>,
    configured_remote_seid: &Arc<RwLock<Option<u8>>>,
    latest_delay: &Arc<RwLock<Option<DelayReportInfo>>>,
    delay_cb: &Arc<RwLock<Option<DelayReportCallback>>>,
    delay_tx: &mpsc::Sender<DelayReportInfo>,
) -> AvdtpSignal {
    match sig.signal_id {
        signals::DISCOVER => {
            let mut params = Vec::with_capacity(6);
            for sep in local_source_seps() {
                params.extend_from_slice(&sep.to_bytes());
            }
            AvdtpSignal::new(
                sig.tx_label,
                MessageType::ResponseAccept,
                sig.signal_id,
                params,
            )
        }
        signals::GET_CAPABILITIES | signals::GET_ALL_CAPABILITIES => {
            let seid = sig.params.first().map(|b| (b >> 2) & 0x3F).unwrap_or(0);
            let include_dr = sig.signal_id == signals::GET_ALL_CAPABILITIES;
            if let Some(params) = local_sep_capabilities(seid, include_dr) {
                AvdtpSignal::new(
                    sig.tx_label,
                    MessageType::ResponseAccept,
                    sig.signal_id,
                    params,
                )
            } else {
                // BAD_ACP_SEID (0x12)
                AvdtpSignal::new(
                    sig.tx_label,
                    MessageType::ResponseReject,
                    sig.signal_id,
                    vec![0x12],
                )
            }
        }
        signals::DELAY_REPORT => {
            if sig.params.len() >= 3 {
                let seid = (sig.params[0] >> 2) & 0x3F;
                let tenths = u16::from_be_bytes([sig.params[1], sig.params[2]]);
                let info = DelayReportInfo::from_tenths_ms(seid, tenths);
                trace!(seid, delay_ms = info.delay_ms, "received AVDTP DelayReport");
                if let Ok(mut guard) = latest_delay.write() {
                    *guard = Some(info);
                }
                if let Ok(cb_guard) = delay_cb.read() {
                    if let Some(cb) = cb_guard.as_ref() {
                        cb(info);
                    }
                }
                let _ = delay_tx.try_send(info);
                AvdtpSignal::new(
                    sig.tx_label,
                    MessageType::ResponseAccept,
                    signals::DELAY_REPORT,
                    vec![],
                )
            } else {
                // BAD_LENGTH (0x11)
                AvdtpSignal::new(
                    sig.tx_label,
                    MessageType::ResponseReject,
                    signals::DELAY_REPORT,
                    vec![0x11],
                )
            }
        }
        signals::SET_CONFIGURATION => {
            if let Ok(mut s) = state.write() {
                *s = AvdtpStreamState::Configured;
            }
            AvdtpSignal::new(
                sig.tx_label,
                MessageType::ResponseAccept,
                sig.signal_id,
                vec![],
            )
        }
        signals::OPEN => {
            if let Ok(mut s) = state.write() {
                *s = AvdtpStreamState::Open;
            }
            AvdtpSignal::new(
                sig.tx_label,
                MessageType::ResponseAccept,
                sig.signal_id,
                vec![],
            )
        }
        signals::START => {
            if let Ok(mut s) = state.write() {
                *s = AvdtpStreamState::Streaming;
            }
            AvdtpSignal::new(
                sig.tx_label,
                MessageType::ResponseAccept,
                sig.signal_id,
                vec![],
            )
        }
        signals::SUSPEND => {
            if let Ok(mut s) = state.write() {
                *s = AvdtpStreamState::Suspended;
            }
            AvdtpSignal::new(
                sig.tx_label,
                MessageType::ResponseAccept,
                sig.signal_id,
                vec![],
            )
        }
        signals::CLOSE => {
            let _ = media_channel.lock().await.take();
            if let Ok(mut codec) = configured_codec.write() {
                *codec = None;
            }
            if let Ok(mut remote) = configured_remote_seid.write() {
                *remote = None;
            }
            if let Ok(mut s) = state.write() {
                *s = AvdtpStreamState::Closed;
            }
            AvdtpSignal::new(
                sig.tx_label,
                MessageType::ResponseAccept,
                sig.signal_id,
                vec![],
            )
        }
        signals::ABORT => {
            let _ = media_channel.lock().await.take();
            if let Ok(mut codec) = configured_codec.write() {
                *codec = None;
            }
            if let Ok(mut remote) = configured_remote_seid.write() {
                *remote = None;
            }
            if let Ok(mut s) = state.write() {
                *s = AvdtpStreamState::Idle;
            }
            AvdtpSignal::new(
                sig.tx_label,
                MessageType::ResponseAccept,
                sig.signal_id,
                vec![],
            )
        }
        _ => AvdtpSignal::new(
            sig.tx_label,
            MessageType::GeneralReject,
            sig.signal_id,
            vec![],
        ),
    }
}
