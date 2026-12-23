//! IEEE 802.11 frames, with or without a Radiotap capture header.
//!
//! Header facts are typed. An unencrypted, unfragmented data frame continues
//! into the network dissectors. Decryption, fragment reassembly, management
//! frame contents and Radiotap radio metadata are left to tshark.

use fireshark_core::{DecodeIssue, Layer, LayerSpan, Packet, WifiLayer};

use crate::{DecodeError, DecodeProfile, network_packet};

/// LINKTYPE_IEEE802_11
pub const LINK_TYPE: u32 = 105;
/// LINKTYPE_IEEE802_11_RADIOTAP
pub const RADIOTAP_LINK_TYPE: u32 = 127;

const MANAGEMENT: u8 = 0;
const CONTROL: u8 = 1;
const DATA: u8 = 2;
const MIN_HEADER_LEN: usize = 24;
const FCS_LEN: usize = 4;
const SUBFRAME_HEADER_LEN: usize = 14;
const SNAP: [u8; 3] = [0xaa, 0xaa, 0x03];

/// Facts from the capture header that change how the frame is read.
#[derive(Default)]
struct Radiotap {
    len: usize,
    /// The frame ends with its frame check sequence.
    fcs: bool,
    /// The driver aligned the frame body to four bytes.
    padded: bool,
    bad_fcs: bool,
}

fn radiotap(bytes: &[u8]) -> Result<Radiotap, DecodeError> {
    const TSFT: u32 = 1;
    const FLAGS: u32 = 1 << 1;
    const MORE: u32 = 1 << 31;
    const SHORT: DecodeError = DecodeError::Malformed("Radiotap fields exceed the header length");

    let truncated = || DecodeError::Truncated {
        layer: "Radiotap",
        offset: bytes.len(),
    };
    let &[version, _, low, high, ..] = bytes else {
        return Err(truncated());
    };
    if version != 0 {
        return Err(DecodeError::Malformed("unsupported Radiotap version"));
    }
    let len = usize::from(u16::from_le_bytes([low, high]));
    let header = bytes.get(..len).ok_or_else(truncated)?;

    // A presence word announces another one with its top bit. The fields that
    // matter here come first, so only the first word describes them.
    let mut offset = 4;
    let mut first = None;
    loop {
        let word = header
            .get(offset..)
            .and_then(<[u8]>::first_chunk)
            .copied()
            .map(u32::from_le_bytes)
            .ok_or(SHORT)?;
        offset += 4;
        first.get_or_insert(word);
        if word & MORE == 0 {
            break;
        }
    }
    let present = first.unwrap_or_default();
    if present & TSFT != 0 {
        // Fields are aligned relative to the start of the Radiotap header.
        offset = offset.next_multiple_of(8) + 8;
    }
    let flags = if present & FLAGS != 0 {
        *header.get(offset).ok_or(SHORT)?
    } else {
        0
    };
    Ok(Radiotap {
        len,
        fcs: flags & 0x10 != 0,
        padded: flags & 0x20 != 0,
        bad_fcs: flags & 0x40 != 0,
    })
}

/// Parse the MAC header of `frame`, which begins at `start` in the capture
/// record. Returns the layer and the header length.
fn parse(frame: &[u8], start: usize) -> Result<(WifiLayer, usize), DecodeError> {
    let truncated = || DecodeError::Truncated {
        layer: "802.11",
        offset: start + frame.len(),
    };
    let address = |offset: usize| {
        frame
            .get(offset..)
            .and_then(<[u8]>::first_chunk::<6>)
            .copied()
            .ok_or_else(truncated)
    };
    let &[control, flags, ..] = frame else {
        return Err(truncated());
    };
    if control & 3 != 0 {
        return Err(DecodeError::Malformed(
            "unsupported 802.11 protocol version",
        ));
    }
    let (frame_type, subtype) = (control >> 2 & 3, control >> 4);
    // Extension frames, and control subtype 6, reuse the flag bits.
    let flags = if frame_type > DATA || (frame_type == CONTROL && subtype == 6) {
        0
    } else {
        flags
    };
    let mut layer = WifiLayer {
        frame_type,
        subtype,
        to_ds: flags & 1 != 0,
        from_ds: flags & 2 != 0,
        retry: flags & 8 != 0,
        protected: flags & 0x40 != 0,
        fragmented: false,
        aggregated: false,
        receiver: None,
        transmitter: None,
        destination: None,
        source: None,
        bssid: None,
        ether_type: None,
    };

    if frame_type > DATA {
        return Ok((layer, 2));
    }
    layer.receiver = Some(address(4)?);
    if frame_type == CONTROL {
        layer.destination = layer.receiver;
        // CTS, ACK, wrapped and unknown frames identify only the receiver.
        if !matches!(subtype, 2 | 4 | 5 | 8..=11 | 14 | 15) {
            return Ok((layer, 10));
        }
        layer.transmitter = Some(address(10)?);
        layer.source = layer.transmitter;
        layer.bssid = match subtype {
            10 => layer.receiver,
            14 | 15 => layer.transmitter,
            _ => None,
        };
        return Ok((layer, 16));
    }

    if frame.len() < MIN_HEADER_LEN {
        return Err(truncated());
    }
    layer.transmitter = Some(address(10)?);
    let third = Some(address(16)?);
    layer.fragmented = flags & 4 != 0 || frame[22] & 0x0f != 0;
    let order = flags & 0x80 != 0;
    let mut len = MIN_HEADER_LEN;
    if frame_type == MANAGEMENT {
        (layer.destination, layer.source, layer.bssid) = (layer.receiver, layer.transmitter, third);
        len += if order { 4 } else { 0 };
    } else {
        (layer.destination, layer.source, layer.bssid) = match (layer.to_ds, layer.from_ds) {
            (false, false) => (layer.receiver, layer.transmitter, third),
            (false, true) => (layer.receiver, third, layer.transmitter),
            (true, false) => (third, layer.transmitter, layer.receiver),
            (true, true) => {
                len += 6;
                (third, Some(address(MIN_HEADER_LEN)?), None)
            }
        };
        if subtype & 8 != 0 {
            let qos = *frame.get(len).ok_or_else(truncated)?;
            layer.aggregated = subtype & 4 == 0 && qos & 0x80 != 0;
            len += if order { 6 } else { 2 };
        }
    }
    if frame.len() < len {
        return Err(truncated());
    }
    Ok((layer, len))
}

/// Find the network payload of a data frame whose body starts at `offset`.
/// Returns the EtherType and payload range, or the offset where bytes ran out.
fn payload(
    bytes: &[u8],
    mut offset: usize,
    layer: &mut WifiLayer,
) -> Result<Option<(u16, std::ops::Range<usize>)>, usize> {
    let mut end = bytes.len();
    if layer.aggregated {
        // A packet has one layer chain, so follow only the first subframe.
        let header: &[u8; SUBFRAME_HEADER_LEN] = bytes
            .get(offset..)
            .and_then(<[u8]>::first_chunk)
            .ok_or(end)?;
        layer.destination = header.first_chunk().copied();
        layer.source = header[6..].first_chunk().copied();
        offset += SUBFRAME_HEADER_LEN;
        end = end.min(offset + usize::from(u16::from_be_bytes([header[12], header[13]])));
    }
    let llc = bytes.get(offset..end).unwrap_or_default();
    match llc.first_chunk::<8>() {
        // RFC 1042 encapsulation, or the 802.1H bridge tunnel variant.
        Some([0xaa, 0xaa, 0x03, 0, 0, 0 | 0xf8, high, low]) => {
            Ok(Some((u16::from_be_bytes([*high, *low]), offset + 8..end)))
        }
        None if llc.iter().zip(SNAP).all(|(a, b)| *a == b) => Err(end),
        // Spanning tree and other LLC protocols have no EtherType.
        _ => Ok(None),
    }
}

/// Decode a capture record. `missing` counts bytes lost to the snapshot length.
pub(crate) fn decode(
    bytes: &[u8],
    has_radiotap: bool,
    missing: usize,
    mut layers: Vec<Layer>,
    mut spans: Vec<LayerSpan>,
    profile: DecodeProfile,
) -> Result<Packet, DecodeError> {
    let capture = if has_radiotap {
        radiotap(bytes)?
    } else {
        Radiotap::default()
    };
    let start = capture.len;
    let bytes = if capture.fcs {
        // A shortened record lost its frame check sequence first.
        let end = bytes.len().saturating_sub(FCS_LEN.saturating_sub(missing));
        &bytes[..end.max(start)]
    } else {
        bytes
    };
    let (mut layer, len) = parse(&bytes[start..], start)?;
    let body = start
        + if capture.padded {
            len.next_multiple_of(4)
        } else {
            len
        };

    let mut issues = Vec::new();
    let mut network = None;
    if capture.bad_fcs {
        // Damaged bytes must not reach streams or audits as if they were sent.
        issues.push(DecodeIssue::checksum_mismatch(start));
    } else if layer.frame_type == DATA
        && layer.subtype & 4 == 0
        && !layer.protected
        && !layer.fragmented
    {
        match payload(bytes, body, &mut layer) {
            Ok(found) => network = found,
            Err(offset) => issues.push(DecodeIssue::truncated(offset)),
        }
    }

    layer.ether_type = network.as_ref().map(|(ether_type, _)| *ether_type);
    layers.push(Layer::Wifi(layer));
    // Like Ethernet, the span reaches the network payload, including LLC.
    spans.push(LayerSpan {
        offset: start,
        len: network
            .as_ref()
            .map_or(len, |(_, range)| range.start - start),
    });
    Ok(match network {
        Some((ether_type, range)) => network_packet(
            &bytes[range.clone()],
            ether_type,
            range.start,
            layers,
            spans,
            profile,
        ),
        None => Packet::with_spans(layers, issues, spans),
    })
}
