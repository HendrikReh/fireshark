//! Linux "cooked" headers, written by `tcpdump -i any`. They replace the real
//! link header, which differs between the interfaces of such a capture.

use fireshark_core::SllLayer;

use crate::DecodeError;

/// LINKTYPE_LINUX_SLL
pub const LINK_TYPE: u32 = 113;
/// LINKTYPE_LINUX_SLL2, which adds the interface index.
pub const V2_LINK_TYPE: u32 = 276;

const HEADER_LEN: usize = 16;
const V2_HEADER_LEN: usize = 20;

/// Return the layer, the EtherType of the payload and the header length. Some
/// devices give the protocol field another meaning, so they have no EtherType.
pub fn parse(bytes: &[u8], v2: bool) -> Result<(SllLayer, Option<u16>, usize), DecodeError> {
    const FRAME_RELAY: u16 = 770;
    const RADIOTAP: u16 = 803;
    const NETLINK: u16 = 824;

    let truncated = || DecodeError::Truncated {
        layer: "Linux cooked",
        offset: bytes.len(),
    };
    let half = |high, low| u16::from_be_bytes([high, low]);
    let (layer, address_len, address, len) = if v2 {
        let &[
            p0,
            p1,
            _,
            _,
            i0,
            i1,
            i2,
            i3,
            d0,
            d1,
            packet_type,
            n,
            ref address @ ..,
        ] = bytes.first_chunk::<V2_HEADER_LEN>().ok_or_else(truncated)?;
        let layer = SllLayer {
            packet_type: u16::from(packet_type),
            device_type: half(d0, d1),
            source: None,
            protocol: half(p0, p1),
            interface_index: Some(u32::from_be_bytes([i0, i1, i2, i3])),
        };
        (layer, u16::from(n), *address, V2_HEADER_LEN)
    } else {
        let &[t0, t1, d0, d1, n0, n1, ref address @ .., p0, p1] =
            bytes.first_chunk::<HEADER_LEN>().ok_or_else(truncated)?;
        let address: [u8; 8] = *address;
        let layer = SllLayer {
            packet_type: half(t0, t1),
            device_type: half(d0, d1),
            source: None,
            protocol: half(p0, p1),
            interface_index: None,
        };
        (layer, half(n0, n1), address, HEADER_LEN)
    };
    let layer = SllLayer {
        source: (address_len == 6)
            .then(|| address.first_chunk().copied())
            .flatten(),
        ..layer
    };
    let ether_type = layer
        .ether_type()
        .filter(|_| !matches!(layer.device_type, FRAME_RELAY | RADIOTAP | NETLINK));
    Ok((layer, ether_type, len))
}
