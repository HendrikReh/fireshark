use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use fireshark_core::{IcmpDetail, IcmpLayer, Layer, QuotedPacket};

use crate::{DecodeError, ipv4, ipv6, tcp, udp};

pub const IPV4_PROTOCOL: u8 = 1;
pub const IPV6_PROTOCOL: u8 = 58;
const MIN_HEADER_LEN: usize = 4;
const DETAIL_LEN: usize = 8;
const ADDRESS_LEN: usize = 16;

pub fn parse(bytes: &[u8], offset: usize, v6: bool) -> Result<Layer, DecodeError> {
    if bytes.len() < MIN_HEADER_LEN {
        return Err(DecodeError::Truncated {
            layer: "ICMP",
            offset: offset + bytes.len(),
        });
    }

    let type_ = bytes[0];
    let code = bytes[1];

    let detail = if bytes.len() >= DETAIL_LEN {
        Some(parse_detail(type_, v6, bytes))
    } else {
        None
    };

    Ok(Layer::Icmp(IcmpLayer {
        v6,
        type_,
        code,
        detail,
        quoted: parse_quoted(type_, v6, bytes),
    }))
}

/// Length of the header and the fields that `detail` describes, without options
/// and a quoted packet.
pub fn header_len(detail: Option<IcmpDetail>) -> usize {
    match detail {
        None => MIN_HEADER_LEN,
        Some(IcmpDetail::RouterAdvertisement { .. }) => ROUTER_ADVERTISEMENT_LEN,
        Some(
            IcmpDetail::NeighborSolicitation { .. } | IcmpDetail::NeighborAdvertisement { .. },
        ) => DETAIL_LEN + ADDRESS_LEN,
        Some(IcmpDetail::RouteRedirect { .. }) => DETAIL_LEN + 2 * ADDRESS_LEN,
        Some(_) => DETAIL_LEN,
    }
}

const ROUTER_ADVERTISEMENT_LEN: usize = 16;

fn parse_detail(type_: u8, v6: bool, bytes: &[u8]) -> IcmpDetail {
    let word_hi = u16::from_be_bytes([bytes[4], bytes[5]]);
    let word_lo = u16::from_be_bytes([bytes[6], bytes[7]]);
    let word = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let other = IcmpDetail::Other {
        rest_of_header: word,
    };

    // ICMPv6 numbers its messages differently (RFC 4443).
    match (type_, v6) {
        (0, false) | (129, true) => IcmpDetail::EchoReply {
            identifier: word_hi,
            sequence: word_lo,
        },
        (3, false) => IcmpDetail::DestinationUnreachable {
            next_hop_mtu: word_lo,
        },
        (5, false) => IcmpDetail::Redirect {
            gateway: Ipv4Addr::from(word),
        },
        (8, false) | (128, true) => IcmpDetail::EchoRequest {
            identifier: word_hi,
            sequence: word_lo,
        },
        (12, false) => IcmpDetail::ParameterProblem {
            pointer: u32::from(bytes[4]),
        },
        (2, true) => IcmpDetail::PacketTooBig { mtu: word },
        (4, true) => IcmpDetail::ParameterProblem { pointer: word },
        // A message that ends too early shows its first word, as before.
        (133..=137, true) => parse_discovery(type_, bytes).unwrap_or(other),
        _ => other,
    }
}

/// Parse a neighbor discovery message (RFC 4861).
fn parse_discovery(type_: u8, bytes: &[u8]) -> Option<IcmpDetail> {
    let address = |start: usize| {
        let octets: [u8; ADDRESS_LEN] = bytes.get(start..start + ADDRESS_LEN)?.try_into().ok()?;
        Some(Ipv6Addr::from(octets))
    };
    let options = |start: usize| bytes.get(start..).and_then(link_address);
    let flags = *bytes.get(4)?;
    Some(match type_ {
        133 => IcmpDetail::RouterSolicitation {
            link_address: options(DETAIL_LEN),
        },
        134 => {
            let fixed = bytes.get(..ROUTER_ADVERTISEMENT_LEN)?;
            IcmpDetail::RouterAdvertisement {
                hop_limit: fixed[4],
                managed: fixed[5] & 0x80 != 0,
                other_config: fixed[5] & 0x40 != 0,
                lifetime_seconds: u16::from_be_bytes([fixed[6], fixed[7]]),
                link_address: options(ROUTER_ADVERTISEMENT_LEN),
            }
        }
        135 => IcmpDetail::NeighborSolicitation {
            target: address(DETAIL_LEN)?,
            link_address: options(DETAIL_LEN + ADDRESS_LEN),
        },
        136 => IcmpDetail::NeighborAdvertisement {
            target: address(DETAIL_LEN)?,
            router: flags & 0x80 != 0,
            solicited: flags & 0x40 != 0,
            replaces: flags & 0x20 != 0,
            link_address: options(DETAIL_LEN + ADDRESS_LEN),
        },
        137 => IcmpDetail::RouteRedirect {
            next_hop: address(DETAIL_LEN)?,
            destination: address(DETAIL_LEN + ADDRESS_LEN)?,
        },
        _ => return None,
    })
}

/// Find the source or target link-layer address among the options. Each option
/// starts with a type and its length in units of 8 bytes.
fn link_address(mut options: &[u8]) -> Option<[u8; 6]> {
    while let [kind, units, ..] = *options {
        let len = usize::from(units) * 8;
        if len == 0 || len > options.len() {
            return None;
        }
        // Longer addresses belong to other kinds of link.
        if matches!(kind, 1 | 2) && len == 8 {
            return options[2..8].try_into().ok();
        }
        options = &options[len..];
    }
    None
}

/// Read the packet that an error message quotes. The quote is usually cut, so
/// what is missing is not a decode issue.
fn parse_quoted(type_: u8, v6: bool, bytes: &[u8]) -> Option<QuotedPacket> {
    let quote = match (type_, v6) {
        (3 | 4 | 5 | 11 | 12, false) | (1..=4, true) => bytes.get(DETAIL_LEN..)?,
        _ => return None,
    };
    let packet = if v6 {
        ipv6::parse(quote, 0)
    } else {
        ipv4::parse(quote, 0)
    }
    .ok()?;
    let (source, destination) = match packet.layer {
        Layer::Ipv4(ip) => (IpAddr::V4(ip.source), IpAddr::V4(ip.destination)),
        Layer::Ipv6(ip) => (IpAddr::V6(ip.source), IpAddr::V6(ip.destination)),
        _ => return None,
    };
    let ports = match (packet.protocol, packet.payload) {
        (tcp::IP_PROTOCOL | udp::IP_PROTOCOL, [a, b, c, d, ..])
            if !packet.is_non_initial_fragment =>
        {
            Some((u16::from_be_bytes([*a, *b]), u16::from_be_bytes([*c, *d])))
        }
        _ => None,
    };
    Some(QuotedPacket {
        source,
        destination,
        protocol: packet.protocol,
        ports,
    })
}
