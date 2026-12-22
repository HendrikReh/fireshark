use crate::DecodeError;

/// LINKTYPE_PPP. The address and control bytes are optional.
pub const LINK_TYPE: u32 = 9;
/// LINKTYPE_PPP_HDLC, which always starts with the address and control bytes.
pub const HDLC_LINK_TYPE: u32 = 50;

const ADDRESS_CONTROL: [u8; 2] = [0xff, 0x03];
const IPV4: u16 = 0x0021;
const IPV6: u16 = 0x0057;

/// Return the EtherType of an IP payload and the header length. Control
/// protocols such as LCP have no EtherType.
pub fn parse(bytes: &[u8]) -> Result<(Option<u16>, usize), DecodeError> {
    let start = if bytes.starts_with(&ADDRESS_CONTROL) {
        ADDRESS_CONTROL.len()
    } else {
        0
    };
    // Protocol numbers end in an odd byte, so an odd first byte means that
    // the leading zero byte was compressed away (RFC 1661 section 6.5).
    let (protocol, len) = match bytes[start..] {
        [low, ..] if low & 1 == 1 => (u16::from(low), 1),
        [high, low, ..] => (u16::from_be_bytes([high, low]), 2),
        _ => {
            return Err(DecodeError::Truncated {
                layer: "PPP",
                offset: bytes.len(),
            });
        }
    };
    let ether_type = match protocol {
        IPV4 => Some(crate::ipv4::ETHER_TYPE),
        IPV6 => Some(crate::ipv6::ETHER_TYPE),
        _ => None,
    };
    Ok((ether_type, start + len))
}
