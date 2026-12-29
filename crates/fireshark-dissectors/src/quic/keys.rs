//! Keys of the first packets that a client sends.
//!
//! They follow from the connection ID in the packet and a public number (RFC 9001
//! section 5.2, RFC 9369 section 3.3), so everyone on the way can read these
//! packets. All later packets have secret keys.

use std::ops::Range;

use ring::aead::quic::{AES_128, HeaderProtectionKey};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Prk, Salt};

use super::{Header, V2};

const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Where the part that protects the packet number starts, counted from the number.
const SAMPLE: Range<usize> = 4..20;

struct Length(usize);

impl KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand-Label with an empty context (RFC 8446 section 7.1).
fn expand<const N: usize>(secret: &Prk, label: &str) -> Option<[u8; N]> {
    let length = (N as u16).to_be_bytes();
    let name = [u8::try_from(6 + label.len()).ok()?];
    let info = [&length[..], &name, b"tls13 ", label.as_bytes(), &[0]];
    let mut out = [0; N];
    let okm = secret.expand(&info, Length(N)).ok()?;
    okm.fill(&mut out).ok()?;
    Some(out)
}

pub(super) struct Keys {
    packet: LessSafeKey,
    nonce: [u8; NONCE_LEN],
    header: HeaderProtectionKey,
}

impl Keys {
    /// For packets from the client to the server. `connection_id` is the
    /// destination of the first one.
    pub fn of_client(version: u32, connection_id: &[u8]) -> Option<Self> {
        let (salt, [key, nonce, header]) = match version {
            V2 => (SALT_V2, ["quicv2 key", "quicv2 iv", "quicv2 hp"]),
            _ => (SALT_V1, ["quic key", "quic iv", "quic hp"]),
        };
        let initial = Salt::new(HKDF_SHA256, &salt).extract(connection_id);
        let client: [u8; 32] = expand(&initial, "client in")?;
        let client = Prk::new_less_safe(HKDF_SHA256, &client);
        let key: [u8; 16] = expand(&client, key)?;
        let header: [u8; 16] = expand(&client, header)?;
        Some(Self {
            packet: LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).ok()?),
            nonce: expand(&client, nonce)?,
            header: HeaderProtectionKey::new(&AES_128, &header).ok()?,
        })
    }

    /// Decrypt a packet into `buffer` and return where its content is. `None` if
    /// the packet is damaged or has other keys.
    pub fn open(
        &self,
        packet: &[u8],
        header: &Header,
        buffer: &mut Vec<u8>,
    ) -> Option<Range<usize>> {
        let packet = packet.get(..header.end)?;
        let sample = packet.get(header.number_at..)?.get(SAMPLE)?;
        let [first, mask @ ..] = self.header.new_mask(sample).ok()?;
        buffer.clear();
        buffer.extend_from_slice(packet);
        buffer[0] ^= first & 0x0f;
        let number_len = usize::from(buffer[0] & 3) + 1;
        // The first packets have small numbers, so none of them is shortened.
        let mut nonce = self.nonce;
        let content_at = header.number_at + number_len;
        let number = buffer[header.number_at..content_at].iter_mut();
        let nonce_end = nonce[NONCE_LEN - number_len..].iter_mut();
        for ((byte, mask), nonce) in number.zip(mask).zip(nonce_end) {
            *byte ^= mask;
            *nonce ^= *byte;
        }
        let (visible, content) = buffer.split_at_mut(content_at);
        let nonce = Nonce::assume_unique_for_key(nonce);
        let opened = self
            .packet
            .open_in_place(nonce, Aad::from(&*visible), content);
        opened
            .ok()
            .map(|content| content_at..content_at + content.len())
    }
}
