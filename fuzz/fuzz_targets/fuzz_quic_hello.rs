#![no_main]
//! The first QUIC packets are authenticated, so random bytes never get past the
//! decryption. This target encrypts the input like a client and splits it into
//! packets of a few connections.

use fireshark_core::{Frame, FrameDecoder};
use fireshark_dissectors::CaptureDecoder;
use libfuzzer_sys::fuzz_target;
use ring::aead::quic::{AES_128, HeaderProtectionKey};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Prk, Salt};

const SALTS: [[u8; 20]; 2] = [
    *b"\x38\x76\x2c\xf7\xf5\x59\x34\xb3\x4d\x17\x9a\xe6\xa4\xc8\x0c\xad\xcc\xbb\x7f\x0a",
    *b"\x0d\xed\xe3\xde\xf7\x00\xa6\xdb\x81\x93\x81\xbe\x6e\x26\x9d\xcb\xf9\xbd\x2e\xd9",
];

struct Length(usize);

impl KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand<const N: usize>(secret: &Prk, label: &str) -> [u8; N] {
    let head = [0, N as u8, 6 + label.len() as u8];
    let info = [&head[..], b"tls13 ", label.as_bytes(), &[0]];
    let mut out = [0; N];
    secret
        .expand(&info, Length(N))
        .unwrap()
        .fill(&mut out)
        .unwrap();
    out
}

/// One UDP datagram in an Ethernet frame.
fn datagram(second: bool, target: &[u8], source: u8, number: u8, content: &[u8]) -> Vec<u8> {
    let (first, version, prefix) = if second {
        (0xd0, 0x6b33_43cf_u32, "quicv2")
    } else {
        (0xc0, 1, "quic")
    };
    let initial = Salt::new(HKDF_SHA256, &SALTS[usize::from(second)]).extract(target);
    let client = Prk::new_less_safe(HKDF_SHA256, &expand::<32>(&initial, "client in"));
    let key: [u8; 16] = expand(&client, &format!("{prefix} key"));
    let mut nonce: [u8; 12] = expand(&client, &format!("{prefix} iv"));
    let protect: [u8; 16] = expand(&client, &format!("{prefix} hp"));

    let mut packet = vec![first];
    packet.extend(version.to_be_bytes());
    packet.push(target.len() as u8);
    packet.extend(target);
    packet.extend([1, source, 0]);
    let mut sealed = content.to_vec();
    sealed.resize(content.len().max(3), 0);
    packet.extend((0x4000 | (1 + sealed.len() as u16 + 16)).to_be_bytes());
    let at = packet.len();
    packet.push(number);
    nonce[11] ^= number;
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).unwrap());
    let nonce = Nonce::assume_unique_for_key(nonce);
    key.seal_in_place_append_tag(nonce, Aad::from(&packet), &mut sealed)
        .unwrap();
    packet.extend(sealed);
    let protect = HeaderProtectionKey::new(&AES_128, &protect).unwrap();
    let mask = protect.new_mask(&packet[at + 4..at + 20]).unwrap();
    packet[0] ^= mask[0] & 0x0f;
    packet[at] ^= mask[1];

    let mut frame = vec![0; 12];
    frame.extend([8, 0, 0x45, 0]);
    frame.extend((28 + packet.len() as u16).to_be_bytes());
    frame.extend([0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
    frame.extend([200, 0, 1, 187]);
    frame.extend((8 + packet.len() as u16).to_be_bytes());
    frame.extend([0, 0]);
    frame.extend(packet);
    frame
}

fuzz_target!(|data: &[u8]| {
    let mut decoder = CaptureDecoder::default();
    let mut rest = data;
    while let [choice, number, len, tail @ ..] = rest {
        let (content, tail) = tail.split_at(tail.len().min(usize::from(*len) * 5));
        rest = tail;
        let target = [choice >> 1 & 3; 8];
        let frame = datagram(choice & 1 == 1, &target, choice >> 3 & 1, *number, content);
        let frame = Frame::builder().data(frame).build().unwrap();
        let packet = decoder.decode(&frame).unwrap();
        // Every packet can be decrypted, so its header is always there.
        assert!(packet.layer_names().contains(&"QUIC"));
    }
});
