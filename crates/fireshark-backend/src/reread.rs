//! Decode one frame that was read again on its own, away from the frames before it.

use fireshark_core::{
    Frame, FrameDecoder, HelloPart, Layer, LayerSpan, Packet, TlsClientHelloLayer,
    TlsServerHelloLayer,
};
use fireshark_dissectors::{CaptureDecoder, decode_frame};

/// What the sequential decoder observed. Values are part of SQLite schema 4.
/// Only the last three cases need the stateful decoder for their own detail.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Replay {
    Ignore = 0,
    Context = 1,
    Start = 2,
    End = 3,
    QuicHello = 4,
}

impl Replay {
    pub(crate) fn needs_fact(self) -> bool {
        matches!(self, Self::Start | Self::End | Self::QuicHello)
    }

    pub(crate) fn from_code(code: u8) -> Option<Self> {
        [
            Self::Ignore,
            Self::Context,
            Self::Start,
            Self::End,
            Self::QuicHello,
        ]
        .into_iter()
        .find(|&role| role as u8 == code)
    }

    pub(crate) fn of(packet: &Packet) -> Self {
        match packet.hello_part() {
            Some(HelloPart::Start) => return Self::Start,
            Some(HelloPart::End) => return Self::End,
            None => {}
        }
        for layer in packet.layers().iter().rev() {
            match layer {
                Layer::Quic(_) => {
                    return if matches!(packet.layers().last(), Some(Layer::TlsClientHello(_))) {
                        Self::QuicHello
                    } else {
                        Self::Context
                    };
                }
                // HelloJoiner also observes SYN and RST without data.
                Layer::Tcp(tcp)
                    if tcp.flags.syn || tcp.flags.rst || packet.tcp_payload().is_some() =>
                {
                    return Self::Context;
                }
                _ => {}
            }
        }
        Self::Ignore
    }
}

pub(crate) enum RereadError {
    Decode,
    Incomplete,
}

/// Only the changes made by HelloJoiner and QuicReader. Never serialize
/// Packet, the handshake bytes, or the decoder's reassembly buffers.
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) enum HelloFact {
    Start,
    Client(Box<TlsClientHelloLayer>, LayerSpan),
    Server(TlsServerHelloLayer, LayerSpan),
}

impl HelloFact {
    pub(crate) fn capture(packet: &Packet, role: Replay) -> Option<Self> {
        match role {
            Replay::Start => Some(Self::Start),
            Replay::End | Replay::QuicHello => {
                let span = *packet.spans().last()?;
                match packet.layers().last()? {
                    Layer::TlsClientHello(value) => {
                        Some(Self::Client(Box::new(value.clone()), span))
                    }
                    Layer::TlsServerHello(value) => Some(Self::Server(value.clone(), span)),
                    _ => None,
                }
            }
            Replay::Ignore | Replay::Context => None,
        }
    }
}

/// Restore only the recorded observation. A retransmitted QUIC Initial may
/// contain a full hello but the scan already attributed it to another frame.
pub(crate) fn restore(
    frame: &Frame,
    role: Replay,
    fact: Option<&HelloFact>,
) -> Result<Packet, RereadError> {
    use RereadError::Incomplete;
    if role.needs_fact() != fact.is_some() {
        return Err(Incomplete);
    }
    let mut packet = decode_frame(frame).map_err(|_| RereadError::Decode)?;
    let quic = matches!(packet.layers().last(), Some(Layer::Quic(_)));
    if let Some(fact) = fact {
        // With reordered TCP the segment carrying the *start* can also
        // complete the hello. Apply the same truncation handling as the scan.
        if !quic
            && matches!(
                packet.layers().last(),
                Some(Layer::TlsClientHello(_) | Layer::TlsServerHello(_))
            )
        {
            packet = CaptureDecoder::default()
                .decode(frame)
                .map_err(|_| Incomplete)?;
        }
        let completion = match fact {
            HelloFact::Start if role == Replay::Start => {
                if quic {
                    packet.start_quic_hello();
                }
                None
            }
            HelloFact::Client(client, span) if client.record_version.is_none() == quic => {
                Some((Layer::TlsClientHello(*client.clone()), *span))
            }
            HelloFact::Server(server, span) if !quic => {
                Some((Layer::TlsServerHello(server.clone()), *span))
            }
            _ => return Err(Incomplete),
        };
        if let Some((layer, span)) = completion {
            let outer = if quic {
                packet.spans().last().copied()
            } else {
                packet.tcp_payload()
            }
            .ok_or(Incomplete)?;
            if span.len == 0
                || span.offset < outer.offset
                || span
                    .offset
                    .checked_add(span.len)
                    .is_none_or(|end| end > outer.offset + outer.len)
            {
                return Err(Incomplete);
            }
            if quic {
                packet.finish_quic_hello(layer, span, role == Replay::End);
            } else {
                packet.finish_split_hello(layer, span);
            }
        }
    }
    if Replay::of(&packet) != role {
        return Err(Incomplete);
    }
    Ok(packet)
}
