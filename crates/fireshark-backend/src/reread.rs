//! Decode one frame that was read again on its own, away from the frames before it.

use fireshark_core::{Frame, FrameDecoder, HelloPart, Layer, Packet};
use fireshark_dissectors::{CaptureDecoder, decode_frame};

/// Maximum number of earlier frames to read, excluding empty acknowledgements.
pub(crate) const HELLO_LOOKBACK: usize = 64;

/// What the sequential decoder observed. Values are part of SQLite schema 2.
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

/// Feed the decoder in file order, keeping only one frame's bytes at a time.
/// Schema 1 indexes lack the original observation.
pub(crate) fn decode_again<E>(
    frame: &Frame,
    expected: Option<Replay>,
    earlier: impl FnOnce(&mut CaptureDecoder) -> Result<(), E>,
) -> Result<Result<Packet, RereadError>, E> {
    if matches!(expected, Some(Replay::Ignore | Replay::Context)) {
        // In particular, do not rediscover a repeated QUIC hello that the
        // sequential decoder already reported on another frame.
        return Ok(decode_frame(frame).map_err(|_| RereadError::Decode));
    }
    if expected.is_none() {
        let Ok(packet) = CaptureDecoder::default().decode(frame) else {
            return Ok(Err(RereadError::Decode));
        };
        let may_continue = packet.tcp_payload().is_some()
            && (packet.hello_part().is_some()
                || matches!(packet.layers().last(), Some(Layer::Tcp(_))));
        if !may_continue && !packet.layers().iter().any(|l| matches!(l, Layer::Quic(_))) {
            return Ok(Ok(packet));
        }
    }
    let mut decoder = CaptureDecoder::default();
    earlier(&mut decoder)?;
    let Ok(packet) = decoder.decode(frame) else {
        return Ok(Err(RereadError::Decode));
    };
    if expected.is_some_and(|role| role != Replay::of(&packet)) {
        return Ok(Err(RereadError::Incomplete));
    }
    Ok(Ok(packet))
}
