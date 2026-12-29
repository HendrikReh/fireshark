//! Decode one frame that was read again on its own, away from the frames before it.

use fireshark_core::{Frame, FrameDecoder, Layer, Packet};
use fireshark_dissectors::{CaptureDecodeError, CaptureDecoder};

/// Frames of the same connection to decode first when a TLS hello may be split
/// or its keys may come from an earlier packet.
pub(crate) const HELLO_LOOKBACK: usize = 64;

/// `earlier` reads up to [`HELLO_LOOKBACK`] frames that precede this one in its
/// connection, in file order. It is called only when they can change the result.
/// The inner error means that the frame itself cannot be decoded.
pub(crate) fn decode_again<E>(
    frame: &Frame,
    earlier: impl FnOnce() -> Result<Vec<Frame>, E>,
) -> Result<Result<Packet, CaptureDecodeError>, E> {
    let mut decoder = CaptureDecoder::default();
    let packet = match decoder.decode(frame) {
        Ok(packet) => packet,
        Err(error) => return Ok(Err(error)),
    };
    // A segment without a protocol of its own may complete a split hello,
    // and so may its start if the segments were recorded out of order.
    let may_continue = packet.tcp_payload().is_some()
        && (packet.hello_part().is_some() || matches!(packet.layers().last(), Some(Layer::Tcp(_))));
    // A hello in QUIC is also not shown again when the client repeats it.
    let quic = packet.layers().iter().any(|l| matches!(l, Layer::Quic(_)));
    if !may_continue && !quic {
        return Ok(Ok(packet));
    }
    let mut decoder = CaptureDecoder::default();
    for frame in earlier()? {
        let _ = decoder.decode(&frame);
    }
    Ok(decoder.decode(frame))
}
