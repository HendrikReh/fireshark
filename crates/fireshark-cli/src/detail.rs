//! Single-packet detail view with decoded layer tree and color-coded hex dump.

use std::io::{self, Write};
use std::path::Path;

use colored::Colorize;
use fireshark_core::{DecodedFrame, LayerSpan, Pipeline, format_utc};
use fireshark_dissectors::CaptureDecoder;
use fireshark_file::CaptureReader;

use crate::hexdump;
use crate::render;

pub fn run(path: &Path, packet_number: usize) -> Result<(), Box<dyn std::error::Error>> {
    if packet_number == 0 {
        return Err("packet number must be >= 1".into());
    }

    let reader = CaptureReader::open(path)?;
    let index = packet_number - 1;

    let decoded = Pipeline::new(reader, CaptureDecoder)
        .nth(index)
        .ok_or_else(|| format!("packet {packet_number} not found (capture has fewer packets)"))?
        .map_err(|e| format!("decode error at packet {packet_number}: {e}"))?;

    render(decoded, packet_number)
}

pub(crate) fn render(
    decoded: DecodedFrame,
    packet_number: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let stdout = io::stdout();
    let mut out = stdout.lock();

    render_header(&mut out, &decoded, packet_number)?;
    render_layer_tree(&mut out, &decoded)?;

    let span_colors: Vec<(LayerSpan, &str)> = decoded
        .packet()
        .layers()
        .iter()
        .zip(decoded.packet().spans())
        .map(|(layer, span)| (*span, layer.name()))
        .collect();
    hexdump::render(&mut out, decoded.frame().data(), &span_colors)?;

    Ok(())
}

fn render_header<W: Write>(
    w: &mut W,
    decoded: &DecodedFrame,
    packet_number: usize,
) -> io::Result<()> {
    let len = decoded.frame().captured_len();
    let ts = match decoded.frame().timestamp() {
        Some(d) => format_utc(d),
        None => String::from("-"),
    };
    writeln!(w, "Packet {packet_number} · {len} bytes · {ts}")?;
    if let Some(origin) = decoded.frame().origin() {
        writeln!(
            w,
            "Section {} · interface {} · record offset {} · {} wire bytes",
            origin.section_id,
            origin.interface_id,
            origin.record_offset,
            decoded.frame().original_len()
        )?;
    }
    if let Some(frame) = fireshark_backend::FrameReference::from_frame(decoded.frame()) {
        for (role, identity) in [
            ("Process", frame.process),
            ("Effective process", frame.effective_process),
        ] {
            if identity != fireshark_backend::ProcessIdentity::Missing {
                writeln!(w, "{role} {}", serde_json::to_string(&identity)?)?;
            }
        }
    }
    writeln!(w, "─────────────────────────────────────────────────")
}

fn render_layer_tree<W: Write>(w: &mut W, decoded: &DecodedFrame) -> io::Result<()> {
    for layer in decoded.packet().layers() {
        render::render_layer(w, layer)?;
    }
    for issue in decoded.packet().issues() {
        writeln!(
            w,
            "{} {} at offset {}",
            "⚠".red(),
            issue.kind(),
            issue.offset()
        )?;
    }
    Ok(())
}
