//! Single-packet detail view: a layer tree with a color-coded hex dump, or JSON.

use std::io::{self, Write};
use std::path::Path;

use colored::Colorize;
use fireshark_core::{DecodedFrame, LayerSpan, TrackingPipeline, format_utc};
use fireshark_dissectors::CaptureDecoder;
use fireshark_file::CaptureReader;

use crate::color;
use crate::fields;
use crate::hexdump;
use crate::json::{IssueLocationJson, LayerJson, PacketDetailJson};
use crate::render;
use crate::viewer::Wire;

pub fn run(
    path: &Path,
    packet_number: usize,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if packet_number == 0 {
        return Err("packet number must be >= 1".into());
    }

    let reader = CaptureReader::open(path)?;
    let index = packet_number - 1;

    let decoded = TrackingPipeline::new(reader, CaptureDecoder::default())
        .nth(index)
        .ok_or_else(|| format!("packet {packet_number} not found (capture has fewer packets)"))?
        .map_err(|e| format!("decode error at packet {packet_number}: {e}"))?;

    if json {
        outln!(
            "{}",
            serde_json::to_string(&detail_json(&decoded, packet_number, Wire::Legacy))?
        );
        return Ok(());
    }
    render(decoded, packet_number)
}

pub(crate) fn detail_json(
    decoded: &DecodedFrame,
    packet_number: usize,
    wire: Wire,
) -> PacketDetailJson {
    let summary = decoded.summary();
    let packet = decoded.packet();
    PacketDetailJson {
        index: packet_number,
        frame: fireshark_backend::FrameReference::from_frame(decoded.frame()),
        timestamp: summary.timestamp.map(format_utc),
        protocol: summary.protocol,
        source: summary.source,
        destination: summary.destination,
        length: summary.length,
        original_length: decoded.frame().original_len(),
        stream_id: decoded.stream_id(),
        layers: packet
            .layers()
            .iter()
            .enumerate()
            .map(|(i, layer)| {
                let span = packet.spans().get(i);
                let mut fields = fields::layer_fields(layer);
                if i + 1 == packet.layers().len() {
                    fields.extend(fields::split_hello(packet));
                }
                if matches!(wire, Wire::Legacy) {
                    for field in &mut fields {
                        field.id = None;
                    }
                } else {
                    fields::identify_fallback(layer, &mut fields);
                }
                LayerJson {
                    name: layer.name(),
                    offset: span.map(|span| span.offset),
                    length: span.map(|span| span.len),
                    fields,
                }
            })
            .collect(),
        issues: packet
            .issues()
            .iter()
            .map(|issue| IssueLocationJson {
                kind: issue.kind().to_string(),
                offset: issue.offset(),
            })
            .collect(),
        bytes: hexdump::hex(decoded.frame().data()),
    }
}

pub(crate) fn render(
    decoded: DecodedFrame,
    packet_number: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut out = crate::output::stdout();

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
                // JSON leaves some terminal controls, such as DEL, as they are.
                let identity = serde_json::to_string(&identity)?;
                writeln!(w, "{role} {}", color::terminal_text(&identity))?;
            }
        }
    }
    writeln!(w, "─────────────────────────────────────────────────")
}

fn render_layer_tree<W: Write>(w: &mut W, decoded: &DecodedFrame) -> io::Result<()> {
    for layer in decoded.packet().layers() {
        render::render_layer(w, layer)?;
    }
    if let Some(note) = fields::split_hello(decoded.packet()) {
        writeln!(w, "    {}: {}", note.name, note.values.join(", "))?;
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
