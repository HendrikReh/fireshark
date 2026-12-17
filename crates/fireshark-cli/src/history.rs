use clap::Args;
use fireshark_backend::{
    AnalyzedCapture, DEFAULT_MAX_PACKETS, ProcessIdentity,
    history::{HistoryQuery, history},
};
use std::io::Write;
use std::path::PathBuf;

#[derive(Debug, Args)]
pub struct HistoryArgs {
    path: PathBuf,
    /// Exact captured process name
    #[arg(long)]
    process: Option<String>,
    #[arg(long)]
    pid: Option<u32>,
    /// App candidate derived from a recorded bundle path, without .app
    #[arg(long)]
    app: Option<String>,
    /// Restrict selectors to a captured role
    #[arg(long,value_parser=["direct","effective","either"])]
    role: Option<String>,
    #[arg(long)]
    section: Option<u32>,
    /// Section-local Process Information Block index
    #[arg(long)]
    process_index: Option<u32>,
    #[arg(long, default_value_t = 0)]
    offset: usize,
    /// Connection rows per page (1 to 1000)
    #[arg(long, default_value_t = 100)]
    limit: usize,
    #[arg(long,default_value_t=DEFAULT_MAX_PACKETS)]
    max_packets: usize,
    #[arg(long)]
    json: bool,
}

fn identity(info: &ProcessIdentity) -> String {
    match info {
        ProcessIdentity::Observed {
            name, pid, index, ..
        } => format!(
            "{:?} PID {pid} (index {index})",
            name.as_deref().unwrap_or("unnamed")
        ),
        ProcessIdentity::Missing => "unknown".into(),
        ProcessIdentity::Conflicting { indices } => format!("conflicting references {indices:?}"),
        ProcessIdentity::Unresolved { index } => format!("unresolved reference {index}"),
        ProcessIdentity::Invalid { .. } => "invalid reference".into(),
    }
}

pub fn run(args: HistoryArgs) -> Result<(), Box<dyn std::error::Error>> {
    let capture = AnalyzedCapture::open_with_limit(args.path, args.max_packets)?;
    let query = HistoryQuery {
        process: args.process,
        pid: args.pid,
        app: args.app,
        role: args.role,
        section: args.section,
        process_index: args.process_index,
        offset: Some(args.offset),
        limit: Some(args.limit),
    };
    let result = history(&capture, &query)?;
    let mut out = std::io::stdout().lock();
    if args.json {
        serde_json::to_writer(&mut out, &result)?;
        writeln!(out)?;
        return Ok(());
    }
    let c = &result.coverage;
    writeln!(
        out,
        "Process history · {} matching rows · {} of {} decoded frames attributed · {} ambiguous · {} skipped",
        result.total_connections,
        c.either_observed,
        c.decoded_frames,
        c.ambiguous_frames,
        c.skipped_frames
    )?;
    for row in result.connections {
        writeln!(
            out,
            "\n{}  {} → {}  · {} · section {} interface {} {:?} · stream {}",
            row.transport,
            row.first_source,
            row.first_destination,
            row.outcome.replace('_', " "),
            row.section_id,
            row.interface_id,
            row.interface_name.as_deref().unwrap_or("unnamed"),
            row.stream_id
                .map_or_else(|| "-".into(), |id| id.to_string())
        )?;
        writeln!(
            out,
            "  Process {} · effective {}",
            identity(&row.process),
            identity(&row.effective_process)
        )?;
        for (role, name) in [
            ("direct", row.app_candidate),
            ("effective", row.effective_app_candidate),
        ] {
            if let Some(name) = name {
                writeln!(out, "  App candidate ({role}) {name:?}")?;
            }
        }
        writeln!(
            out,
            "  Unix ns {} to {} · frames {:?}",
            row.first_seen_ns.as_deref().unwrap_or("?"),
            row.last_seen_ns.as_deref().unwrap_or("?"),
            row.frame_numbers
        )?;
        for (direction, t) in [
            ("in", row.inbound),
            ("out", row.outbound),
            ("unknown", row.unknown_direction),
        ] {
            writeln!(
                out,
                "  {direction}  {} packets · {} captured bytes · {} wire bytes",
                t.packets, t.captured_bytes, t.wire_bytes
            )?;
        }
        for d in row.dns_candidates {
            writeln!(
                out,
                "  DNS candidate {:?} for {} · frame {}",
                d.name, d.address, d.frame_number
            )?;
        }
        if row.dns_candidates_truncated {
            writeln!(out, "  Additional DNS candidates omitted")?;
        }
        for tls in row.tls {
            writeln!(
                out,
                "  TLS {} · SNI {:?} · ALPN {:?} · versions {:?} · frame {}",
                tls.hello,
                tls.sni.as_deref().unwrap_or("unavailable"),
                tls.alpn,
                tls.versions
                    .iter()
                    .map(|version| fireshark_core::tls_version_name(*version))
                    .collect::<Vec<_>>(),
                tls.frame_number
            )?;
        }
        for q in row.quic {
            writeln!(
                out,
                "  QUIC {} · version {:#010x} · DCID {} · SCID {} · frame {}",
                q.packet_type, q.version, q.destination_id, q.source_id, q.frame_number
            )?;
        }
    }
    Ok(())
}
