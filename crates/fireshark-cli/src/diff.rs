//! Capture comparison (diff) command.

use std::path::Path;

use fireshark_backend::{BackendKind, compare_stats};

use crate::color::terminal_text;
use crate::json::{DiffFileJson, DiffJson, HostDiffJson, PortDiffJson, ProtocolDiffJson};

pub fn run(
    path_a: &Path,
    path_b: &Path,
    backend: BackendKind,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let a = crate::stats::collect(path_a, backend)?;
    let b = crate::stats::collect(path_b, backend)?;
    let result = compare_stats(&a, &b);

    if json {
        let host = |(host, count)| HostDiffJson { host, count };
        let protocol = |(name, count)| ProtocolDiffJson { name, count };
        let port = |(port, count)| PortDiffJson { port, count };
        let diff = DiffJson {
            file_a: DiffFileJson {
                path: path_a.display().to_string(),
                packet_count: result.a_packet_count,
                stream_count: result.a_stream_count,
            },
            file_b: DiffFileJson {
                path: path_b.display().to_string(),
                packet_count: result.b_packet_count,
                stream_count: result.b_stream_count,
            },
            new_hosts: result.new_hosts.into_iter().map(host).collect(),
            missing_hosts: result.missing_hosts.into_iter().map(host).collect(),
            new_protocols: result.new_protocols.into_iter().map(protocol).collect(),
            missing_protocols: result.missing_protocols.into_iter().map(protocol).collect(),
            new_ports: result.new_ports.into_iter().map(port).collect(),
            missing_ports: result.missing_ports.into_iter().map(port).collect(),
        };
        crate::json::write_line(&diff)?;
    } else {
        let filename = |path: &Path| {
            path.file_name()
                .unwrap_or(path.as_os_str())
                .to_string_lossy()
                .into_owned()
        };
        let file_a_name = filename(path_a);
        let file_b_name = filename(path_b);
        println!("Capture Comparison");
        println!("{}", "\u{2500}".repeat(38));
        println!(
            "  File A: {}  ({} packets, {} streams)",
            terminal_text(&file_a_name),
            result.a_packet_count,
            result.a_stream_count
        );
        println!(
            "  File B: {}  ({} packets, {} streams)",
            terminal_text(&file_b_name),
            result.b_packet_count,
            result.b_stream_count
        );
        println!();

        let packet_delta = result.b_packet_count as i64 - result.a_packet_count as i64;
        let stream_delta = result.b_stream_count as i64 - result.a_stream_count as i64;
        println!("  Packet delta:   {:+}", packet_delta);
        println!("  Stream delta:   {:+}", stream_delta);

        print_counts("New hosts in B (not in A)", &result.new_hosts);
        print_counts("Missing hosts from A (not in B)", &result.missing_hosts);
        print_counts("New protocols in B", &result.new_protocols);
        print_counts("Missing protocols from A", &result.missing_protocols);
        print_counts("New ports in B", &result.new_ports);
        print_counts("Missing ports from A", &result.missing_ports);
    }
    Ok(())
}

fn print_counts(title: &str, entries: &[(impl std::fmt::Display, usize)]) {
    if !entries.is_empty() {
        println!("\n  {title}:");
        for (item, count) in entries {
            println!(
                "    {:<16}{count} packets",
                terminal_text(&item.to_string())
            );
        }
    }
}
