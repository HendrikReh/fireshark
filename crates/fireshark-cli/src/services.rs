//! Packets grouped by service: who talked to what, how much, and what failed.

use std::io::{self, Write};
use std::path::PathBuf;

use clap::{Args, ValueEnum};
use colored::Colorize;
use fireshark_backend::services::{
    EntryKind, Failure, FailureKind, GroupBy, GroupKind, HttpExchange, NameSource, Selection,
    ServiceEntry, ServiceGroup, ServiceQuery, Services, SortBy,
};
use fireshark_core::{PipelineError, TrackingPipeline};
use fireshark_dissectors::CaptureDecoder;
use fireshark_file::CaptureReader;

use crate::color::{protocol_color, terminal_text};

#[derive(Debug, Args)]
pub struct ServicesArgs {
    /// Path to a pcap or pcapng capture file
    path: PathBuf,
    /// Group by service, or by the app that caused the traffic if the capture names processes
    #[arg(long, value_enum, default_value_t = By::Service)]
    by: By,
    /// Order of the groups: first packet, name, most bytes or longest duration
    #[arg(long, value_enum, default_value_t = Sort::First)]
    sort: Sort,
    /// Show only connections and lookups that failed
    #[arg(long)]
    failures: bool,
    /// Show only the group with this name
    #[arg(long)]
    name: Option<String>,
    /// Display filter expression. A connection is shown if one of its packets matches
    #[arg(short = 'f', long = "filter")]
    filter: Option<String>,
    /// Groups to skip
    #[arg(long, default_value_t = 0)]
    offset: usize,
    /// Groups to show (1 to 1000)
    #[arg(long, default_value_t = 50)]
    limit: usize,
    /// Connections and lookups to skip in each group
    #[arg(long, default_value_t = 0)]
    entry_offset: usize,
    /// Connections and lookups to show in each group (1 to 1000)
    #[arg(long, default_value_t = 10)]
    entry_limit: usize,
    /// Output one JSON object
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum By {
    Service,
    App,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Sort {
    First,
    Name,
    Bytes,
    Duration,
}

pub fn run(args: ServicesArgs) -> Result<(), Box<dyn std::error::Error>> {
    let query = ServiceQuery {
        by: Some(match args.by {
            By::Service => GroupBy::Service,
            By::App => GroupBy::App,
        }),
        sort: Some(match args.sort {
            Sort::First => SortBy::First,
            Sort::Name => SortBy::Name,
            Sort::Bytes => SortBy::Bytes,
            Sort::Duration => SortBy::Duration,
        }),
        failures: Some(args.failures),
        name: args.name,
        offset: Some(args.offset),
        limit: Some(args.limit),
        entry_offset: Some(args.entry_offset),
        entry_limit: Some(args.entry_limit),
    };
    let filter = args
        .filter
        .as_deref()
        .map(fireshark_filter::compile_known)
        .transpose()?;
    let mut services = Services::default();
    let mut selection = Selection::new(filter.as_ref());
    let reader = CaptureReader::open(&args.path)?;
    for (index, frame) in TrackingPipeline::new(reader, CaptureDecoder::default()).enumerate() {
        match frame {
            Ok(frame) => {
                let entry = services.observe(&frame);
                selection.observe(&frame, entry);
            }
            Err(PipelineError::Frame(error)) => return Err(error.into()),
            Err(error) => {
                services.skipped_frames += 1;
                errln!("warning: packet {}: {error}", index + 1);
            }
        }
    }
    let list = services.list(&query, selection.entries());

    let mut out = crate::output::stdout();
    if args.json {
        serde_json::to_writer(&mut out, &list)?;
        writeln!(out)?;
        return Ok(());
    }
    if matches!(args.by, By::App) && !list.has_apps {
        writeln!(out, "This capture does not name any processes.")?;
    }
    writeln!(
        out,
        "{} in a capture of {}",
        counted(list.total_groups, "group"),
        counted(list.packets, "packet")
    )?;
    for group in &list.groups {
        write_group(&mut out, group, &query)?;
    }
    let shown = args.offset.saturating_add(list.groups.len());
    if !list.groups.is_empty() && shown < list.total_groups {
        writeln!(
            out,
            "\n{} not shown. Continue with --offset {shown}.",
            counted(list.total_groups - shown, "more group")
        )?;
    }
    Ok(())
}

fn counted(count: usize, noun: &str) -> String {
    format!("{count} {noun}{}", if count == 1 { "" } else { "s" })
}

fn duration(milliseconds: f64) -> String {
    if milliseconds >= 1_000.0 {
        format!("{:.3} s", milliseconds / 1_000.0)
    } else {
        format!("{milliseconds:.1} ms")
    }
}

fn write_group(out: &mut impl Write, group: &ServiceGroup, query: &ServiceQuery) -> io::Result<()> {
    write!(out, "\n{}", terminal_text(&group.name).bold())?;
    if group.inferred {
        write!(out, " (inferred from DNS)")?;
    }
    if !group.candidates.is_empty() {
        let names: Vec<_> = group.candidates.iter().map(|n| terminal_text(n)).collect();
        let more = if group.candidates_truncated {
            ", …"
        } else {
            ""
        };
        write!(
            out,
            " (possible names from DNS: {}{more})",
            names.join(", ")
        )?;
    }
    let mut facts = Vec::new();
    if group.connections > 0 {
        facts.push(counted(group.connections, "connection"));
    }
    if group.lookups > 0 {
        facts.push(counted(group.lookups, "lookup"));
    }
    facts.push(counted(group.packets, "packet"));
    facts.push(format!("{} bytes", group.wire_bytes));
    facts.extend(group.duration_ms.filter(|ms| *ms > 0.0).map(duration));
    facts.extend(group.first_seen.as_ref().map(|at| format!("from {at}")));
    writeln!(out, "\n  {}", facts.join(" · "))?;
    if group.failed > 0 {
        writeln!(out, "  {}", format!("{} failed", group.failed).red())?;
    }
    for entry in &group.entries {
        write_entry(out, entry, group)?;
    }
    let shown = query.entry_offset.unwrap_or_default() + group.entries.len();
    if shown < group.total_entries {
        writeln!(
            out,
            "  … {} more. Use --name with --entry-offset or --entry-limit.",
            group.total_entries - shown
        )?;
    }
    Ok(())
}

fn write_entry(out: &mut impl Write, entry: &ServiceEntry, group: &ServiceGroup) -> io::Result<()> {
    let protocol = format!("{:<8}", entry.protocol);
    // Versions of TLS share a color.
    let family = entry.protocol.split(' ').next().unwrap_or_default();
    write!(out, "  {}", protocol.color(protocol_color(family)))?;
    if let (Some(client), Some(server)) = (&entry.client, &entry.server) {
        write!(out, " {client} → {server}")?;
    }
    let mut facts = Vec::new();
    match (&entry.lookup, &entry.name) {
        (Some(lookup), name) => {
            let name = terminal_text(name.as_deref().unwrap_or("(no name)"));
            let kind = lookup.record_type.as_deref().unwrap_or("?");
            let answers: Vec<_> = lookup.answers.iter().map(|a| terminal_text(a)).collect();
            let answers = match answers.is_empty() {
                true => String::new(),
                false => format!(" = {}", answers.join(", ")),
            };
            facts.push(format!("{kind} {name}{answers}"));
            facts.extend(lookup.response_ms.map(duration));
        }
        (None, Some(name)) if group.name != *name => facts.push(terminal_text(name).into_owned()),
        _ => {}
    }
    // The heading says so if it is true for the whole group.
    if entry.name_source == Some(NameSource::Dns) && !group.inferred {
        facts.push("name inferred from DNS".into());
    }
    if let Some(app) = &entry.app
        && !matches!(group.kind, GroupKind::App)
    {
        facts.push(format!("app {}", terminal_text(app)));
    }
    facts.push(counted(entry.packets, "packet"));
    if entry.kind != EntryKind::Lookup {
        facts.push(format!("{} bytes", entry.wire_bytes));
        facts.extend(entry.duration_ms.filter(|ms| *ms > 0.0).map(duration));
    }
    facts.push(match entry.stream_id {
        Some(id) => format!("stream {id}"),
        None => format!("frame {}", entry.first_frame),
    });
    if entry.reset {
        facts.push("reset later".into());
    }
    write!(out, "  {}", facts.join(" · "))?;
    for failure in &entry.failures {
        write!(out, " · {}", describe(failure).red())?;
    }
    writeln!(out)?;
    for request in &entry.requests {
        writeln!(
            out,
            "           {}",
            describe_request(request, entry.name.as_deref())
        )?;
    }
    if entry.total_requests > entry.requests.len() {
        let more = entry.total_requests - entry.requests.len();
        writeln!(out, "           … {}", counted(more, "more request"))?;
    }
    Ok(())
}

fn describe(failure: &Failure) -> String {
    let detail = || terminal_text(failure.detail.as_deref().unwrap_or("error"));
    match failure.kind {
        FailureKind::Refused => "connection refused".into(),
        FailureKind::NoReply => "no reply recorded".into(),
        FailureKind::Unreachable => "unreachable".into(),
        FailureKind::DnsError => format!("DNS: {}", detail()),
        FailureKind::HttpError => format!("HTTP {}", detail()),
    }
}

/// `name` is the server name of the connection.
fn describe_request(request: &HttpExchange, name: Option<&str>) -> String {
    let mut text = match (&request.method, &request.uri) {
        (Some(method), uri) => format!("{method} {}", uri.as_deref().unwrap_or_default()),
        _ => "(request not recorded)".into(),
    };
    // One connection to a proxy carries requests for several hosts.
    let same = |host: &str, name| {
        let host = host.to_ascii_lowercase();
        let rest = host.strip_prefix(name);
        rest.is_some_and(|rest| rest.is_empty() || rest.starts_with(':') || rest == ".")
    };
    if let (Some(host), Some(name)) = (&request.host, name)
        && !same(host, name)
    {
        text.push_str(&format!(" (host {host})"));
    }
    match request.status {
        Some(status) => text.push_str(&format!(" → {status}")),
        None => text.push_str(" → no response recorded"),
    }
    if let Some(time) = request.response_ms {
        text.push_str(&format!(" · {}", duration(time)));
    }
    terminal_text(&text).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_show_a_host_that_is_not_the_name_of_the_connection() {
        let line = |host: &str, name| {
            let request = HttpExchange {
                method: Some("GET".into()),
                host: Some(host.into()),
                uri: Some("/".into()),
                status: Some(200),
                response_ms: None,
            };
            describe_request(&request, name)
        };
        for same in ["a.example", "A.Example", "a.example:8080", "a.example."] {
            assert_eq!(line(same, Some("a.example")), "GET / → 200");
        }
        let other = "GET / (host a.example.org) → 200";
        assert_eq!(line("a.example.org", Some("a.example")), other);
        // Without a name, the title is the address that the host repeats.
        assert_eq!(line("192.0.2.1", None), "GET / → 200");
    }
}
