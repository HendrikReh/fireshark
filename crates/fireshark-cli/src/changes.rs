//! What each app does differently in the second of two recordings.

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use clap::Args;
use colored::Colorize;
use fireshark_backend::changes::{
    AppFacts, Change, ChangeKind, ChangeSearch, ChangeSide, ChangesQuery, Recording,
    RecordingFacts, changes,
};
use fireshark_backend::describe;
use fireshark_backend::services::ServiceEntry;

use crate::color::terminal_text;
use crate::services::{counted, describe_request, duration};
use crate::viewer::{Capability, Wire};

#[derive(Debug, Args)]
pub struct ChangesArgs {
    /// The earlier recording, a pcap or pcapng file
    before: PathBuf,
    /// The later recording
    after: PathBuf,
    /// Show only the changes of this app
    #[arg(long)]
    app: Option<String>,
    /// Match every word in the change description, kind, app, server, names or processes
    #[arg(long)]
    text: Option<String>,
    /// Keep a comparison open for the viewer. One JSON request per line.
    #[arg(long, hide = true, requires = "json", conflicts_with_all = ["app", "text", "ignore_new_servers", "offset"])]
    interactive: bool,
    #[arg(long, hide = true, requires = "interactive")]
    viewer: bool,
    /// Do not report new servers of this app. Browsers never report them. Can be repeated
    #[arg(long, value_name = "APP")]
    ignore_new_servers: Vec<String>,
    /// Changes to skip
    #[arg(long, default_value_t = 0)]
    offset: usize,
    /// Changes to show (1 to 1000)
    #[arg(long, default_value_t = 100)]
    limit: usize,
    /// Output one JSON object
    #[arg(long)]
    json: bool,
}

pub fn run(args: ChangesArgs) -> Result<(), Box<dyn std::error::Error>> {
    let wire = Wire::negotiate(args.viewer, Capability::Changes)?;
    let before = read(&args.before)?;
    let after = read(&args.after)?;
    if args.interactive {
        return serve(before, after, args.limit, wire);
    }
    let query = ChangesQuery {
        app: args.app,
        text: args.text,
        ignore_new_servers: Some(args.ignore_new_servers),
        offset: Some(args.offset),
        limit: Some(args.limit),
    };
    let list = changes(&before, &after, &query);

    let mut out = crate::output::stdout();
    if args.json {
        serde_json::to_writer(&mut out, &list)?;
        writeln!(out)?;
        return Ok(());
    }
    writeln!(out, "Before: {}", facts(&list.before))?;
    writeln!(out, "After:  {}", facts(&list.after))?;
    writeln!(
        out,
        "\n{}",
        match list.total_changes {
            0 if query.text.is_some() => "No matching changes".into(),
            0 => "No changes found".into(),
            count => counted(count, "change"),
        }
        .bold()
    )?;
    if !list.updated_apps.is_empty() {
        let apps = list.updated_apps.join(", ");
        writeln!(
            out,
            "Updated between the recordings: {}",
            terminal_text(&apps)
        )?;
    }
    for change in &list.changes {
        write_change(&mut out, change)?;
    }
    let shown = args.offset.saturating_add(list.changes.len());
    if !list.changes.is_empty() && shown < list.total_changes {
        writeln!(
            out,
            "\n{} not shown. Continue with --offset {shown}.",
            counted(list.total_changes - shown, "more change")
        )?;
    }

    let mut notes = list.limits;
    for (apps, which) in [
        (&list.apps_only_before, "first"),
        (&list.apps_only_after, "second"),
    ] {
        if !apps.is_empty() {
            notes.push(format!("Only in the {which} recording: {}", names(apps)));
        }
    }
    if !notes.is_empty() {
        writeln!(out, "\n{}", "Good to know".bold())?;
    }
    for note in &notes {
        writeln!(out, "  {}", terminal_text(note))?;
    }
    Ok(())
}

fn serve(
    before: Recording,
    after: Recording,
    limit: usize,
    wire: Wire,
) -> Result<(), Box<dyn std::error::Error>> {
    #[derive(serde::Deserialize)]
    struct Request {
        text: String,
        offset: usize,
    }

    let (first, search) = ChangeSearch::open(&before, &after, limit);
    drop((before, after));
    wire.reply(&first)?;
    drop(first);
    for line in io::stdin().lock().lines() {
        let request: Request = serde_json::from_str(&line?)?;
        let page = search.page(&request.text, request.offset, limit);
        wire.reply(&page)?;
    }
    Ok(())
}

fn read(path: &Path) -> Result<Recording, String> {
    let name = path.display();
    Recording::read(path, |packet, error| {
        errln!("warning: {name}: packet {packet}: {error}");
    })
    .map_err(|error| format!("{name}: {}", describe(&error)))
}

fn facts(facts: &RecordingFacts) -> String {
    let mut text = facts.first_seen.clone().unwrap_or("no time".into());
    for fact in [
        facts.duration_ms.map(duration),
        Some(counted(facts.packets, "packet")),
        Some(counted(facts.connections, "connection")),
    ]
    .into_iter()
    .flatten()
    {
        text.push_str(&format!(" · {fact}"));
    }
    text
}

fn names(apps: &[AppFacts]) -> String {
    let apps = apps.iter();
    apps.map(|a| format!("{} ({})", a.app, counted(a.connections, "connection")))
        .collect::<Vec<_>>()
        .join(", ")
}

fn write_change(out: &mut impl Write, change: &Change) -> io::Result<()> {
    let summary = terminal_text(&change.summary);
    writeln!(
        out,
        "\n{}",
        match change.kind {
            ChangeKind::ServerFails => summary.red(),
            _ => summary.yellow(),
        }
    )?;
    let mut facts = Vec::new();
    let other_names = change.names.iter();
    let other_names: Vec<_> = other_names
        .filter(|name| Some(*name) != change.server.as_ref())
        .map(|name| terminal_text(name))
        .collect();
    if !other_names.is_empty() {
        facts.push(format!("names: {}", other_names.join(", ")));
    }
    if change.inferred {
        facts.push("name inferred from DNS".into());
    }
    if !change.processes.is_empty() {
        let processes = change.processes.join(", ");
        facts.push(format!("processes: {}", terminal_text(&processes)));
    }
    if !facts.is_empty() {
        writeln!(out, "  {}", facts.join(" · "))?;
    }
    write_side(out, "before", &change.before)?;
    write_side(out, "after", &change.after)
}

fn write_side(out: &mut impl Write, when: &str, side: &ChangeSide) -> io::Result<()> {
    for entry in &side.evidence {
        write!(out, "  {when:<6} {}", describe_entry(entry))?;
        for failure in &entry.failures {
            write!(out, " · {}", terminal_text(&failure.to_string()).red())?;
        }
        writeln!(out)?;
    }
    let shown = side.evidence.len();
    let all = side.connections + side.lookups;
    if shown < all {
        writeln!(out, "  {when:<6} … {} more", all - shown)?;
    }
    Ok(())
}

/// Where to find the packets, and what they show.
fn describe_entry(entry: &ServiceEntry) -> String {
    let mut facts = vec![format!("frame {}", entry.first_frame)];
    facts.extend(entry.stream_id.map(|id| format!("stream {id}")));
    let name = entry.name.as_deref();
    let to = match &entry.lookup {
        Some(lookup) => lookup.record_type.as_ref().or(entry.server.as_ref()),
        None => entry.server.as_ref(),
    };
    facts.push(format!(
        "{} {}",
        entry.protocol,
        to.map_or("", String::as_str)
    ));
    facts.extend(name.map(|name| terminal_text(name).into_owned()));
    facts.push(counted(entry.packets, "packet"));
    facts.push(format!("{} bytes", entry.wire_bytes));
    facts.extend(entry.requests.first().map(|r| describe_request(r, name)));
    if entry.total_requests > 1 {
        facts.push(counted(entry.total_requests - 1, "more request"));
    }
    facts.join(" · ")
}
