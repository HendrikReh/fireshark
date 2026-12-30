//! Keeps one capture open for the Mac app.
//!
//! After the overview, each JSON line on standard input gets one JSON line on
//! standard output, in the same order. The end of the input ends the session.

use std::io::BufRead;
use std::path::Path;

use fireshark_backend::browse::services::Options;
use fireshark_backend::browse::{Browser, PacketRow, Query};
use fireshark_core::format_utc;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::detail::detail_json;
use crate::json::PacketJson;
use crate::viewer::{Capability, Wire};

const MAX_ROWS: usize = 1_000;

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Request {
    /// Make a list of matching packets.
    Find(Query),
    /// Read part of that list.
    Rows { offset: usize, limit: usize },
    /// Group what the packets of the list belong to, and find the entries of some
    /// packets in it.
    Services {
        #[serde(default)]
        options: Options,
        #[serde(default)]
        locate: Vec<u32>,
    },
    /// Read some of these groups.
    Groups { offset: usize, limit: usize },
    /// Read some entries of one of them.
    Entries {
        group: usize,
        offset: usize,
        limit: usize,
    },
    /// Decode one packet, by its number in the file.
    Detail(u32),
}

pub fn run(path: &Path, viewer: bool) -> Result<(), Box<dyn std::error::Error>> {
    let wire = Wire::negotiate(viewer, Capability::Browse)?;
    let mut browser = Browser::open(path, |progress| {
        wire.reply(&json!({ "progress": progress }))
    })?;
    wire.reply(&json!({ "overview": browser.overview() }))?;
    for line in std::io::stdin().lock().lines() {
        let reply = answer(&mut browser, &line?, wire)
            .unwrap_or_else(|error| json!({ "error": error.to_string() }));
        wire.reply(&reply)?;
    }
    Ok(())
}

fn answer(
    browser: &mut Browser,
    line: &str,
    wire: Wire,
) -> Result<Value, Box<dyn std::error::Error>> {
    Ok(match serde_json::from_str(line)? {
        Request::Find(query) => json!({ "found": browser.find(&query) }),
        Request::Rows { offset, limit } => {
            let rows = browser.rows(offset, limit.min(MAX_ROWS));
            json!({ "rows": rows.into_iter().map(PacketJson::from).collect::<Vec<_>>() })
        }
        Request::Services { options, locate } => {
            json!({ "services": browser.services(&options, &locate) })
        }
        Request::Groups { offset, limit } => {
            json!({ "groups": browser.groups(offset, limit.min(MAX_ROWS)) })
        }
        Request::Entries {
            group,
            offset,
            limit,
        } => json!({ "entries": browser.entries(group, offset, limit.min(MAX_ROWS)) }),
        Request::Detail(number) => {
            let packet = browser.decode(number)?;
            json!({ "detail": detail_json(&packet, number as usize, wire) })
        }
    })
}

impl From<PacketRow> for PacketJson {
    fn from(row: PacketRow) -> Self {
        Self {
            index: row.number as usize,
            frame: Some(row.frame),
            timestamp: row.summary.timestamp.map(format_utc),
            protocol: row.summary.protocol,
            source: row.summary.source,
            destination: row.summary.destination,
            length: row.summary.length,
            stream_id: row.stream_id,
            has_issues: Some(row.has_issues),
        }
    }
}
