//! Free-text packet search, shared by the CLI and the MCP server.

use fireshark_core::{DecodedFrame, PacketSummary, ProcessReference};

/// Text to look for, ignoring case.
#[derive(Debug, Clone)]
pub struct TextSearch(String);

impl TextSearch {
    pub fn new(text: &str) -> Self {
        Self(text.to_lowercase())
    }

    pub(crate) fn contained_in(&self, value: &str) -> bool {
        value.to_lowercase().contains(&self.0)
    }

    /// Whether the protocol, an address, a layer name or the process name
    /// contains the text. `summary` is that of `frame`.
    ///
    /// The process is the one recorded for the packet itself. Its path, the
    /// effective process and records that conflict or cannot be read do not
    /// count, so a match never rests on a guess.
    pub fn matches(&self, frame: &DecodedFrame, summary: &PacketSummary) -> bool {
        let contains = |value: &str| self.contained_in(value);
        [&summary.protocol, &summary.source, &summary.destination]
            .into_iter()
            .any(|value| contains(value))
            || frame.packet().layers().iter().any(|l| contains(l.name()))
            || process_name(frame).is_some_and(contains)
    }
}

fn process_name(frame: &DecodedFrame) -> Option<&str> {
    match &frame.frame().origin()?.metadata.process {
        ProcessReference::Observed { info, .. } => info.name.as_deref(),
        _ => None,
    }
}
