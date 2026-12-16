use crate::contains_ignore_ascii_case;
use fireshark_core::{DecodedFrame, PacketSummary};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PacketSearch<'a> {
    pub protocol: Option<&'a str>,
    pub source: Option<&'a str>,
    pub destination: Option<&'a str>,
    pub port: Option<u16>,
    pub text: Option<&'a str>,
    pub has_issues: Option<bool>,
}

/// CLI searches allow partial fields, while MCP fields match exactly.
#[derive(Clone, Copy)]
pub enum FieldMatch {
    Exact,
    Substring,
}

impl PacketSearch<'_> {
    pub fn matching_summary(
        &self,
        frame: &DecodedFrame,
        mode: FieldMatch,
    ) -> Option<PacketSummary> {
        let packet = frame.packet();
        if self
            .has_issues
            .is_some_and(|expected| expected == packet.issues().is_empty())
        {
            return None;
        }
        if let Some(port) = self.port
            && !packet
                .transport_ports()
                .is_some_and(|(src, dst)| src == port || dst == port)
        {
            return None;
        }
        let matches = |value: &str, criterion: Option<&str>| {
            criterion.is_none_or(|needle| match mode {
                FieldMatch::Exact => value.eq_ignore_ascii_case(needle),
                FieldMatch::Substring => contains_ignore_ascii_case(value, needle),
            })
        };
        if self.protocol.is_some() && !matches(packet.protocol(), self.protocol) {
            return None;
        }
        let summary = frame.summary();
        if !matches(&summary.source, self.source)
            || !matches(&summary.destination, self.destination)
        {
            return None;
        }
        if let Some(text) = self.text {
            let contains = |value: &str| contains_ignore_ascii_case(value, text);
            if !contains(&summary.protocol)
                && !contains(&summary.source)
                && !contains(&summary.destination)
                && !packet.layers().iter().any(|layer| contains(layer.name()))
            {
                return None;
            }
        }
        Some(summary)
    }
}
