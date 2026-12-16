use fireshark_core::DecodedFrame;
use fireshark_filter::{CompiledFilter, FieldMatch};

use crate::filter::matches_filter;
use crate::model::{
    DecodeIssueEntryView, DecodeIssueView, EndpointCountView, LayerView, PacketDetailView,
    PacketSummaryView, ProtocolCountView, StreamView, format_issue_kind,
};
use fireshark_backend::AnalyzedCapture;

pub const MAX_PAGE_SIZE: usize = 1_000;

pub use fireshark_filter::PacketSearch;

pub fn list_packets(
    capture: &AnalyzedCapture,
    offset: usize,
    limit: usize,
    protocol: Option<&str>,
    has_issues: Option<bool>,
    filter: Option<&CompiledFilter>,
) -> Vec<PacketSummaryView> {
    let search = PacketSearch {
        protocol,
        has_issues,
        ..PacketSearch::default()
    };
    search_packets(capture, &search, offset, limit, filter)
}

pub fn get_packet(capture: &AnalyzedCapture, index: usize) -> Option<PacketDetailView> {
    capture
        .packets()
        .get(index)
        .map(|packet| PacketDetailView::from_frame(index, packet))
}

pub fn list_decode_issues(
    capture: &AnalyzedCapture,
    kind: Option<&str>,
    offset: usize,
    limit: usize,
) -> Vec<DecodeIssueEntryView> {
    let limit = clamp_limit(limit);

    capture
        .packets()
        .iter()
        .enumerate()
        .flat_map(|(packet_index, packet)| {
            packet.packet().issues().iter().filter_map(move |issue| {
                let issue_kind = format_issue_kind(issue.kind());
                if matches_filter(&issue_kind, kind) {
                    Some(DecodeIssueEntryView {
                        packet_index,
                        kind: issue_kind,
                        offset: issue.offset(),
                    })
                } else {
                    None
                }
            })
        })
        .skip(offset)
        .take(limit)
        .collect()
}

pub fn summarize_protocols(capture: &AnalyzedCapture) -> Vec<ProtocolCountView> {
    capture
        .stats()
        .ranked_protocols()
        .into_iter()
        .map(|(protocol, packet_count)| ProtocolCountView {
            protocol,
            packet_count,
        })
        .collect()
}

pub fn top_endpoints(capture: &AnalyzedCapture, limit: usize) -> Vec<EndpointCountView> {
    capture
        .stats()
        .top_endpoints(clamp_limit(limit))
        .into_iter()
        .map(|(endpoint, packet_count)| EndpointCountView {
            endpoint,
            packet_count,
        })
        .collect()
}

pub fn list_streams(capture: &AnalyzedCapture, offset: usize, limit: usize) -> Vec<StreamView> {
    let limit = clamp_limit(limit);

    capture
        .streams()
        .iter()
        .skip(offset)
        .take(limit)
        .map(StreamView::from_metadata)
        .collect()
}

pub fn get_stream(
    capture: &AnalyzedCapture,
    stream_id: u32,
) -> Option<(StreamView, Vec<PacketSummaryView>)> {
    let meta = capture.tracker().get(stream_id)?;
    let stream_view = StreamView::from_metadata(meta);
    let packets = capture
        .stream_packets(stream_id)
        .into_iter()
        .map(|(index, pkt)| PacketSummaryView::from_frame(index, pkt))
        .collect();
    Some((stream_view, packets))
}

pub fn search_packets(
    capture: &AnalyzedCapture,
    search: &PacketSearch<'_>,
    offset: usize,
    limit: usize,
    filter: Option<&CompiledFilter>,
) -> Vec<PacketSummaryView> {
    let limit = clamp_limit(limit);

    // Skip directly to the page for unconstrained requests without formatting
    // endpoints for every preceding packet.
    if filter.is_none() && *search == PacketSearch::default() {
        return capture
            .packets()
            .iter()
            .enumerate()
            .skip(offset)
            .take(limit)
            .map(|(index, packet)| PacketSummaryView::from_frame(index, packet))
            .collect();
    }
    capture
        .packets()
        .iter()
        .enumerate()
        .filter(|(_, packet)| filter.is_none_or(|expr| fireshark_filter::matches(expr, packet)))
        .filter_map(|(index, packet)| {
            let summary = search.matching_summary(packet, FieldMatch::Exact)?;
            Some((index, packet, summary))
        })
        .skip(offset)
        .take(limit)
        .map(|(index, packet, summary)| PacketSummaryView::from_summary(index, packet, summary))
        .collect()
}

fn clamp_limit(limit: usize) -> usize {
    limit.min(MAX_PAGE_SIZE)
}

impl PacketSummaryView {
    fn from_frame(index: usize, packet: &DecodedFrame) -> Self {
        Self::from_summary(index, packet, packet.summary())
    }

    fn from_summary(
        index: usize,
        packet: &DecodedFrame,
        summary: fireshark_core::PacketSummary,
    ) -> Self {
        Self {
            index,
            timestamp: packet.frame().timestamp().map(format_timestamp),
            protocol: summary.protocol,
            source: summary.source,
            destination: summary.destination,
            length: summary.length,
            original_len: packet.frame().original_len(),
            has_issues: !packet.packet().issues().is_empty(),
        }
    }
}

impl PacketDetailView {
    fn from_frame(index: usize, packet: &DecodedFrame) -> Self {
        let summary = PacketSummaryView::from_frame(index, packet);

        Self {
            index: summary.index,
            timestamp: summary.timestamp,
            protocol: summary.protocol,
            source: summary.source,
            destination: summary.destination,
            length: summary.length,
            original_len: summary.original_len,
            has_issues: summary.has_issues,
            layers: packet
                .packet()
                .layers()
                .iter()
                .map(LayerView::from_layer)
                .collect(),
            issues: packet
                .packet()
                .issues()
                .iter()
                .map(DecodeIssueView::from_issue)
                .collect(),
        }
    }
}

pub(crate) use fireshark_core::format_utc as format_timestamp;
