//! Capture comparison logic.
//!
//! Compares two `BackendCapture` instances and produces a summary of
//! differences: new/missing hosts, protocols, and ports.

use crate::CaptureStats;
use std::collections::BTreeMap;

use crate::capture::BackendCapture;

/// Result of comparing two captures.
#[derive(Debug, Clone)]
pub struct CaptureComparison {
    pub a_packet_count: usize,
    pub b_packet_count: usize,
    pub a_stream_count: usize,
    pub b_stream_count: usize,
    /// Hosts present in B but not A, with packet count from B.
    pub new_hosts: Vec<(String, usize)>,
    /// Hosts present in A but not B, with packet count from A.
    pub missing_hosts: Vec<(String, usize)>,
    /// Protocols present in B but not A, with packet count from B.
    pub new_protocols: Vec<(String, usize)>,
    /// Protocols present in A but not B, with packet count from A.
    pub missing_protocols: Vec<(String, usize)>,
    /// Ports present in B but not A, with packet count from B.
    pub new_ports: Vec<(u16, usize)>,
    /// Ports present in A but not B, with packet count from A.
    pub missing_ports: Vec<(u16, usize)>,
}

/// Compare two captures and return a summary of differences.
pub fn compare(a: &BackendCapture, b: &BackendCapture) -> CaptureComparison {
    compare_stats(&CaptureStats::from(a), &CaptureStats::from(b))
}

/// Compare precomputed counts without retaining or rescanning decoded frames.
pub fn compare_stats(a: &CaptureStats, b: &CaptureStats) -> CaptureComparison {
    let (a_hosts, a_ports) = endpoint_counts(a);
    let (b_hosts, b_ports) = endpoint_counts(b);
    CaptureComparison {
        a_packet_count: a.packet_count,
        b_packet_count: b.packet_count,
        a_stream_count: a.stream_count,
        b_stream_count: b.stream_count,
        new_hosts: difference(&b_hosts, &a_hosts),
        missing_hosts: difference(&a_hosts, &b_hosts),
        new_protocols: difference(&b.protocol_counts, &a.protocol_counts),
        missing_protocols: difference(&a.protocol_counts, &b.protocol_counts),
        new_ports: difference(&b_ports, &a_ports),
        missing_ports: difference(&a_ports, &b_ports),
    }
}

fn difference<K: Ord + Clone>(
    from: &BTreeMap<K, usize>,
    other: &BTreeMap<K, usize>,
) -> Vec<(K, usize)> {
    let mut result: Vec<_> = from
        .iter()
        .filter(|(key, _)| !other.contains_key(*key))
        .map(|(key, &count)| (key.clone(), count))
        .collect();
    // Stable sort preserves key order for ties.
    result.sort_by_key(|entry| std::cmp::Reverse(entry.1));
    result
}

fn endpoint_counts(stats: &CaptureStats) -> (BTreeMap<String, usize>, BTreeMap<u16, usize>) {
    let mut hosts = BTreeMap::new();
    let mut ports = BTreeMap::new();
    for (endpoint, count) in &stats.endpoint_counts {
        let (host, port) = split_endpoint(endpoint);
        *hosts.entry(host.to_owned()).or_default() += count;
        if let Some(port) = port {
            *ports.entry(port).or_default() += count;
        }
    }
    (hosts, ports)
}

fn split_endpoint(endpoint: &str) -> (&str, Option<u16>) {
    if let Some((host, suffix)) = endpoint.strip_prefix('[').and_then(|s| s.split_once(']')) {
        return (host, suffix.strip_prefix(':').and_then(|p| p.parse().ok()));
    }
    // Multiple colons without brackets indicate a bare IPv6 address.
    if let Some((host, port)) = endpoint.split_once(':')
        && let Ok(port) = port.parse()
    {
        return (host, Some(port));
    }
    (endpoint, None)
}

/// Extract a host from a bare address or an IPv4/IPv6 endpoint.
pub fn extract_host(endpoint: &str) -> String {
    split_endpoint(endpoint).0.to_owned()
}

/// Extract a port from an IPv4 or bracketed IPv6 endpoint.
pub fn extract_port(endpoint: &str) -> Option<u16> {
    split_endpoint(endpoint).1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_host_ipv4_with_port() {
        assert_eq!(extract_host("192.168.1.2:51514"), "192.168.1.2");
    }

    #[test]
    fn extract_host_ipv6_bracketed() {
        assert_eq!(extract_host("[::1]:443"), "::1");
    }

    #[test]
    fn extract_host_bare_ipv4() {
        assert_eq!(extract_host("192.168.1.2"), "192.168.1.2");
    }

    #[test]
    fn extract_port_ipv4() {
        assert_eq!(extract_port("192.168.1.2:443"), Some(443));
    }

    #[test]
    fn extract_port_ipv6_bracketed() {
        assert_eq!(extract_port("[::1]:8080"), Some(8080));
    }

    #[test]
    fn extract_port_bare_ipv4_no_port() {
        assert_eq!(extract_port("192.168.1.2"), None);
    }

    #[test]
    fn extract_port_empty_string() {
        assert_eq!(extract_port(""), None);
    }

    #[test]
    fn comparison_weights_repeated_endpoints_and_preserves_bare_ipv6() {
        let mut stats = CaptureStats::default();
        for (key, n) in [
            ("[::1]:80", 2),
            ("[::1]:443", 3),
            ("192.0.2.1:443", 2),
            ("2001:db8::1", 5),
        ] {
            stats.endpoint_counts.insert(key.into(), n);
        }
        let diff = compare_stats(&CaptureStats::default(), &stats);
        assert_eq!(diff.new_ports, vec![(443, 5), (80, 2)]);
        assert_eq!(
            diff.new_hosts,
            vec![
                ("2001:db8::1".into(), 5),
                ("::1".into(), 5),
                ("192.0.2.1".into(), 2)
            ]
        );
    }
}
