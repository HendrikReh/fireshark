//! Source evidence collected during the single decoding pass.
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};

use pcap_file::pcapng::blocks::{
    Block, enhanced_packet::EnhancedPacketOption,
    interface_description::InterfaceDescriptionOption,
    interface_statistics::InterfaceStatisticsOption,
};
use sha2::{Digest, Sha256};

use crate::CaptureError;

pub(crate) struct SourceReader {
    file: io::Chain<io::Cursor<Vec<u8>>, File>,
    digest: Option<Sha256>,
    bytes: u64,
    eof: bool,
}

impl SourceReader {
    pub fn new(file: File, prefix: Vec<u8>, hash: bool) -> Self {
        Self {
            file: io::Cursor::new(prefix).chain(file),
            digest: hash.then(Sha256::new),
            bytes: 0,
            eof: false,
        }
    }

    pub fn finish(self, reports: Reports) -> Option<SourceEvidence> {
        if !self.eof {
            return None;
        }
        Some(SourceEvidence {
            sha256: format!("{:x}", self.digest?.finalize()),
            bytes: self.bytes,
            reports,
        })
    }
}

impl Read for SourceReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read(buf)?;
        if let Some(hash) = &mut self.digest {
            self.eof = n == 0 && !buf.is_empty();
            self.bytes += n as u64;
            hash.update(&buf[..n]);
        }
        Ok(n)
    }
}

#[derive(Debug, Clone)]
pub struct SourceEvidence {
    pub sha256: String,
    pub bytes: u64,
    pub reports: Reports,
}

#[derive(Debug, Clone)]
pub struct InterfaceReport<T> {
    pub section_id: u32,
    pub interface_id: u32,
    pub record_offset: u64,
    pub value: T,
}

#[derive(Debug, Clone, Default)]
pub struct Reports {
    pub filters: Vec<InterfaceReport<Vec<u8>>>,
    pub drops: Vec<InterfaceReport<(&'static str, u64)>>,
    /// Losses between packets and the highest total of each section and interface.
    losses: BTreeMap<(u32, u32), (u64, u64)>,
    totals_only: bool,
    interfaces: u32,
    filter_bytes: usize,
}

impl Reports {
    /// The fewest packets that must be missing. The counters of one interface can
    /// overlap, so only the highest counts. `None` if the file has no counters.
    pub fn lost_packets(&self) -> Option<u64> {
        let highest = self.losses.values().map(|(a, b)| *a.max(b));
        (!self.losses.is_empty()).then(|| highest.fold(0, u64::saturating_add))
    }

    /// Reports that count lost packets but do not keep each record, so that files
    /// of any size can be read.
    pub(crate) fn totals_only() -> Self {
        Self {
            totals_only: true,
            ..Self::default()
        }
    }

    // Reports are independent observations. Interface and OS counters can
    // overlap or be cumulative. Never add them to the per-packet counts.
    pub(crate) fn observe(
        &mut self,
        section_id: u32,
        record_offset: u64,
        block: &Block<'_>,
    ) -> Result<(), CaptureError> {
        let mut drop_report = |interface_id, kind, count: u64| {
            let (between_packets, total) =
                self.losses.entry((section_id, interface_id)).or_default();
            if kind == "packet" {
                *between_packets = between_packets.saturating_add(count);
            } else {
                *total = count.max(*total);
            }
            if self.totals_only {
                return;
            }
            self.drops.push(InterfaceReport {
                section_id,
                interface_id,
                record_offset,
                value: (kind, count),
            });
        };
        match block {
            Block::SectionHeader(_) => self.interfaces = 0,
            Block::InterfaceDescription(_) if self.totals_only => {}
            Block::InterfaceDescription(idb) => {
                let interface_id = self.interfaces;
                self.interfaces += 1;
                for opt in &idb.options {
                    if let InterfaceDescriptionOption::IfFilter(filter) = opt {
                        self.filter_bytes += filter.len();
                        if self.filter_bytes > 16 * 1024 * 1024 {
                            return Err(CaptureError::TooManyReports);
                        }
                        self.filters.push(InterfaceReport {
                            section_id,
                            interface_id,
                            record_offset,
                            value: filter.to_vec(),
                        });
                    }
                }
            }
            Block::InterfaceStatistics(stats) => {
                for opt in &stats.options {
                    match opt {
                        InterfaceStatisticsOption::IsbIfDrop(n) => {
                            drop_report(stats.interface_id, "interface", *n)
                        }
                        InterfaceStatisticsOption::IsbOsDrop(n) => {
                            drop_report(stats.interface_id, "os", *n)
                        }
                        _ => {}
                    }
                }
            }
            Block::EnhancedPacket(packet) => {
                for opt in &packet.options {
                    if let EnhancedPacketOption::DropCount(n) = opt {
                        drop_report(packet.interface_id, "packet", *n);
                    }
                }
            }
            Block::Packet(packet) if packet.drop_count != u16::MAX => drop_report(
                u32::from(packet.interface_id),
                "packet",
                u64::from(packet.drop_count),
            ),
            _ => {}
        }
        let records = self.filters.len() + self.drops.len();
        if records.max(self.losses.len()) > 1_000_000 {
            return Err(CaptureError::TooManyReports);
        }
        Ok(())
    }
}
