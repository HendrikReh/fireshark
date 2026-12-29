use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::Path;

use fireshark_core::{CaptureInterface, CaptureTimestamp, Frame, FrameOrigin};
use pcap_file::PcapError;
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::PcapNgReader;
use pcap_file::pcapng::blocks::Block;
use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionOption;
use pcap_file::{Endianness, TsResolution};
use std::sync::Arc;

use crate::CaptureError;
use crate::evidence::{Reports, SourceEvidence, SourceReader};

const PCAPNG_MAGIC: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];

/// Streaming reader over captured network frames.
///
/// Supports both pcap and pcapng file formats. Created via [`CaptureReader::open`],
/// then consumed as an iterator of [`Frame`] results.
pub struct CaptureReader {
    inner: ReaderKind,
    failed: bool,
    position: Position,
}

enum ReaderKind {
    Pcap(PcapReader<SourceReader>),
    PcapNg(PcapNgReader<SourceReader>),
}

impl CaptureReader {
    /// Offset of the last returned packet's first byte, excluding record headers.
    pub fn data_offset(&self) -> u64 {
        self.position.data_offset
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, CaptureError> {
        Self::open_inner(path.as_ref(), false, None)
    }

    /// Hash the entire original byte stream and retain pcapng loss and filter metadata.
    pub fn open_for_analysis(path: impl AsRef<Path>) -> Result<Self, CaptureError> {
        Self::open_inner(path.as_ref(), true, Some(Reports::default()))
    }

    /// Count lost packets while reading, for files of any size.
    pub fn open_counting_losses(path: impl AsRef<Path>) -> Result<Self, CaptureError> {
        Self::open_inner(path.as_ref(), false, Some(Reports::totals_only()))
    }

    /// The fewest packets that are missing in the part read so far. `None` if the
    /// file has no counters or was opened without them.
    pub fn lost_packets(&self) -> Option<u64> {
        self.position.reports.as_ref()?.lost_packets()
    }

    /// Returns evidence only after reading an analysis source to EOF.
    pub fn into_evidence(self) -> Option<SourceEvidence> {
        let input = match self.inner {
            ReaderKind::Pcap(reader) => reader.into_reader(),
            ReaderKind::PcapNg(reader) => reader.into_inner(),
        };
        input.finish(self.position.reports?)
    }

    fn open_inner(path: &Path, hash: bool, reports: Option<Reports>) -> Result<Self, CaptureError> {
        let mut file = File::open(path)?;
        let magic = read_magic_prefix(&mut file)?;
        let mut section_length = [0; 4];
        if magic == PCAPNG_MAGIC {
            file.read_exact(&mut section_length)?;
        }
        // Feed the format probe to the parser and hasher once, without a rewind.
        let mut prefix = magic.to_vec();
        if magic == PCAPNG_MAGIC {
            prefix.extend_from_slice(&section_length);
        }
        let source = SourceReader::new(file, prefix, hash);

        let inner = if magic == PCAPNG_MAGIC {
            ReaderKind::PcapNg(PcapNgReader::new(source)?)
        } else if is_pcap_magic(magic) {
            let reader = PcapReader::new(source)?;
            ReaderKind::Pcap(reader)
        } else {
            return Err(CaptureError::UnsupportedFormat);
        };

        let offset = match &inner {
            ReaderKind::Pcap(_) => 24,
            ReaderKind::PcapNg(reader) => u64::from(match reader.section().endianness {
                Endianness::Big => u32::from_be_bytes(section_length),
                Endianness::Little => u32::from_le_bytes(section_length),
            }),
        };
        let interfaces = match &inner {
            ReaderKind::Pcap(reader) => vec![CaptureInterface {
                link_type: reader.header().datalink.into(),
                name: None,
                little_endian: reader.header().endianness == Endianness::Little,
            }],
            ReaderKind::PcapNg(_) => Vec::new(),
        };
        Ok(Self {
            failed: false,
            inner,
            position: Position {
                processes: Default::default(),
                interfaces,
                source: Arc::from(
                    path.file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .as_ref(),
                ),
                offset,
                section_id: 0,
                data_offset: 0,
                frame_number: 0,
                reports,
            },
        })
    }
}

fn read_magic_prefix<R: Read>(reader: &mut R) -> Result<[u8; 4], CaptureError> {
    let mut magic = [0_u8; 4];
    match reader.read_exact(&mut magic) {
        Ok(()) => Ok(magic),
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => {
            Err(CaptureError::UnsupportedFormat)
        }
        Err(error) => Err(CaptureError::Io(error)),
    }
}

struct Position {
    processes: crate::apple::ProcessTable,
    interfaces: Vec<CaptureInterface>,
    reports: Option<Reports>,
    source: Arc<str>,
    offset: u64,
    data_offset: u64,
    frame_number: u64,
    section_id: u32,
}

impl Position {
    fn frame(
        &mut self,
        offset: u64,
        interface_id: u32,
        clock: Option<CaptureTimestamp>,
        original_len: u32,
        data: Vec<u8>,
        metadata: fireshark_core::PacketMetadata,
    ) -> Result<Frame, CaptureError> {
        self.frame_number += 1;
        let mut builder = Frame::builder()
            .origin(FrameOrigin {
                source: self.source.clone(),
                frame_number: self.frame_number,
                section_id: self.section_id,
                interface_id,
                interface: self
                    .interfaces
                    .get(interface_id as usize)
                    .ok_or(PcapError::InvalidInterfaceId(interface_id))?
                    .clone(),
                metadata,
                record_offset: offset,
                clock,
            })
            .original_len(original_len as usize);
        if let Some(ts) = clock.and_then(CaptureTimestamp::duration) {
            builder = builder.timestamp(ts);
        }
        Ok(builder.data(data).build()?)
    }
}

impl Iterator for CaptureReader {
    type Item = Result<Frame, CaptureError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        let result = self.read_record();
        self.failed = matches!(result, Some(Err(_)));
        result
    }
}

impl CaptureReader {
    fn read_record(&mut self) -> Option<Result<Frame, CaptureError>> {
        let pos = &mut self.position;
        match &mut self.inner {
            ReaderKind::Pcap(reader) => {
                let resolution = match reader.header().ts_resolution {
                    TsResolution::MicroSecond => 6,
                    TsResolution::NanoSecond => 9,
                };
                reader.next_packet().map(|packet| {
                    let packet = packet?;
                    let offset = pos.offset;
                    pos.data_offset = offset + 16;
                    pos.offset += 16 + packet.data.len() as u64;
                    let ticks = if resolution == 6 {
                        packet.timestamp.as_micros()
                    } else {
                        packet.timestamp.as_nanos()
                    };
                    let clock = CaptureTimestamp {
                        ticks: ticks as u64,
                        resolution,
                        offset_seconds: 0,
                    };
                    pos.frame(
                        offset,
                        0,
                        Some(clock),
                        packet.orig_len,
                        packet.data.into_owned(),
                        Default::default(),
                    )
                })
            }
            ReaderKind::PcapNg(reader) => next_ng(reader, pos).transpose(),
        }
    }
}

// Use declared block lengths, including options and padding. File position can be
// many blocks ahead due to buffering. The high-level parser also rounds binary clocks.
fn next_ng(
    reader: &mut PcapNgReader<SourceReader>,
    pos: &mut Position,
) -> Result<Option<Frame>, CaptureError> {
    loop {
        let endian = reader.section().endianness;
        let Some(raw) = reader.next_raw_block() else {
            return Ok(None);
        };
        let raw = raw?;
        let offset = pos.offset;
        pos.offset += u64::from(raw.initial_len);
        let block = match endian {
            Endianness::Big => raw.try_into_block::<byteorder::BigEndian>()?,
            Endianness::Little => raw.try_into_block::<byteorder::LittleEndian>()?,
        };
        if let Some(reports) = &mut pos.reports {
            reports.observe(pos.section_id, offset, &block)?;
        }
        let metadata = pos.processes.observe(&block, offset, endian)?;
        // EPB and obsolete PB both use 20 bytes of fields after the block
        // header. SPB carries only a four-byte wire length.
        pos.data_offset = offset
            + if matches!(block, Block::SimplePacket(_)) {
                12
            } else {
                28
            };
        let (interface_id, ticks, original_len, mut data) = match block {
            Block::SectionHeader(_) => {
                pos.section_id += 1;
                pos.interfaces.clear();
                continue;
            }
            Block::InterfaceDescription(idb) => {
                if pos.interfaces.len() >= 65536 {
                    return Err(PcapError::InvalidField("too many interfaces in section").into());
                }
                pos.interfaces.push(CaptureInterface {
                    link_type: idb.linktype.into(),
                    name: idb.options.iter().find_map(|opt| match opt {
                        InterfaceDescriptionOption::IfName(name) => Some(Arc::from(name.as_ref())),
                        _ => None,
                    }),
                    little_endian: endian == Endianness::Little,
                });
                continue;
            }
            // Without the parser's resolution adjustment this is exactly the raw tick count.
            Block::EnhancedPacket(p) => (
                p.interface_id,
                Some(p.timestamp.as_nanos() as u64),
                p.original_len,
                p.data.into_owned(),
            ),
            Block::Packet(p) => {
                // Obsolete PB timestamps are also high word first, even in LE sections.
                let ticks = match endian {
                    Endianness::Big => p.timestamp,
                    Endianness::Little => p.timestamp.rotate_left(32),
                };
                (
                    u32::from(p.interface_id),
                    Some(ticks),
                    p.original_len,
                    p.data.into_owned(),
                )
            }
            Block::SimplePacket(p) => (0, None, p.original_len, p.data.into_owned()),
            _ => continue,
        };
        let interface = reader
            .interfaces()
            .get(interface_id as usize)
            .ok_or(PcapError::InvalidInterfaceId(interface_id))?;
        let clock = if let Some(ticks) = ticks {
            let mut clock = CaptureTimestamp {
                ticks,
                resolution: 6,
                offset_seconds: 0,
            };
            for option in &interface.options {
                match option {
                    InterfaceDescriptionOption::IfTsResol(value) => clock.resolution = *value,
                    InterfaceDescriptionOption::IfTsOffset(value) => {
                        clock.offset_seconds = *value as i64
                    }
                    _ => {}
                }
            }
            Some(clock)
        } else {
            // SPBs have no captured length field. Word alignment is not packet data.
            let cap = if interface.snaplen == 0 {
                original_len
            } else {
                interface.snaplen.min(original_len)
            } as usize;
            if data.len() != cap.next_multiple_of(4) {
                return Err(PcapError::InvalidField("invalid simple packet length").into());
            }
            data.truncate(cap);
            None
        };
        return pos
            .frame(offset, interface_id, clock, original_len, data, metadata)
            .map(Some);
    }
}

fn is_pcap_magic(magic: [u8; 4]) -> bool {
    matches!(
        magic,
        [0xd4, 0xc3, 0xb2, 0xa1]
            | [0xa1, 0xb2, 0xc3, 0xd4]
            | [0x4d, 0x3c, 0xb2, 0xa1]
            | [0xa1, 0xb2, 0x3c, 0x4d]
    )
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor, Read};

    use super::{PCAPNG_MAGIC, read_magic_prefix};
    use crate::CaptureError;

    struct ShortReadCursor {
        inner: Cursor<Vec<u8>>,
        max_chunk_len: usize,
    }

    impl ShortReadCursor {
        fn new(bytes: Vec<u8>, max_chunk_len: usize) -> Self {
            Self {
                inner: Cursor::new(bytes),
                max_chunk_len,
            }
        }
    }

    impl Read for ShortReadCursor {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let max_chunk_len = self.max_chunk_len.min(buf.len());
            self.inner.read(&mut buf[..max_chunk_len])
        }
    }

    #[test]
    fn reads_magic_prefix_across_short_non_eof_reads() {
        let mut reader = ShortReadCursor::new(PCAPNG_MAGIC.to_vec(), 2);

        let magic = read_magic_prefix(&mut reader).unwrap();

        assert_eq!(magic, PCAPNG_MAGIC);
    }

    #[test]
    fn rejects_true_eof_before_magic_prefix_is_complete() {
        let mut reader = ShortReadCursor::new(vec![0x0a, 0x0d, 0x0d], 2);

        let error = read_magic_prefix(&mut reader).unwrap_err();

        assert!(matches!(error, CaptureError::UnsupportedFormat));
    }
}
