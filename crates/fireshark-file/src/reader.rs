use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::Path;

use fireshark_core::Frame;
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::PcapNgReader;
use pcap_file::pcapng::blocks::Block;
use pcap_file::{DataLink, PcapError};

use crate::CaptureError;

const PCAPNG_MAGIC: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];

/// Streaming reader over captured network frames.
///
/// Supports both pcap and pcapng file formats. Created via [`CaptureReader::open`],
/// then consumed as an iterator of [`Frame`] results.
pub struct CaptureReader {
    inner: ReaderKind,
}

enum ReaderKind {
    Pcap(PcapReader<File>),
    PcapNg(PcapNgReader<File>),
}

impl CaptureReader {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CaptureError> {
        let mut file = File::open(path)?;
        let magic = read_magic_prefix(&mut file)?;
        file.seek(SeekFrom::Start(0))?;

        let inner = if magic == PCAPNG_MAGIC {
            let mut reader = PcapNgReader::new(file)?;
            validate_pcapng_linktypes(&mut reader)?;

            let mut file = reader.into_inner();
            file.seek(SeekFrom::Start(0))?;

            ReaderKind::PcapNg(PcapNgReader::new(file)?)
        } else if is_pcap_magic(magic) {
            let reader = PcapReader::new(file)?;
            validate_linktype(reader.header().datalink)?;
            ReaderKind::Pcap(reader)
        } else {
            return Err(CaptureError::UnsupportedFormat);
        };

        Ok(Self { inner })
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

fn build_frame(
    data: Vec<u8>,
    original_len: u32,
    timestamp: Option<std::time::Duration>,
) -> Result<Frame, CaptureError> {
    let mut builder = Frame::builder()
        .original_len((original_len as usize).max(data.len()))
        .data(data);
    if let Some(ts) = timestamp {
        builder = builder.timestamp(ts);
    }
    Ok(builder.build()?)
}

impl Iterator for CaptureReader {
    type Item = Result<Frame, CaptureError>;

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.inner {
            ReaderKind::Pcap(reader) => reader.next_packet().map(|packet| {
                let packet = packet?;
                build_frame(
                    packet.data.into_owned(),
                    packet.orig_len,
                    Some(packet.timestamp),
                )
            }),
            ReaderKind::PcapNg(reader) => loop {
                // Simple packet blocks use interface zero and include word padding.
                let snaplen = reader.interfaces().first().map_or(0, |iface| iface.snaplen);
                match reader.next_block()? {
                    Ok(Block::EnhancedPacket(packet)) => {
                        return Some(build_frame(
                            packet.data.into_owned(),
                            packet.original_len,
                            Some(packet.timestamp),
                        ));
                    }
                    Ok(Block::SimplePacket(packet)) => {
                        let len = if snaplen == 0 {
                            packet.original_len
                        } else {
                            snaplen.min(packet.original_len)
                        };
                        let mut data = packet.data.into_owned();
                        data.truncate(len as usize);
                        return Some(build_frame(data, packet.original_len, None));
                    }
                    Ok(_) => continue,
                    Err(error) => return Some(Err(error.into())),
                }
            },
        }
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

fn validate_linktype(datalink: DataLink) -> Result<(), CaptureError> {
    if datalink == DataLink::ETHERNET {
        Ok(())
    } else {
        Err(CaptureError::UnsupportedLinkType { datalink })
    }
}

const MAX_INTERFACES: usize = 65535;

fn validate_pcapng_linktypes(reader: &mut PcapNgReader<File>) -> Result<(), CaptureError> {
    // Every accepted interface has the same link type. Only its index matters.
    let mut interfaces = 0;
    while let Some(block) = reader.next_block() {
        match block? {
            Block::SectionHeader(_) => interfaces = 0,
            Block::InterfaceDescription(interface) => {
                validate_linktype(interface.linktype)?;
                if interfaces == MAX_INTERFACES {
                    return Err(PcapError::InvalidField("too many interfaces in section").into());
                }
                interfaces += 1;
            }
            Block::EnhancedPacket(packet) if packet.interface_id as usize >= interfaces => {
                return Err(PcapError::InvalidInterfaceId(packet.interface_id).into());
            }
            Block::SimplePacket(_) if interfaces == 0 => {
                return Err(PcapError::InvalidField(
                    "SimplePacketBlock: missing interface description",
                )
                .into());
            }
            _ => {}
        }
    }

    Ok(())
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
