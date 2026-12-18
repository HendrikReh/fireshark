//! Apple's experimental pcapng PIB and EPB options. Raw PKTAP is a different link type.
//! See apple-oss-distributions/libpcap, libpcap/pcap/pcap-ng.h, lines 287–324.
use byteorder::{BigEndian, ByteOrder, LittleEndian};
use fireshark_core::{PacketDirection, PacketMetadata, ProcessInfo, ProcessReference};
use pcap_file::pcapng::blocks::{Block, enhanced_packet::EnhancedPacketOption};
use pcap_file::{Endianness, PcapError};
use std::sync::Arc;

const PROCESS_BLOCK: u32 = 0x80000001;
const DIRECT: u16 = 0x8001;
const EFFECTIVE: u16 = 0x8003;

#[derive(Default)]
pub(crate) struct ProcessTable {
    entries: Vec<Option<Arc<ProcessInfo>>>,
    bytes: usize,
}

impl ProcessTable {
    pub fn observe(
        &mut self,
        block: &Block<'_>,
        offset: u64,
        order: Endianness,
    ) -> Result<PacketMetadata, PcapError> {
        match block {
            Block::SectionHeader(_) => *self = Self::default(),
            Block::Unknown(raw) if raw.type_ == PROCESS_BLOCK => {
                self.bytes += raw.value.len();
                if self.entries.len() >= 65536 || self.bytes > 16 * 1024 * 1024 {
                    return Err(PcapError::InvalidField(
                        "section exceeds process metadata limit",
                    ));
                }
                // Even a malformed PIB consumes its index. Discarding the slot
                // would silently attribute every later reference to the wrong process.
                let info = match order {
                    Endianness::Little => parse_info::<LittleEndian>(&raw.value, offset),
                    Endianness::Big => parse_info::<BigEndian>(&raw.value, offset),
                };
                self.entries.push(info.map(Arc::new));
            }
            Block::EnhancedPacket(packet) => {
                return Ok(match order {
                    Endianness::Little => self.packet::<LittleEndian>(&packet.options),
                    Endianness::Big => self.packet::<BigEndian>(&packet.options),
                });
            }
            _ => {}
        }
        Ok(PacketMetadata::default())
    }

    fn resolve(&self, field: Field<u32>) -> ProcessReference {
        use ProcessReference::*;
        match field {
            Field::Absent => Missing,
            Field::Invalid => Invalid(None),
            Field::Conflict(a, b) => Conflicting(a, b),
            Field::Value(index) => match self.entries.get(index as usize) {
                None => Unresolved(index),
                Some(None) => Invalid(Some(index)),
                Some(Some(info)) => Observed {
                    index,
                    info: Arc::clone(info),
                },
            },
        }
    }

    fn packet<B: ByteOrder>(&self, options: &[EnhancedPacketOption<'_>]) -> PacketMetadata {
        let (mut direct, mut effective) = (Field::Absent, Field::Absent);
        let (mut direction, mut flow, mut tag, mut service, mut flags) = (
            Field::Absent,
            Field::Absent,
            Field::Absent,
            Field::Absent,
            Field::Absent,
        );
        for opt in options {
            match opt {
                EnhancedPacketOption::Flags(f) => direction.set(Some(f & 3)),
                EnhancedPacketOption::Unknown(raw) => {
                    let number = || (raw.value.len() == 4).then(|| B::read_u32(&raw.value));
                    match raw.code {
                        DIRECT => direct.set(number()),
                        EFFECTIVE => effective.set(number()),
                        0x8002 => service.set(number()),
                        0x8004 => flags.set(number()),
                        0x8005 => flow.set(number()),
                        0x8006 => tag.set((raw.value.len() == 2).then(|| B::read_u16(&raw.value))),
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        PacketMetadata {
            process: self.resolve(direct),
            effective_process: self.resolve(effective),
            direction: match direction.value() {
                Some(1) => PacketDirection::Inbound,
                Some(2) => PacketDirection::Outbound,
                _ => PacketDirection::Unknown,
            },
            flow_id: flow.value(),
            trace_tag: tag.value(),
            service_class: service.value(),
            metadata_flags: flags.value(),
        }
    }
}

enum Field<T> {
    Absent,
    Value(T),
    Conflict(T, T),
    Invalid,
}
impl<T: Copy + Eq> Field<T> {
    fn set(&mut self, value: Option<T>) {
        match (&*self, value) {
            (Self::Absent, Some(v)) => *self = Self::Value(v),
            (Self::Value(a), Some(b)) if *a != b => *self = Self::Conflict(*a, b),
            (_, None) => *self = Self::Invalid,
            _ => {}
        }
    }
    fn value(self) -> Option<T> {
        if let Self::Value(v) = self {
            Some(v)
        } else {
            None
        }
    }
}

fn parse_info<B: ByteOrder>(data: &[u8], record_offset: u64) -> Option<ProcessInfo> {
    let pid = B::read_u32(data.get(..4)?);
    let mut rest = &data[4..];
    let mut info = ProcessInfo {
        record_offset,
        pid,
        name: None,
        path: None,
        uuid: None,
    };
    while !rest.is_empty() {
        let header = rest.get(..4)?;
        let tag = B::read_u16(header);
        let len = usize::from(B::read_u16(&header[2..]));
        rest = &rest[4..];
        let value = rest.get(..len)?;
        rest = rest.get(len.next_multiple_of(4)..)?;
        match tag {
            0 if len == 0 && rest.is_empty() => break,
            0 => return None,
            2 | 3 => {
                let field = if tag == 2 {
                    &mut info.name
                } else {
                    &mut info.path
                };
                if field.is_some() || len > 4096 {
                    return None;
                }
                let text = std::str::from_utf8(value).ok()?.trim_end_matches('\0');
                if text.contains('\0') {
                    return None;
                }
                if !text.is_empty() {
                    *field = Some(text.to_owned());
                }
            }
            4 => {
                if info.uuid.is_some() {
                    return None;
                }
                let uuid: [u8; 16] = value.try_into().ok()?;
                if uuid != [0; 16] {
                    info.uuid = Some(uuid);
                }
            }
            _ => {}
        }
    }
    Some(info)
}
