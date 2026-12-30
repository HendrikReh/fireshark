//! TLS observations tied to an analyzed capture's original records.

use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::path::Path;

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{AnalyzedCapture, FrameReference};

#[derive(Debug, Clone)]
pub struct CertificateObservation {
    /// Original record, including the one-based frame number.
    pub frame: FrameReference,
    /// Zero-based index in this capture's decoded packets.
    pub packet_index: usize,
    pub common_name: Option<String>,
    pub san_dns_names: Vec<String>,
    pub organization: Option<String>,
}

#[derive(Debug, Error)]
pub enum CertificateError {
    #[error("certificate extraction requires capture source evidence")]
    MissingEvidence,
    #[error("capture source changed since open, reopen the capture to inspect it")]
    SourceChanged,
    #[error("certificate frame {0} has no decoded packet in this capture")]
    UnmappedFrame(u64),
    #[error("could not copy capture for certificate extraction: {0}")]
    Io(#[from] io::Error),
    #[error("tshark required for certificate extraction: {0}")]
    Discovery(fireshark_tshark::TsharkError),
    #[error(transparent)]
    Tshark(#[from] fireshark_tshark::TsharkError),
}

impl AnalyzedCapture {
    /// Extract only observations that can be located in the original analysis.
    pub fn certificates(
        &self,
        path: &Path,
    ) -> Result<Vec<CertificateObservation>, CertificateError> {
        let source = self
            .source
            .as_ref()
            .ok_or(CertificateError::MissingEvidence)?;
        let (tshark, _) = fireshark_tshark::discover().map_err(CertificateError::Discovery)?;
        let input = verified_copy(path, source)?;
        fireshark_tshark::certs::extract_certificates_from_file(&tshark, input)?
            .into_iter()
            .map(|cert| {
                let number = cert.frame_number;
                // File analysis retains successful frames in source order, with gaps.
                let packet_index = self
                    .packets()
                    .binary_search_by_key(&Some(number), |packet| {
                        packet.frame().origin().map(|origin| origin.frame_number)
                    })
                    .map_err(|_| CertificateError::UnmappedFrame(number))?;
                let frame = FrameReference::from_frame(self.packets()[packet_index].frame())
                    .ok_or(CertificateError::MissingEvidence)?;
                Ok(CertificateObservation {
                    frame,
                    packet_index,
                    common_name: cert.common_name,
                    san_dns_names: cert.san_dns_names,
                    organization: cert.organization,
                })
            })
            .collect()
    }
}

// Keep even records that failed native decoding. Reopening the path after
// verification would let a replacement file change what TShark reads.
fn verified_copy(
    path: &Path,
    source: &fireshark_file::SourceEvidence,
) -> Result<File, CertificateError> {
    let metadata = path.metadata()?;
    if !metadata.is_file() || metadata.len() != source.bytes {
        return Err(CertificateError::SourceChanged);
    }
    let mut input = File::open(path)?.take(source.bytes.saturating_add(1));
    let mut copy = tempfile::tempfile()?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
        copy.write_all(&buffer[..count])?;
    }
    if copy.stream_position()? != source.bytes
        || format!("{:x}", digest.finalize()) != source.sha256
    {
        return Err(CertificateError::SourceChanged);
    }
    copy.rewind()?;
    Ok(copy)
}
