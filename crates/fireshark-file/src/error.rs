use thiserror::Error;

use pcap_file::DataLink;

/// Errors that can occur when opening or reading a capture file.
#[derive(Debug, Error)]
pub enum CaptureError {
    #[error("capture exceeds the metadata limit for drop reports or capture filters")]
    TooManyReports,

    #[error("failed to read capture file")]
    Io(#[from] std::io::Error),

    #[error("failed to parse capture file")]
    Parse(#[from] pcap_file::PcapError),

    #[error("inconsistent frame metadata: {0}")]
    FrameBuild(#[from] fireshark_core::FrameBuildError),

    #[error("unsupported capture file format")]
    UnsupportedFormat,

    #[error("unsupported capture link type: {datalink:?}")]
    UnsupportedLinkType { datalink: DataLink },
}
