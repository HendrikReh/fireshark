mod apple;
mod error;
mod evidence;
pub use evidence::{InterfaceReport, Reports, SourceEvidence};
mod reader;

pub use error::CaptureError;
pub use reader::CaptureReader;
