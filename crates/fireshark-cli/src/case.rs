use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use clap::Subcommand;
use fireshark_backend::{
    AnalyzedCapture, DEFAULT_MAX_PACKETS,
    case::{CaseManifest, CaseQuery},
};

#[derive(Debug, Subcommand)]
pub enum CaseCommand {
    /// Save a new JSON manifest alongside the unchanged original
    Export {
        capture: PathBuf,
        manifest: PathBuf,
        /// Run only this audit profile (security, quality or dns)
        #[arg(long)]
        profile: Option<String>,
        /// Mark matching packets in the frame map. The audit covers the full capture.
        #[arg(short, long)]
        filter: Option<String>,
        #[arg(long, default_value_t = DEFAULT_MAX_PACKETS)]
        max_packets: usize,
    },
    /// Compare the source digest and replay the recorded queries offline
    Verify {
        capture: PathBuf,
        manifest: PathBuf,
        #[arg(long, default_value_t = DEFAULT_MAX_PACKETS)]
        max_packets: usize,
    },
}

impl CaseCommand {
    pub fn run(self) -> Result<(), Box<dyn std::error::Error>> {
        match self {
            Self::Export {
                capture,
                manifest,
                profile,
                filter,
                max_packets,
            } => {
                let capture = AnalyzedCapture::open_with_limit(capture, max_packets)?;
                let case = CaseManifest::export(&capture, CaseQuery { profile, filter })
                    .map_err(|e| e.to_string())?;
                // Write privately in the destination directory and publish only
                // after serialization succeeds. Never truncate an existing path.
                let dir = manifest.parent().unwrap_or_else(|| Path::new("."));
                let mut file = tempfile::NamedTempFile::new_in(dir)?;
                {
                    let mut out = BufWriter::new(&mut file);
                    serde_json::to_writer(&mut out, &case)?;
                    out.flush()?;
                }
                file.as_file().sync_all()?;
                file.persist_noclobber(manifest)?;
            }
            Self::Verify {
                capture,
                manifest,
                max_packets,
            } => {
                let file = BufReader::new(File::open(manifest)?);
                let case: CaseManifest = serde_json::from_reader(file)?;
                let capture = AnalyzedCapture::open_with_limit(capture, max_packets)?;
                let result = case.verify(&capture).map_err(|e| e.to_string())?;
                let mut out = std::io::stdout().lock();
                serde_json::to_writer(&mut out, &result)?;
                writeln!(out)?;
            }
        }
        Ok(())
    }
}
