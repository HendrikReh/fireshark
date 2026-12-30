use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use clap::Subcommand;
use fireshark_backend::{
    AnalyzedCapture, DEFAULT_MAX_PACKETS,
    case::{AttestationInput, CaseManifest, CaseQuery, PublisherKey, SignatureStatus},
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
    /// Sign a reviewed manifest and save a new detached JSON attestation
    Sign {
        manifest: PathBuf,
        attestation: PathBuf,
        /// Local Ed25519 private key in unencrypted PKCS#8 DER format
        #[arg(long)]
        key: PathBuf,
    },
    /// Compare the source digest and replay the recorded queries offline
    Verify {
        capture: PathBuf,
        manifest: PathBuf,
        /// Report source, replay and publisher status separately, even on mismatch
        #[arg(long)]
        report: bool,
        /// Detached case attestation. Implies --report and requires a trusted signature for success
        #[arg(long)]
        attestation: Option<PathBuf>,
        /// Require a signature by this independently obtained Ed25519 public key (64 hex digits)
        #[arg(long)]
        trusted_key: Option<PublisherKey>,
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
                publish(&manifest, &case)?;
            }
            Self::Sign {
                manifest,
                attestation,
                key,
            } => {
                let case = read_manifest(&manifest)?;
                let proof = case.sign(&read_small(&key)?)?;
                publish(&attestation, &proof)?;
                outln!("{}", proof.public_key);
            }
            Self::Verify {
                capture,
                manifest,
                max_packets,
                report,
                attestation,
                trusted_key,
            } => {
                let case = read_manifest(&manifest)?;
                let require_signature = attestation.is_some() || trusted_key.is_some();
                let proof = match attestation {
                    None => AttestationInput::Absent,
                    Some(path) => match serde_json::from_slice(&read_small(&path)?) {
                        Ok(value) => AttestationInput::Supplied(value),
                        Err(_) => AttestationInput::Malformed,
                    },
                };
                let capture = AnalyzedCapture::open_with_limit(capture, max_packets)?;
                let result = if report || require_signature {
                    case.verify_with_report(&capture, proof, trusted_key)?
                } else {
                    case.verify(&capture)?
                };
                let trusted = result
                    .report
                    .as_ref()
                    .is_some_and(|r| r.signature == SignatureStatus::Trusted);
                if !result.verified || (require_signature && !trusted) {
                    // The normal stdout wrapper treats a closed pipe as success.
                    // A verification failure must stay nonzero even in a pipeline.
                    write_result(std::io::stdout().lock(), &result)?;
                    return Err(if result.verified {
                        "a valid signature from the trusted publisher is required, see report"
                    } else {
                        "case replay failed, see report"
                    }
                    .into());
                }
                write_result(crate::output::stdout(), &result)?;
            }
        }
        Ok(())
    }
}

fn write_result(mut out: impl Write, result: &impl serde::Serialize) -> std::io::Result<()> {
    serde_json::to_writer(&mut out, result)?;
    writeln!(out)
}

fn read_manifest(path: &Path) -> Result<CaseManifest, Box<dyn std::error::Error>> {
    Ok(serde_json::from_reader(BufReader::new(File::open(path)?))?)
}

// Only the key and detached signature have this bound. Large manifests stream.
fn read_small(path: &Path) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    const LIMIT: usize = 4096;
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(LIMIT + 1));
    File::open(path)?
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > LIMIT {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "case key or attestation exceeds 4096 bytes",
        ));
    }
    Ok(bytes)
}

// Publish privately in the destination directory without replacing any path.
fn publish(path: &Path, value: &impl serde::Serialize) -> Result<(), Box<dyn std::error::Error>> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    {
        let mut out = BufWriter::new(&mut file);
        serde_json::to_writer(&mut out, value)?;
        out.flush()?;
    }
    file.as_file().sync_all()?;
    file.persist_noclobber(path)?;
    Ok(())
}
