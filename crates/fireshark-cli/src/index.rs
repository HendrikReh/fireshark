use clap::Subcommand;
use fireshark_backend::index::Index;
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum IndexCommand {
    /// Build a private SQLite index in the specified location
    Build {
        index: PathBuf,
        #[arg(required=true,num_args=1..)]
        sources: Vec<PathBuf>,
        /// Atomically replace an existing Fireshark index after a successful import
        #[arg(long)]
        rebuild: bool,
    },
    /// Recompute every source SHA-256 and check SQLite integrity
    Verify { index: PathBuf },
    /// Decode one original frame by zero-based segment and one-based frame number
    Detail {
        index: PathBuf,
        segment: u32,
        frame: u64,
        source: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Page findings from a single segment without retaining packets
    Audit {
        index: PathBuf,
        segment: u32,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
}

pub fn run(args: IndexCommand) -> Result<(), Box<dyn std::error::Error>> {
    match args {
        IndexCommand::Build {
            index,
            sources,
            rebuild,
        } => {
            let db = Index::build(&index, &sources, rebuild)?;
            println!("{}", serde_json::to_string(db.segments())?);
        }
        IndexCommand::Verify { index } => {
            let db = Index::open(&index)?;
            db.verify()?;
            println!("{}", serde_json::to_string(db.segments())?);
        }
        IndexCommand::Detail {
            index,
            segment,
            frame,
            source,
            json,
        } => {
            let db = Index::open(&index)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&db.detail(segment, frame, &source)?)?
                );
            } else {
                let (_, packet) = db.decode(segment, frame, &source)?;
                crate::detail::render(packet, frame.try_into()?)?;
            }
        }
        IndexCommand::Audit {
            index,
            segment,
            profile,
            offset,
            limit,
        } => {
            let db = Index::open(&index)?;
            println!(
                "{}",
                serde_json::to_string(&db.audit_page(
                    segment,
                    profile.as_deref(),
                    offset,
                    limit
                )?)?
            );
        }
    }
    Ok(())
}
