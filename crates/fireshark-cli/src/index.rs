use clap::Subcommand;
use fireshark_backend::index::{Index, IndexQuery};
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
        /// Emit the first provisional decoded observation per segment on stderr
        #[arg(long)]
        progress: bool,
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
    /// Page frames across segments by observed time, identity, name or connection
    Query {
        index: PathBuf,
        /// Inclusive Unix nanoseconds
        #[arg(long)]
        start_ns: Option<String>,
        /// Exclusive Unix nanoseconds
        #[arg(long)]
        end_ns: Option<String>,
        #[arg(long)]
        segment: Option<u32>,
        #[arg(long, requires = "segment")]
        stream: Option<u32>,
        #[arg(long)]
        app: Option<String>,
        #[arg(long)]
        process: Option<String>,
        #[arg(long)]
        pid: Option<u32>,
        /// DNS question, answer owner or TLS SNI
        #[arg(long)]
        name: Option<String>,
        /// Continuation token from next_cursor
        #[arg(long)]
        after: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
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
            progress,
        } => {
            let db = Index::build_with(&index, &sources, rebuild, None, |segment, packet| {
                if progress && let Some(origin) = packet.frame().origin() {
                    let summary = packet.summary();
                    eprintln!(
                        "{}",
                        serde_json::json!({
                            "provisional":true,"segment":segment,"frame":origin.frame_number,
                            "protocol":summary.protocol,"source":summary.source,"destination":summary.destination,
                            "stream_id":packet.stream_id()
                        })
                    );
                }
            })?;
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
        IndexCommand::Query {
            index,
            start_ns,
            end_ns,
            segment,
            stream,
            app,
            process,
            pid,
            name,
            after,
            limit,
        } => {
            let query = IndexQuery {
                start_ns,
                end_ns,
                segment,
                stream,
                app,
                process,
                pid,
                name,
                after,
                limit,
            };
            println!(
                "{}",
                serde_json::to_string(&Index::open(&index)?.query(&query)?)?
            );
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
