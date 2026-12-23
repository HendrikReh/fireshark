use clap::Subcommand;
use fireshark_monitor::{Grant, Launch, packets::Interval, status, stop};
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum Monitor {
    /// Start a bounded worker from an explicit local grant
    Start {
        grant: PathBuf,
        /// Allow the grant to open a live interface (experimental)
        #[arg(long)]
        allow_live: bool,
        /// Separately authorize the configured encrypted packet ring
        #[arg(long)]
        allow_packets: bool,
    },
    /// Create a new private packet key, outside the recording directory
    Keygen { path: PathBuf },
    /// Show retained packet intervals, hashes and recent loss
    Window {
        grant: PathBuf,
        #[arg(long, default_value_t = 0)]
        after: u64,
    },
    /// Preserve whole segments overlapping an inclusive monitor-clock interval
    Pin {
        grant: PathBuf,
        #[arg(long)]
        start_ms: u64,
        #[arg(long)]
        end_ms: u64,
    },
    /// Authenticate and export pinned segments to the configured new pcapng file
    Export {
        grant: PathBuf,
        #[arg(long)]
        start_ms: u64,
        #[arg(long)]
        end_ms: u64,
    },
    /// Page through retained metadata, newest observations first
    Flows {
        grant: PathBuf,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long)]
        before: Option<u64>,
    },
    /// Report separate kernel, queue and decoding counters
    Status { directory: PathBuf },
    /// Request termination and wait for final counters
    Stop { directory: PathBuf },
}

pub fn run(action: Monitor) -> Result<(), Box<dyn std::error::Error>> {
    let result = match action {
        Monitor::Start {
            grant,
            allow_live,
            allow_packets,
        } => Launch::load(&grant, allow_live, allow_packets, false)?.start()?,
        Monitor::Keygen { path } => {
            fireshark_monitor::keygen(&path)?;
            return Ok(());
        }
        Monitor::Window { grant, after } => return print_json(Grant::read(&grant)?.window(after)?),
        Monitor::Pin {
            grant,
            start_ms,
            end_ms,
        } => return print_json(Grant::read(&grant)?.pin(Interval { start_ms, end_ms })?),
        Monitor::Export {
            grant,
            start_ms,
            end_ms,
        } => return print_json(Grant::read(&grant)?.export(Interval { start_ms, end_ms })?),
        Monitor::Flows {
            grant,
            limit,
            before,
        } => {
            let history = fireshark_monitor::Grant::read(&grant)?.flows(limit, before)?;
            return print_json(history);
        }
        Monitor::Status { directory } => status(&directory)?,
        Monitor::Stop { directory } => stop(&directory)?,
    };
    print_json(result)
}

fn print_json(result: impl serde::Serialize) -> Result<(), Box<dyn std::error::Error>> {
    outln!("{}", serde_json::to_string(&result)?);
    Ok(())
}
