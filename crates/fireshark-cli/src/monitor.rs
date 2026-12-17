use clap::Subcommand;
use fireshark_monitor::{Launch, status, stop};
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum Monitor {
    /// Start a bounded worker from an explicit local grant
    Start {
        grant: PathBuf,
        /// Allow the grant to open a live interface
        #[arg(long)]
        allow_live: bool,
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
        Monitor::Start { grant, allow_live } => Launch::load(&grant, allow_live)?.start()?,
        Monitor::Flows {
            grant,
            limit,
            before,
        } => {
            let history = fireshark_monitor::Grant::read(&grant)?.flows(limit, before)?;
            println!("{}", serde_json::to_string(&history)?);
            return Ok(());
        }
        Monitor::Status { directory } => status(&directory)?,
        Monitor::Stop { directory } => stop(&directory)?,
    };
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}
