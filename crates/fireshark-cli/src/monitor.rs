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
    /// Report separate kernel, queue and decoding counters
    Status { directory: PathBuf },
    /// Request termination and wait for final counters
    Stop { directory: PathBuf },
}

pub fn run(action: Monitor) -> Result<(), Box<dyn std::error::Error>> {
    let result = match action {
        Monitor::Start { grant, allow_live } => Launch::load(&grant, allow_live)?.start()?,
        Monitor::Status { directory } => status(&directory)?,
        Monitor::Stop { directory } => stop(&directory)?,
    };
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}
