use std::{env, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if fireshark_monitor::worker_entry() {
        return Ok(());
    }
    let mut args = env::args_os().skip(1);
    let mut path = None;
    let mut live = false;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--help" | "-h") => {
                println!(
                    "fireshark-mcp\n\nUsage: fireshark-mcp [--monitor-grant FILE [--allow-live]]"
                );
                return Ok(());
            }
            Some("--monitor-grant") => {
                path = Some(PathBuf::from(args.next().ok_or("missing monitor grant")?))
            }
            Some("--allow-live") => live = true,
            _ => return Err("unknown server option".into()),
        }
    }
    if path.is_none() && live {
        return Err("provide a monitor grant to allow capture".into());
    }
    let grant = path
        .map(|p| fireshark_monitor::Launch::load(&p, live))
        .transpose()?;
    tokio::runtime::Runtime::new()?.block_on(fireshark_mcp::server::serve_with_grant(grant))
}
