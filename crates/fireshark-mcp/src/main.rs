use std::{env, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if fireshark_monitor::worker_entry() {
        return Ok(());
    }
    let mut args = env::args_os().skip(1);
    let mut path = None;
    let mut trusted_case_key = None;
    let mut live = false;
    let mut packets = false;
    let mut export = false;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--version" | "-V") => {
                println!("fireshark-mcp {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            Some("--help" | "-h") => {
                println!(
                    "fireshark-mcp\n\nUsage: fireshark-mcp [--trusted-case-key HEX] [--monitor-grant FILE [--allow-live] [--allow-packets] [--allow-export]]"
                );
                return Ok(());
            }
            Some("--trusted-case-key") => {
                if trusted_case_key.is_some() {
                    return Err("provide only one trusted case key".into());
                }
                let key = args.next().ok_or("missing trusted case key")?;
                trusted_case_key = Some(key.to_str().ok_or("invalid trusted case key")?.parse()?);
            }
            Some("--monitor-grant") => {
                path = Some(PathBuf::from(args.next().ok_or("missing monitor grant")?))
            }
            Some("--allow-live") => live = true,
            Some("--allow-packets") => packets = true,
            Some("--allow-export") => export = true,
            _ => return Err("unknown server option".into()),
        }
    }
    if path.is_none() && (live || packets || export) {
        return Err("provide a monitor grant to allow capture".into());
    }
    let grant = path
        .map(|p| fireshark_monitor::Launch::load(&p, live, packets, export))
        .transpose()?;
    tokio::runtime::Runtime::new()?.block_on(fireshark_mcp::server::serve_with_options(
        grant,
        trusted_case_key,
    ))
}
