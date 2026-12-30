use std::{env, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if fireshark_monitor::worker_entry() {
        return Ok(());
    }
    let mut args = env::args_os().skip(1);
    let mut path = None;
    let mut trusted_case_key = None;
    let mut filter_index = None;
    let mut filter_sources = Vec::new();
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
                    "fireshark-mcp\n\nUsage: fireshark-mcp [--trusted-case-key HEX] [--filter-index INDEX --filter-source CAPTURE ...] [--monitor-grant FILE [--allow-live] [--allow-packets] [--allow-export]]"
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
            Some("--filter-index") => {
                if filter_index.is_some() {
                    return Err("provide only one filter index".into());
                }
                filter_index = Some(PathBuf::from(args.next().ok_or("missing filter index")?));
            }
            Some("--filter-source") => {
                filter_sources.push(PathBuf::from(args.next().ok_or("missing filter source")?));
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
    let filter_grant = match filter_index {
        None if filter_sources.is_empty() => None,
        None => return Err("--filter-source requires --filter-index".into()),
        Some(index) => Some(fireshark_backend::index::FilterGrant::new(
            &index,
            &filter_sources,
        )?),
    };
    let grant = path
        .map(|p| fireshark_monitor::Launch::load(&p, live, packets, export))
        .transpose()?;
    tokio::runtime::Runtime::new()?.block_on(fireshark_mcp::server::serve_with_index_filter(
        grant,
        trusted_case_key,
        filter_grant,
    ))
}
