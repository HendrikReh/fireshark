use std::{env, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if fireshark_monitor::worker_entry() {
        return Ok(());
    }
    let mut args = env::args_os().skip(1);
    let mut captures = Vec::new();
    let mut directories = Vec::new();
    let mut workspace = None;
    let mut history = false;
    let mut case_export = false;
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
                    "fireshark-mcp\n\nUsage: fireshark-mcp [--workspace FILE | [--capture FILE ...] [--directory DIR ...] [--allow-history] [--allow-case-export]] [--trusted-case-key HEX] [--filter-index INDEX --filter-source CAPTURE ...] [--monitor-grant FILE [--allow-live] [--allow-packets] [--allow-export]]\n\nWithout grants only tool and field discovery is available."
                );
                return Ok(());
            }
            Some("--capture") => {
                captures.push(PathBuf::from(args.next().ok_or("missing capture")?))
            }
            Some("--directory") => {
                directories.push(PathBuf::from(args.next().ok_or("missing directory")?))
            }
            Some("--workspace") => {
                if workspace.is_some() {
                    return Err("provide only one workspace".into());
                }
                workspace = Some(PathBuf::from(args.next().ok_or("missing workspace")?));
            }
            Some("--allow-history") => history = true,
            Some("--allow-case-export") => case_export = true,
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
    let offline = if let Some(path) = workspace {
        if !captures.is_empty() || !directories.is_empty() || history || case_export {
            return Err(
                "configure offline permissions inside --workspace or use direct selections".into(),
            );
        }
        fireshark_mcp::offline::OfflineGrant::load(&path)?
    } else {
        fireshark_mcp::offline::OfflineGrant::selected(captures, directories, history, case_export)?
    };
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
    tokio::runtime::Runtime::new()?.block_on(fireshark_mcp::server::serve_with_offline_grant(
        offline,
        grant,
        trusted_case_key,
        filter_grant,
    ))
}
