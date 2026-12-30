//! Private JSON-lines transport for the bundled viewer. Legacy callers do not
//! send a handshake and keep the original, unwrapped output.
use std::io::{self, BufRead, Read, Write};

use serde::{Deserialize, Serialize};

const PROTOCOL_VERSION: u16 = 1;
const MAX_HELLO: u64 = 4096;

#[derive(Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Browse,
    Changes,
}

#[derive(Deserialize)]
struct Offer {
    protocol_versions: Vec<u16>,
    capability: Capability,
    result_versions: Vec<u16>,
}

#[derive(Serialize)]
struct Selection {
    protocol_version: u16,
    capability: Capability,
    result_version: u16,
}

#[derive(Clone, Copy)]
pub enum Wire {
    Legacy,
    Viewer { result_version: u16 },
}

impl Wire {
    /// Select a schema for this process before opening any recording. A version
    /// of the transport can support different result versions for each command.
    pub fn negotiate(enabled: bool, capability: Capability) -> io::Result<Self> {
        if !enabled {
            return Ok(Self::Legacy);
        }
        let mut line = Vec::new();
        io::stdin()
            .lock()
            .take(MAX_HELLO)
            .read_until(b'\n', &mut line)?;
        if !line.ends_with(b"\n") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing or oversized viewer offer",
            ));
        }
        let offer: Offer = serde_json::from_slice(&line)?;
        let result_version = match capability {
            Capability::Browse => 1,
            Capability::Changes => 1,
        };
        if offer.capability != capability
            || !offer.protocol_versions.contains(&PROTOCOL_VERSION)
            || !offer.result_versions.contains(&result_version)
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "incompatible viewer protocol, capability or result version",
            ));
        }
        send(&Selection {
            protocol_version: PROTOCOL_VERSION,
            capability,
            result_version,
        })?;
        Ok(Self::Viewer { result_version })
    }

    pub fn reply(self, result: &impl Serialize) -> io::Result<()> {
        #[derive(Serialize)]
        struct Reply<T> {
            result_version: u16,
            result: T,
        }
        match self {
            Self::Legacy => send(result),
            Self::Viewer { result_version } => send(&Reply {
                result_version,
                result,
            }),
        }
    }
}

fn send(value: &impl Serialize) -> io::Result<()> {
    let mut out = crate::output::stdout();
    serde_json::to_writer(&mut out, value)?;
    writeln!(out)?;
    out.flush()
}
