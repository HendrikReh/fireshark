//! Standard output and error that tolerate a reader leaving early.
//!
//! `println!` panics when the reading end of a pipe closes, as in
//! `fireshark summary capture.pcap | head`. Write through [`stdout`] or
//! `outln!` instead. A closed reader then ends the command as an ordinary
//! error, so temporary files are still removed, and `main` exits quietly.
//!
//! SIGPIPE stays ignored on purpose. `monitor start` writes to its worker
//! through a pipe and must see that failure as an error.

use std::io::{self, ErrorKind, StdoutLock, Write};
use std::sync::atomic::{AtomicBool, Ordering};

static CLOSED: AtomicBool = AtomicBool::new(false);

/// Whether the reader of standard output has gone. Broken pipes elsewhere,
/// such as to the monitor worker, do not count.
pub fn closed() -> bool {
    CLOSED.load(Ordering::Relaxed)
}

pub struct Stdout(StdoutLock<'static>);

pub fn stdout() -> Stdout {
    Stdout(io::stdout().lock())
}

fn note<T>(result: io::Result<T>) -> io::Result<T> {
    if let Err(error) = &result
        && error.kind() == ErrorKind::BrokenPipe
    {
        CLOSED.store(true, Ordering::Relaxed);
    }
    result
}

impl Write for Stdout {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        note(self.0.write(bytes))
    }

    fn flush(&mut self) -> io::Result<()> {
        note(self.0.flush())
    }
}

/// Like `print!`, but returns the write error to the caller.
macro_rules! out {
    ($($arg:tt)*) => {
        ::std::io::Write::write_fmt(&mut $crate::output::stdout(), format_args!($($arg)*))?
    };
}

/// Like `println!`, but returns the write error to the caller.
macro_rules! outln {
    () => { out!("\n") };
    ($($arg:tt)*) => { out!("{}\n", format_args!($($arg)*)) };
}

/// Like `eprintln!`, but a diagnostic nobody can read is dropped.
macro_rules! errln {
    ($($arg:tt)*) => {{
        let _ = ::std::io::Write::write_fmt(
            &mut ::std::io::stderr(),
            format_args!("{}\n", format_args!($($arg)*)),
        );
    }};
}
