//! Dedicated, unprivileged libpcap adapter. Only emits records to its parent.
#[cfg(target_os = "macos")]
fn main() -> std::process::ExitCode {
    use std::{ffi::CString, os::raw::c_char, process::ExitCode};
    unsafe extern "C" {
        fn fs_capture(
            device: *const c_char,
            bpf: *const c_char,
            snap: i32,
            seconds: u32,
            limit: u64,
            check_only: i32,
        ) -> i32;
    }
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [mode, device, bpf, snap, seconds, limit] = args.as_slice() else {
        return ExitCode::from(2);
    };
    let (Ok(snap @ 64..=65535), Ok(seconds @ 1..=86400), Ok(limit)) = (
        snap.parse::<i32>(),
        seconds.parse::<u32>(),
        limit.parse::<u64>(),
    ) else {
        return ExitCode::from(2);
    };
    if !matches!(mode.as_str(), "--live" | "--check")
        || device.is_empty()
        || device.len() > 15
        || !device
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_')
        || bpf.trim().is_empty()
        || bpf.len() > 4096
        || bpf.chars().any(char::is_control)
    {
        return ExitCode::from(2);
    }
    let (Ok(device), Ok(filter)) = (CString::new(device.as_str()), CString::new(bpf.as_str()))
    else {
        return ExitCode::from(2);
    };
    // SAFETY: both NUL-terminated inputs outlive the call. C retains no pointers.
    let code = unsafe {
        fs_capture(
            device.as_ptr(),
            filter.as_ptr(),
            snap,
            seconds,
            limit,
            i32::from(mode == "--check"),
        )
    };
    ExitCode::from(code as u8)
}

#[cfg(not(target_os = "macos"))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(17)
}
