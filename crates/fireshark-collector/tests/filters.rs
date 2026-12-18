#![cfg(target_os = "macos")]
#[test]
fn offline_bpf_compilation_and_limits() {
    let check = |expression: &str, snap: &str| {
        std::process::Command::new(env!("CARGO_BIN_EXE_fireshark-collector"))
            .args(["--check", "lo0", expression, snap, "5", "0"])
            .output()
            .unwrap()
            .status
            .code()
    };
    assert_eq!(check("udp and port 53", "128"), Some(0));
    assert_eq!(check("((( broken", "128"), Some(14));
    assert_eq!(check("udp", "65536"), Some(2));
}
