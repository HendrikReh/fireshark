fn main() {
    println!("cargo:rerun-if-changed=src/capture.c");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        cc::Build::new()
            .file("src/capture.c")
            .warnings_into_errors(true)
            .compile("capture");
        println!("cargo:rustc-link-lib=pcap");
    }
}
