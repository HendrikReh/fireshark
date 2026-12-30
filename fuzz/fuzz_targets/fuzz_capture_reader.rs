#![no_main]
use libfuzzer_sys::fuzz_target;
use std::io::Write;

fuzz_target!(|data: &[u8]| {
    // A runner that cannot stage the input never exercised the reader.
    let mut tmp = tempfile::NamedTempFile::new().expect("create synthetic input");
    tmp.write_all(data).expect("stage synthetic input");
    let path = tmp.path().to_path_buf();
    if let Ok(reader) = fireshark_file::CaptureReader::open(&path) {
        for frame in reader {
            let _ = frame;
        }
    }
});
