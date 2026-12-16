use std::io::Write;

use fireshark_file::{CaptureError, CaptureReader};

#[test]
fn rejects_capture_shorter_than_magic_prefix() {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(&[0x0a, 0x0d, 0x0d]).unwrap();

    assert!(matches!(
        CaptureReader::open(file.path()),
        Err(CaptureError::UnsupportedFormat)
    ));
}
