// Open test databases for deliberate corruption after a normal protected build.
pub fn editable(path: &std::path::Path) -> std::io::Result<rusqlite::Connection> {
    let db = rusqlite::Connection::open(path).map_err(std::io::Error::other)?;
    fireshark_backend::storage::Key::operator(false)?.unlock(&db)?;
    Ok(db)
}
