#[path = "support/index.rs"]
mod db;
use db::editable;
use fireshark_backend::index::{FilterGrant, Index, IndexError, IndexQuery};
use std::{
    fs,
    path::{Path, PathBuf},
};

fn source() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/smoke/quic.pcapng")
}

fn must_rebuild(path: &Path) {
    let Err(err) = Index::open(path) else {
        panic!("accepted stale index");
    };
    assert!(err.to_string().contains("--rebuild"), "{err}");
    assert!(FilterGrant::new(path, &[source()]).is_err());
}

#[test]
fn old_generations_require_explicit_rebuild_even_if_the_source_is_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.sqlite");
    for version in 1..=3 {
        drop(Index::build(&path, &[source()], true).unwrap());
        let db = editable(&path).unwrap();
        db.execute_batch("DROP TABLE generation").unwrap();
        if version < 3 {
            db.execute_batch("ALTER TABLE frames DROP COLUMN hello")
                .unwrap();
        }
        if version == 1 {
            db.execute_batch(
                "ALTER TABLE frames DROP COLUMN replay; DELETE FROM tags WHERE kind='name'",
            )
            .unwrap();
        } else if version == 2 {
            db.execute_batch(
                "CREATE INDEX replay_frames ON frames(seg,stream,number) WHERE replay != 0",
            )
            .unwrap();
        }
        db.pragma_update(None, "user_version", version).unwrap();
        drop(db);
        let before = fs::read(&path).unwrap();
        must_rebuild(&path);
        assert!(Index::build(&path, &[source()], false).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        let rebuilt = Index::build(&path, &[source()], true).unwrap();
        rebuilt.verify().unwrap();
        let hits = rebuilt
            .query(&IndexQuery {
                name: Some("split.example".into()),
                ..Default::default()
            })
            .unwrap()
            .hits;
        assert_eq!(hits[0].frame.frame_number, 12);
    }
}

#[test]
fn directory_and_semantic_versions_must_match_the_published_generation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("idx");
    let other = source().with_file_name("split-tls.pcapng");
    let sources = [source(), other];
    let db = Index::build(&path, &sources, false).unwrap();
    let metadata = serde_json::to_value(db.segments()).unwrap();
    let generation = &metadata[0]["generation"];
    assert_eq!(generation, &metadata[1]["generation"]);
    assert_eq!(generation["schema_version"], 4);
    assert_eq!(generation["decoder_version"], 1);
    assert_eq!(generation["field_version"], 1);
    assert_eq!(generation["filter_version"], 1);
    assert_eq!(generation["rules_version"], "native-audit-4");
    assert_eq!(generation["id"].as_str().unwrap().len(), 32);
    drop(db);
    for change in [
        "UPDATE generation SET decoder_version=0",
        "UPDATE generation SET field_version=99",
        "UPDATE generation SET filter_version=0",
        "UPDATE generation SET rules_version='native-audit-3'",
        "UPDATE generation SET facts='unknown'",
        "DELETE FROM generation",
        "UPDATE segments SET sha=(SELECT sha FROM segments WHERE segment=1) WHERE segment=0",
        "DELETE FROM segments WHERE segment=1",
    ] {
        editable(&path).unwrap().execute(change, []).unwrap();
        must_rebuild(&path);
        Index::build(&path, &sources, true)
            .unwrap()
            .verify()
            .unwrap();
    }
}

#[test]
fn unfiltered_cursor_is_invalid_after_rebuilding_identical_sources() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("idx");
    let first = Index::build(&path, &[source()], false).unwrap();
    let mut query = IndexQuery {
        limit: Some(1),
        ..Default::default()
    };
    query.after = Some(first.query(&query).unwrap().next_cursor.unwrap());
    Index::open(&path).unwrap().query(&query).unwrap();
    let next = Index::build(&path, &[source()], true).unwrap();
    assert!(next.query(&query).is_err());
}

#[test]
fn replacement_preserves_notes_and_rejects_changes_during_import() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("idx");
    drop(Index::build(&path, &[source()], false).unwrap());
    let add_notes = || {
        editable(&path).unwrap().execute_batch(
            "CREATE TABLE analyst_notes(text TEXT); INSERT INTO analyst_notes VALUES('keep me')"
        ).unwrap();
    };
    assert!(Index::build_with(&path, &[source()], true, None, |_, _| add_notes()).is_err());
    let annotated = fs::read(&path).unwrap();
    assert!(Index::build(&path, &[source()], true).is_err());
    assert_eq!(fs::read(&path).unwrap(), annotated);
    let note: String = editable(&path)
        .unwrap()
        .query_row("SELECT text FROM analyst_notes", [], |row| row.get(0))
        .unwrap();
    assert_eq!(note, "keep me");
}

#[test]
fn changed_source_blocks_frame_references_and_delivery_of_later_findings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("idx");
    let capture = dir.path().join("capture");
    fs::copy(
        source().with_file_name("cleartext-observations.pcap"),
        &capture,
    )
    .unwrap();
    let db = Index::build(&path, std::slice::from_ref(&capture), false).unwrap();
    let mut seen = 0;
    let result = db.visit_findings(0, None, |_| {
        seen += 1;
        fs::write(&capture, b"replaced").unwrap();
        Ok(true)
    });
    assert!(matches!(result, Err(IndexError::Stale(0))));
    assert_eq!(seen, 1);
    assert!(matches!(
        db.frame_numbers(0, &[0]),
        Err(IndexError::Stale(0))
    ));
}

#[test]
fn rebuild_cannot_discard_notes_in_an_extended_or_renamed_column() {
    let dir = tempfile::tempdir().unwrap();
    for change in [
        "ALTER TABLE segments ADD COLUMN notes TEXT",
        "ALTER TABLE segments RENAME COLUMN first_ns TO notes",
    ] {
        let path = dir.path().join("idx");
        drop(Index::build(&path, &[source()], false).unwrap());
        editable(&path)
            .unwrap()
            .execute_batch(&format!(
                "{change}; UPDATE segments SET notes='keep this annotation'"
            ))
            .unwrap();
        let before = fs::read(&path).unwrap();
        assert!(Index::build(&path, &[source()], true).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        fs::remove_file(path).unwrap();
    }
}

#[test]
fn legacy_plaintext_requires_rebuild_and_active_or_extended_indexes_are_preserved() {
    use fireshark_backend::storage::Maintenance;
    let dir = tempfile::tempdir().unwrap();
    let tmp = tempfile::NamedTempFile::new_in(&dir).unwrap();
    let path = tmp.path();
    let legacy = rusqlite::Connection::open(path).unwrap();
    legacy
        .execute_batch(include_str!("../src/index/schema.sql"))
        .unwrap();
    legacy
        .execute_batch("PRAGMA application_id=0x4653484b; PRAGMA user_version=4")
        .unwrap();
    drop(legacy);
    must_rebuild(path);
    assert!(Index::maintain(path, Maintenance::Delete).is_err());
    let active = Index::build(path, &[source()], true).unwrap();
    active.verify().unwrap();
    assert!(Index::maintain(path, Maintenance::Delete).is_err());
    drop(active);
    editable(path)
        .unwrap()
        .execute_batch("CREATE TABLE notes(note TEXT)")
        .unwrap();
    assert!(Index::maintain(path, Maintenance::Delete).is_err());
    assert!(path.exists());
}
