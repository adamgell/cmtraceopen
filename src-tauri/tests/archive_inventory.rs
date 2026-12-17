#![cfg(feature = "event-log")]

use std::io::{Cursor, Write};
use std::sync::RwLock;

use app_lib::event_log::models::EvtxCoverageGapKind;
use app_lib::event_log::parser::parse_evtx_files;
use app_lib::event_log::provider_db::ProviderStore;
use cmtraceopen_parser::eventmap::MapRegistry;
use zip::write::SimpleFileOptions;

#[test]
fn unsafe_directory_keeps_its_kind_and_unsupported_gap() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("unsafe.zip");
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    writer
        .add_directory("ok/", SimpleFileOptions::default())
        .unwrap();
    let mut bytes = writer.finish().unwrap().into_inner();
    let central = bytes.windows(4).rposition(|w| w == b"PK\x01\x02").unwrap();
    // Keep both filenames identical without relying on writer sanitization.
    for offset in [30, central + 46] {
        assert_eq!(&bytes[offset..offset + 3], b"ok/");
        bytes[offset..offset + 2].copy_from_slice(b"..");
    }
    std::fs::write(&path, bytes).unwrap();
    let result = parse_evtx_files(
        &[path.to_string_lossy().into_owned()],
        &RwLock::new(MapRegistry::new()),
        &RwLock::new(ProviderStore::default()),
    )
    .unwrap();
    assert_eq!(result.archive_members.len(), 1);
    let member = &result.archive_members[0];
    assert_eq!(serde_json::to_value(member.kind).unwrap(), "directory");
    assert_eq!(serde_json::to_value(member.outcome).unwrap(), "unsupported");
    assert!(member.sha256.is_none());
    assert_eq!(result.coverage_gaps.len(), 1);
    assert_eq!(
        result.coverage_gaps[0].kind,
        EvtxCoverageGapKind::Unsupported
    );
    assert_eq!(result.coverage_gaps[0].source, member.path);
    assert_eq!(result.parse_errors, 1);
}

#[test]
fn inventory_cap_preserves_only_the_unread_directory_symlink_gap() {
    let root = tempfile::tempdir().unwrap();
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    writer.add_directory("logs/", options).unwrap();
    for name in ["logs/app.reg", "logs/app.bin"] {
        writer.start_file(name, options).unwrap();
        writer.write_all(b"Archive member").unwrap();
    }
    for index in 3..512 {
        writer
            .add_directory(format!("dir-{index}/"), options)
            .unwrap();
    }
    let inventory = writer.finish().unwrap().into_inner();
    let mut paths = Vec::new();
    for index in 0..8 {
        let path = root.path().join(format!("{index}.zip"));
        std::fs::write(&path, &inventory).unwrap();
        paths.push(path.to_string_lossy().into_owned());
    }

    // A trailing slash must not hide a Unix symlink mode stored by a DOS host.
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    writer.add_directory("link/", options).unwrap();
    let mut bytes = writer.finish().unwrap().into_inner();
    let central = bytes.windows(4).rposition(|w| w == b"PK\x01\x02").unwrap();
    bytes[central + 5] = 0;
    bytes[central + 38..central + 42].copy_from_slice(&(0o120777_u32 << 16).to_le_bytes());
    let path = root.path().join("8.zip");
    std::fs::write(&path, bytes).unwrap();
    paths.push(path.to_string_lossy().into_owned());

    let result = parse_evtx_files(
        &paths,
        &RwLock::new(MapRegistry::new()),
        &RwLock::new(ProviderStore::default()),
    )
    .unwrap();
    assert_eq!(result.coverage_gaps.len(), 1);
    let gap = &result.coverage_gaps[0];
    assert_eq!(gap.kind, EvtxCoverageGapKind::Unsupported);
    assert!(gap.source.trim_end_matches('/').ends_with("8.zip::link"));
    assert!(gap.reason.contains("symbolic-link"));
    assert_eq!(result.parse_errors, 1);
    assert_eq!(result.error_messages.len(), 1);
    assert_eq!(result.total_records, 0);
    assert_eq!(result.archive_members.len(), 4096);
    for (member, kind) in result
        .archive_members
        .iter()
        .zip(["directory", "registry", "binary"])
    {
        assert_eq!(serde_json::to_value(member.kind).unwrap(), kind);
        assert_eq!(
            serde_json::to_value(member.outcome).unwrap(),
            "inventoryOnly"
        );
        assert_eq!(
            member.sha256.as_ref().map(String::len),
            (kind != "directory").then_some(64)
        );
    }
    let summary = result.archive_members.last().unwrap();
    assert_eq!(summary.path, "<archive member metadata: 2 omitted>");
    assert_eq!(serde_json::to_value(summary.outcome).unwrap(), "limit");
    assert_eq!(serde_json::to_value(summary).unwrap()["omittedCount"], 2);
}

#[test]
fn dos_host_fifo_members_are_unsupported_even_with_a_directory_name() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("fifo.zip");
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    writer.start_file("fifo.bin", options).unwrap();
    writer.add_directory("fifo/", options).unwrap();
    let mut bytes = writer.finish().unwrap().into_inner();
    let headers: Vec<_> = bytes
        .windows(4)
        .enumerate()
        .filter_map(|(i, w)| (w == b"PK\x01\x02").then_some(i))
        .collect();
    assert_eq!(headers.len(), 2);
    for central in headers {
        bytes[central + 5] = 0;
        bytes[central + 38..central + 42].copy_from_slice(&(0o010644_u32 << 16).to_le_bytes());
    }
    std::fs::write(&path, bytes).unwrap();
    let result = parse_evtx_files(
        &[path.to_string_lossy().into_owned()],
        &RwLock::new(MapRegistry::new()),
        &RwLock::new(ProviderStore::default()),
    )
    .unwrap();
    assert_eq!(result.archive_members.len(), 2);
    assert_eq!(result.coverage_gaps.len(), 2);
    assert_eq!(result.parse_errors, 2);
    for member in &result.archive_members {
        assert_eq!(serde_json::to_value(member.outcome).unwrap(), "unsupported");
        assert!(member.sha256.is_none());
        assert!(result.coverage_gaps.iter().any(|gap| {
            gap.kind == EvtxCoverageGapKind::Unsupported && gap.source == member.path
        }));
    }
}
