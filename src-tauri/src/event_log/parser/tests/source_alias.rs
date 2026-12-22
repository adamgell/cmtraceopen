use super::*;

fn aliases() -> (tempfile::TempDir, [String; 2]) {
    let cwd = std::env::current_dir().unwrap();
    let root = tempfile::tempdir_in(&cwd).unwrap();
    let path = root.path().join("events.zip");
    let mut archive = zip::ZipWriter::new(fs::File::create(&path).unwrap());
    archive
        .start_file("logs/first.log", zip::write::SimpleFileOptions::default())
        .unwrap();
    archive.write_all(b"first archive record").unwrap();
    archive.finish().unwrap();
    let relative = path
        .strip_prefix(&cwd)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    (root, [relative, path.to_str().unwrap().to_owned()])
}

fn direct(paths: [String; 2]) -> EventLogSourceManifest {
    EventLogSourceManifest {
        entries: paths
            .into_iter()
            .map(|path| EventLogSource {
                source_id: path.clone(),
                path,
                kind: EventLogSourceKind::Archive,
            })
            .collect(),
        coverage: vec![],
    }
}

#[test]
fn source_alias_build_collapses_only_the_same_local_file() {
    let (root, paths) = aliases();
    let other = root.path().join("other.zip");
    fs::copy(&paths[1], &other).unwrap();
    let mut inputs = paths.to_vec();
    inputs.push(other.to_str().unwrap().to_owned());
    for (name, bytes) in [
        ("Application.evtx", "not an evtx fixture"),
        ("Application.evtx.1", "rotated"),
    ] {
        let path = root.path().join(name);
        fs::write(&path, bytes).unwrap();
        inputs.push(path.to_str().unwrap().to_owned());
    }
    for _ in 0..2 {
        let manifest = build_source_manifest(&inputs).unwrap();
        assert!(manifest.coverage.is_empty());
        let mut names: Vec<_> = manifest
            .entries
            .iter()
            .map(|entry| {
                Path::new(&entry.path)
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
            })
            .collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "Application.evtx",
                "Application.evtx.1",
                "events.zip",
                "other.zip"
            ]
        );
        inputs.reverse();
    }
}

#[test]
fn source_alias_validation_collapses_direct_manifest_entries() {
    let (_root, paths) = aliases();
    let validated = validate_source_manifest(&direct(paths));
    assert!(validated.coverage.is_empty());
    assert_eq!(validated.entries.len(), 1);
    assert_eq!(validated.entries[0].kind, EventLogSourceKind::Archive);
}

#[test]
fn source_alias_direct_manifest_parses_archive_member_once() {
    let (_root, paths) = aliases();
    let result = parse_evtx_manifest(
        &direct(paths),
        &RwLock::new(MapRegistry::new()),
        &RwLock::new(ProviderStore::default()),
    )
    .unwrap();
    assert_eq!(result.parse_errors, 0);
    assert_eq!(result.total_records, 1);
    assert_eq!(result.records.len(), 1);
    assert_eq!(result.records[0].message, "first archive record");
}

#[test]
fn source_alias_relative_first_keeps_cwd_private() {
    let (_root, paths) = aliases();
    let relative = paths[0].replace('\\', "/");
    let id = if cfg!(windows) {
        relative.to_ascii_lowercase()
    } else {
        relative.clone()
    };
    let expected = serde_json::json!({"entries":[{"path":relative,"sourceId":id,"kind":"archive"}],"coverage":[]});
    for manifest in [
        build_source_manifest(&paths).unwrap(),
        validate_source_manifest(&direct(paths)),
    ] {
        assert_eq!(serde_json::to_value(manifest).unwrap(), expected);
    }
}

#[test]
fn source_alias_same_basename_and_forged_ids_keep_both_files() {
    let (root, [relative, absolute]) = aliases();
    let other = root.path().join("other/events.zip");
    fs::create_dir(other.parent().unwrap()).unwrap();
    fs::copy(absolute, &other).unwrap();
    let paths = [relative, other.to_str().unwrap().to_owned()];
    let mut supplied = direct(paths.clone());
    for entry in &mut supplied.entries {
        entry.source_id = "collision".into();
    }
    for manifest in [
        build_source_manifest(&paths).unwrap(),
        validate_source_manifest(&supplied),
    ] {
        assert!(manifest.coverage.is_empty());
        assert_eq!(manifest.entries.len(), 2);
        assert_ne!(manifest.entries[0].source_id, manifest.entries[1].source_id);
        for path in &paths {
            assert!(manifest
                .entries
                .iter()
                .any(|e| Path::new(&e.path) == Path::new(path)));
        }
    }
}

#[cfg(unix)]
#[test]
fn source_alias_rejects_symlink_before_parent_cleanup() {
    let (root, [relative, absolute]) = aliases();
    fs::create_dir(root.path().join("child")).unwrap();
    std::os::unix::fs::symlink("child", root.path().join("link")).unwrap();
    let through_link = Path::new(&relative)
        .parent()
        .unwrap()
        .join("link/../events.zip");
    let paths = [absolute.clone(), through_link.to_str().unwrap().to_owned()];
    for manifest in [
        build_source_manifest(&paths).unwrap(),
        validate_source_manifest(&direct(paths.clone())),
    ] {
        assert_eq!(manifest.entries.len(), 1);
        assert_eq!(manifest.entries[0].path, absolute);
        assert!(
            matches!(manifest.coverage.as_slice(), [SourceCoverage::Unsupported { path, reason }] if path == &paths[1] && reason.contains("reparse"))
        );
    }
}

#[cfg(windows)]
#[test]
fn source_alias_drive_relative_parent_keeps_the_selected_archive() {
    use std::path::{Component, Prefix};
    let cwd = std::env::current_dir().unwrap();
    let Some(Component::Prefix(prefix)) = cwd.components().next() else {
        panic!("Windows working directory must have a prefix");
    };
    let drive = match prefix.kind() {
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => char::from(letter),
        _ => return, // UNC working directories have no current drive.
    };
    let (_root, [relative, absolute]) = aliases();
    let sibling = tempfile::tempdir_in(&cwd).unwrap();
    let name = sibling.path().file_name().unwrap().to_str().unwrap();
    let mut spellings = vec![format!(r"{drive}:{name}\..\{relative}")];
    if let Some(parent_name) = cwd.file_name() {
        spellings.push(format!(
            r"{drive}:.\..\{}\{relative}",
            parent_name.to_str().unwrap()
        ));
    }
    for spelling in spellings {
        let paths = [spelling.clone(), absolute.clone()];
        assert_eq!(
            std::path::absolute(&spelling).unwrap(),
            Path::new(&absolute)
        );
        for manifest in [
            build_source_manifest(&paths).unwrap(),
            validate_source_manifest(&direct(paths.clone())),
        ] {
            assert!(manifest.coverage.is_empty());
            assert_eq!(manifest.entries.len(), 1);
            let entry = &manifest.entries[0];
            let retained = Path::new(&entry.path);
            assert!(
                entry.path.starts_with(&format!("{drive}:")),
                "{}",
                entry.path
            );
            assert!(!retained.has_root(), "{}", entry.path);
            assert_eq!(std::path::absolute(retained).unwrap(), Path::new(&absolute));
            assert_eq!(entry.source_id, entry.path.to_ascii_lowercase());
            let parsed = parse_evtx_manifest(
                &manifest,
                &RwLock::new(MapRegistry::new()),
                &RwLock::new(ProviderStore::default()),
            )
            .unwrap();
            assert_eq!(parsed.parse_errors, 0);
            assert_eq!(parsed.records.len(), 1);
            assert_eq!(parsed.records[0].message, "first archive record");
        }
    }
}

#[cfg(unix)]
#[test]
fn source_alias_literal_backslashes_keep_distinct_unix_archives() {
    let (root, [_, absolute]) = aliases();
    let literal = root.path().join(r"x\..\events.zip");
    fs::copy(&absolute, &literal).unwrap();
    let paths = [literal.to_str().unwrap().to_owned(), absolute];
    for manifest in [
        build_source_manifest(&paths).unwrap(),
        validate_source_manifest(&direct(paths.clone())),
    ] {
        assert!(manifest.coverage.is_empty());
        assert_eq!(manifest.entries.len(), 2);
        for path in &paths {
            assert!(manifest
                .entries
                .iter()
                .any(|e| &e.path == path && &e.source_id == path));
        }
    }
}

#[cfg(unix)]
#[test]
fn source_alias_unresolved_parent_step_cannot_claim_existing_sibling() {
    let (root, [_, absolute]) = aliases();
    let missing = root
        .path()
        .join("missing/../events.zip")
        .to_str()
        .unwrap()
        .to_owned();
    let manifest = validate_source_manifest(&direct([missing.clone(), absolute.clone()]));
    assert_eq!(manifest.entries.len(), 1);
    assert_eq!(manifest.entries[0].path, absolute);
    assert!(
        matches!(manifest.coverage.as_slice(), [SourceCoverage::Missing { path, .. }] if path == &missing)
    );
}

#[cfg(windows)]
#[test]
fn source_alias_missing_windows_separator_variants_share_coverage() {
    use std::path::{Component, Prefix};
    let cwd = std::env::current_dir().unwrap();
    let root = tempfile::tempdir_in(&cwd).unwrap();
    let mut parts = root.path().components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        panic!("Windows working directory must have a prefix");
    };
    let drive = match prefix.kind() {
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => char::from(letter),
        _ => return,
    };
    let child = root.path().file_name().unwrap().to_str().unwrap();
    for base in [
        format!("{drive}:{child}"),
        parts.as_path().to_str().unwrap().to_owned(),
    ] {
        let first = format!(r"{base}\first.zip");
        let second = format!(r"{base}\second.zip");
        let manifest = build_source_manifest(&[
            first.clone(),
            first.replace('\\', "/"),
            second.clone(),
            second.replace('\\', "/"),
        ])
        .unwrap();
        assert!(manifest.entries.is_empty());
        assert_eq!(manifest.coverage.len(), 2, "{base}");
        for expected in [&first, &second] {
            assert!(manifest.coverage.iter().any(|gap| {
                matches!(gap, SourceCoverage::Missing { path, .. } if path == expected)
            }));
        }
    }
}
