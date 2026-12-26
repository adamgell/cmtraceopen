use super::*;

#[test]
#[ignore = "requires a hosted Windows runner and CMTRACE_EVTX_VIEWER_DIR"]
fn exports_subsets_for_event_viewer() {
    let out = PathBuf::from(std::env::var_os("CMTRACE_EVTX_VIEWER_DIR").expect("output folder"));
    assert!(out.is_absolute());
    assert!(fs::read_dir(&out)
        .expect("read output folder")
        .next()
        .is_none());

    let work = tempfile::tempdir().expect("probe directory");
    let probe = probe(work.path());
    for (kind, count, name) in [
        (EvtxSubsetSourceKind::Channel, 3, "System-subset.evtx"),
        (EvtxSubsetSourceKind::File, 5, "probe-subset.evtx"),
    ] {
        let wanted = &probe.ids[probe.ids.len() - count..];
        let (kind, path) = from_kind(kind, &probe);
        let request = source(kind, &path, vec![probe.group(wanted)]);
        let file = run_one_source(&out, request);
        assert_eq!(file.kind, kind);
        assert!(file.file_name == name);
        assert!(file.error.is_none());
        assert!(file.warnings.is_empty());
        assert_exported_exactly(&file, wanted);
        assert_archived_cleanly(&file);
    }
}
