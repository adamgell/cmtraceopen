use super::*;

#[test]
fn desktop_export_requires_explicit_full() {
    let directory = tempfile::tempdir().unwrap();
    let open = |payload: &str| {
        let privacy = serde_json::from_str::<String>(payload).map_err(|e| e.to_string())?;
        EventLogExportSession::new(
            "test-privacy".to_string(),
            ExportFormat::Json,
            directory.path().join("events.json"),
            Vec::new(),
            1,
            &privacy,
        )
    };
    let accepted: Vec<_> = [
        r#""full""#,
        r#""masked""#,
        "null",
        r#""invalid""#,
        r#""Full""#,
        "true",
        r#"{"full":null}"#,
        r#"{"masked":null}"#,
    ]
    .into_iter()
    .filter(|payload| open(payload).is_ok())
    .collect();
    assert_eq!(accepted, [r#""full""#]);
}

#[test]
fn desktop_export_preserves_full_values_and_unattended_exports_stay_masked() {
    let mut source = record(100, "=1+1 status 42 <retry> PASSWORD=message-only");
    source.computer = "DESKTOP-EXAMPLE".into();
    source.mapped.push(MappedColumn {
        property: "Password=header-only".into(),
        text: "mapped-only".into(),
        complete: true,
    });
    source.raw_xml =
        "<Event><Message>status 42</Message><Password>xml-only</Password></Event>".into();
    let mut bytes = serde_json::to_vec(&source).unwrap();
    bytes.push(b'\n');
    let mut substituted = Vec::new();
    for format in [
        ExportFormat::Csv,
        ExportFormat::Tsv,
        ExportFormat::Json,
        ExportFormat::Html,
        ExportFormat::Xml,
        ExportFormat::RawXml,
    ] {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory
            .path()
            .join(format!("events.{}", format.extension()));
        let records = std::slice::from_ref(&source);
        let mut masked = Vec::new();
        let stats = writer::write_records(&mut masked, format, records).unwrap();
        assert_eq!(stats.bytes, masked.len() as u64);
        assert_eq!(stats.records, 1);
        let masked = String::from_utf8(masked).unwrap();
        assert_eq!(
            masked,
            crate::event_log::export::export_records(records, format).unwrap(),
            "unattended {format:?}"
        );
        let mut export = session(&destination, format, 1);
        append_bytes(&mut export, &bytes, 17);
        let result = export.finalize().unwrap();
        let full = std::fs::read_to_string(&destination).unwrap();
        assert_eq!(result.records, 1);
        assert_eq!(result.bytes, full.len() as u64);
        for output in [&masked, &full] {
            assert!(output.contains("status 42"), "{format:?}");
            match format {
                ExportFormat::Csv | ExportFormat::Tsv => assert!(output.contains("'=1+1")),
                ExportFormat::Html => {
                    assert!(output.contains("&lt;retry&gt;"));
                    assert!(!output.contains("<retry>"));
                }
                ExportFormat::Xml | ExportFormat::RawXml => {
                    assert_eq!(output.contains("<Events>"), format == ExportFormat::Xml);
                }
                ExportFormat::Json => {}
            }
        }
        for value in [
            "DESKTOP-EXAMPLE",
            "message-only",
            "header-only",
            "mapped-only",
            "xml-only",
        ] {
            assert!(!masked.contains(value), "{format:?} exposed {value}");
        }
        let preserved = match format {
            ExportFormat::Xml | ExportFormat::RawXml => full.contains(&source.raw_xml),
            ExportFormat::Json => {
                serde_json::from_str::<serde_json::Value>(&full).unwrap()
                    == serde_json::to_value([&source]).unwrap()
            }
            _ => [
                "DESKTOP-EXAMPLE",
                "PASSWORD=message-only",
                "Password=header-only",
                "mapped-only",
            ]
            .iter()
            .all(|value| full.contains(*value)),
        };
        if !preserved || full.contains("[sensitive:") || full.contains("[redacted:") {
            substituted.push(format);
        }
    }
    assert!(
        substituted.is_empty(),
        "Full substituted values in {substituted:?}"
    );
}

#[test]
fn desktop_export_confirmed_full_enforces_the_raw_xml_byte_limit() {
    let limit = writer::MAX_RAW_XML_BYTES;
    for size in [limit + 1, limit] {
        let mut source = record(1, "boundary");
        source.raw_xml = format!(
            "<Event>é{}</Event>",
            "x".repeat(size - "<Event>é</Event>".len())
        );
        assert_eq!(source.raw_xml.len(), size);
        let mut bytes = serde_json::to_vec(&source).unwrap();
        bytes.push(b'\n');
        for format in [ExportFormat::Json, ExportFormat::Xml, ExportFormat::RawXml] {
            let directory = tempfile::tempdir().unwrap();
            let destination = directory
                .path()
                .join(format!("events.{}", format.extension()));
            std::fs::write(&destination, b"sentinel").unwrap();
            let mut export = session(&destination, format, 1);
            append_bytes(&mut export, &bytes, 64 * 1024);
            let result = export.finalize();
            if size > limit {
                let error = result
                    .expect_err("Full must reject oversized XML")
                    .to_lowercase();
                assert!(error.contains("xml"), "{format:?}: {error}");
                assert!(
                    ["limit", "byte", "size", "exceed", "too large"]
                        .iter()
                        .any(|word| error.contains(*word)),
                    "{format:?}: {error}"
                );
                assert_eq!(
                    std::fs::read(&destination).unwrap(),
                    b"sentinel",
                    "{format:?}"
                );
            } else {
                assert_eq!(result.unwrap().records, 1);
                let output = std::fs::read_to_string(&destination).unwrap();
                assert!(output.contains(&source.raw_xml), "{format:?}");
            }
        }
    }
}

#[test]
fn desktop_export_mid_read_cancellation_is_not_retryable() {
    let cancel = Arc::new(AtomicBool::new(false));
    let mut reader = CancelReader::new(io::Cursor::new(b"{}"), Arc::clone(&cancel));
    let mut byte = [0];
    assert_eq!(reader.read(&mut byte).unwrap(), 1);
    assert_eq!(byte, [b'{']);

    cancel.store(true, Ordering::Release);
    // Read directly once because byte iterators retry Interrupted indefinitely.
    let error = reader.read(&mut byte).unwrap_err();
    assert_eq!(error.to_string(), "event-log export was cancelled");
    assert!(cancel.load(Ordering::Acquire));
    assert_eq!(reader.inner.position(), 1);
    assert_ne!(error.kind(), io::ErrorKind::Interrupted);
}

#[test]
fn desktop_export_confirmed_full_still_checks_publication() {
    let directory = tempfile::tempdir().unwrap();
    let destination = directory.path().join("events.xml");
    std::fs::write(&destination, b"sentinel").unwrap();
    for failure in ["invalid XML", "source collision", "cancelled"] {
        let mut source = record(1, "one");
        let mut export = session(&destination, ExportFormat::RawXml, 1);
        if failure == "invalid XML" {
            source.raw_xml = "<Event>".into();
        } else if failure == "source collision" {
            source.source_label = destination.to_string_lossy().into_owned();
            export.destination_identity = directory.path().join("old-target");
        }
        let line = format!("{}\n", serde_json::to_string(&source).unwrap());
        append_bytes(&mut export, line.as_bytes(), 64);
        if failure == "cancelled" {
            export.cancel.store(true, Ordering::Release);
        }
        assert!(export.finalize().is_err(), "{failure}");
        assert_eq!(
            std::fs::read(&destination).unwrap(),
            b"sentinel",
            "{failure}"
        );
    }
}
