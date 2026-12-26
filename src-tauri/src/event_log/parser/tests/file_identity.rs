use super::*;

#[test]
fn readable_provider_gaps_follow_the_xml_event_record_id() {
    use crate::event_log::provider_db::{write_provider_database, CapturedProviderMetadata};
    use cmtraceopen_parser::provider::{ProviderEvent, ProviderMetadata};

    let directory = tempfile::tempdir().unwrap();
    write_provider_database(
        &directory.path().join("provider.db"),
        &[CapturedProviderMetadata {
            metadata: ProviderMetadata {
                provider_name: "Channel-Gap".into(),
                events: vec![ProviderEvent {
                    id: 42,
                    version: 0,
                    description: Some("unsafe description %1".into()),
                    ..ProviderEvent::default()
                }],
                unavailable_categories: ["channels".to_owned()].into_iter().collect(),
                ..ProviderMetadata::default()
            },
            version_key: "channel-gap".into(),
        }],
    )
    .unwrap();
    let (maps, providers) = empty_state();
    providers
        .write()
        .unwrap()
        .load_directory(directory.path())
        .unwrap();
    let source = "Forwarded.evtx";
    for xml_id in [Some(100_u64), None, Some(0), Some(u64::MAX)] {
        let id = xml_id
            .map(|n| format!("<EventRecordID>{n}</EventRecordID>"))
            .unwrap_or_default();
        let input = std::iter::once(Ok(evtx::SerializedEvtxRecord {
            event_record_id: 7,
            timestamp: evtx::Timestamp::UNIX_EPOCH,
            data: format!("<Event><System><Provider Name='Channel-Gap'/><EventID>42</EventID><Version>0</Version>{id}<Channel>Channel-Gap/Operational</Channel></System><EventData><Data Name='Value'>raw evidence</Data></EventData></Event>"),
            recovered: false,
        }));
        let parsed = parse_evtx_records(input, source, source, &maps, &providers).unwrap();
        assert_eq!(parsed.parse_errors, 0);
        let [row] = parsed.records.as_slice() else {
            panic!("one readable event")
        };
        assert_eq!(row.file_header_record_id_text.as_deref(), Some("7"));
        assert_eq!(row.event_record_id_text, xml_id.map(|n| n.to_string()));
        let [gap] = parsed.coverage_gaps.as_slice() else {
            panic!("one provider gap")
        };
        assert_eq!(gap.kind, EvtxCoverageGapKind::Provider);
        assert!(gap.reason.contains("channel metadata is unavailable"));
        assert_eq!(gap.event_record_id, xml_id);
        assert_eq!(gap.event_record_id_text, row.event_record_id_text);
        let location = xml_id.map(|n| format!(" record {n}")).unwrap_or_default();
        assert_eq!(
            parsed.messages,
            [format!("{source}{location}: {}", gap.reason)]
        );
    }
}

#[test]
fn file_batch_separates_header_numbers_from_system_event_record_ids() {
    let cases = [
        (7_u64, Some(100_u64)),
        (u64::MAX - 1, Some(100)),
        (8, Some(u64::MAX)),
        (u64::MAX, None),
        (9, Some(0)),
    ];
    let input = cases.into_iter().map(|(header, xml)| {
        let id = xml
            .map(|id| format!("<EventRecordID>{id}</EventRecordID>"))
            .unwrap_or_default();
        Ok(evtx::SerializedEvtxRecord {
            event_record_id: header,
            timestamp: evtx::Timestamp::UNIX_EPOCH,
            data: format!("<Event><System>{id}</System></Event>"),
            recovered: false,
        })
    });
    let (maps, providers) = empty_state();
    let source = "Forwarded.evtx";
    let file = parse_evtx_records(input, source, source, &maps, &providers).unwrap();
    let mut emitted = Vec::<EvtxRecord>::new();
    append_parsed_file(
        source,
        file,
        &mut Vec::new(),
        &mut 0,
        &mut Vec::new(),
        &mut Vec::new(),
        &mut 0,
        &mut false,
        &mut |batch| {
            emitted.extend(batch);
            Ok(())
        },
    )
    .expect("file batch emits");
    assert_eq!(emitted.len(), cases.len());
    for (record, (header, xml)) in emitted.iter().zip(cases) {
        let wire = serde_json::to_value(record).unwrap();
        assert_eq!(wire["eventRecordId"], xml.unwrap_or(0));
        assert_eq!(
            wire["eventRecordIdText"],
            serde_json::json!(xml.map(|id| id.to_string()))
        );
        assert_eq!(wire["fileHeaderRecordIdText"], header.to_string());
        let safe = crate::event_log::export::redact_record(record);
        assert_eq!(safe.event_record_id_text, xml.map(|id| id.to_string()));
        assert!(serde_json::to_value(safe)
            .unwrap()
            .get("fileHeaderRecordIdText")
            .is_none());
    }
}
