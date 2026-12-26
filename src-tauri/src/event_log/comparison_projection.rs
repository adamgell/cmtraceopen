use serde::Deserialize;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ComparisonField {
    Timestamp,
    RecordId,
    Computer,
    Task,
    Opcode,
    ProcessId,
    ThreadId,
    Keywords,
    Message,
    SourceLabel,
}

/// Display values the frontend's current comparison criteria can examine.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComparisonProjection {
    pub fields: HashSet<ComparisonField>,
    pub mapped_properties: HashSet<String>,
    pub all_mapped: bool,
    pub event_data: bool,
    #[serde(default)]
    pub event_data_names: HashSet<String>,
    #[serde(default)]
    pub insertion_positions: HashSet<usize>,
}

#[cfg(any(target_os = "windows", test))]
use super::{
    event_node::{extract_event_data, extract_system_fields, EventFields, SystemFields},
    maps::MappedColumn,
    models::{canonical_event_record_id_text, EvtxLevel, EvtxRecord},
    rendered::take_record_header,
};
#[cfg(any(target_os = "windows", test))]
use cmtraceopen_parser::eventmap::EventNode;
#[cfg(any(target_os = "windows", test))]
use serde::Serialize;

#[cfg(any(target_os = "windows", test))]
#[derive(Clone, Serialize)]
struct ComparisonEventValue<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    value: &'a str,
}

#[cfg(any(target_os = "windows", test))]
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ComparisonRecord<'a> {
    timestamp_epoch: Option<i64>,
    provider: &'a str,
    channel: &'a str,
    event_id: u32,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    provider_missing: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    event_id_missing: bool,
    level: EvtxLevel,
    #[serde(skip_serializing_if = "Option::is_none")]
    timestamp: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    event_record_id_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    computer: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    task: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    opcode: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    thread_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    keywords: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_label: Option<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    mapped: Vec<&'a MappedColumn>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    event_data: Vec<ComparisonEventValue<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    insertion_strings: Option<Vec<&'a str>>,
}

#[cfg(any(target_os = "windows", test))]
impl ComparisonProjection {
    fn last_insertion_position(&self) -> Option<usize> {
        if self.insertion_positions.is_empty() {
            return None;
        }
        (1..=10)
            .rev()
            .find(|position| self.insertion_positions.contains(position))
    }

    pub(super) fn record<'a>(&self, record: &'a EvtxRecord) -> ComparisonRecord<'a> {
        use ComparisonField as Field;

        let has = |field| self.fields.contains(&field);
        ComparisonRecord {
            timestamp_epoch: record.timestamp_epoch,
            provider: &record.provider,
            provider_missing: record.provider_missing,
            channel: &record.channel,
            event_id: record.event_id,
            event_id_missing: record.event_id_missing,
            level: record.level,
            timestamp: has(Field::Timestamp).then_some(record.timestamp.as_str()),
            event_record_id_text: has(Field::RecordId)
                .then(|| canonical_event_record_id_text(record))
                .flatten(),
            computer: has(Field::Computer).then_some(record.computer.as_str()),
            task: record.task.filter(|_| has(Field::Task)),
            opcode: record.opcode.filter(|_| has(Field::Opcode)),
            process_id: record.process_id.filter(|_| has(Field::ProcessId)),
            thread_id: record.thread_id.filter(|_| has(Field::ThreadId)),
            keywords: record.keywords.as_deref().filter(|_| has(Field::Keywords)),
            message: has(Field::Message).then_some(record.message.as_str()),
            source_label: has(Field::SourceLabel).then_some(record.source_label.as_str()),
            mapped: if self.all_mapped || !self.mapped_properties.is_empty() {
                let mut seen = HashSet::new();
                record
                    .mapped
                    .iter()
                    .filter(|value| {
                        // Mark the first occurrence before checking completeness so a later
                        // duplicate cannot replace an incomplete value.
                        (self.all_mapped || self.mapped_properties.contains(&value.property))
                            && seen.insert(value.property.as_str())
                            && value.complete
                    })
                    .collect()
            } else {
                Vec::new()
            },
            insertion_strings: self
                .last_insertion_position()
                .zip(record.insertion_strings.as_deref())
                .map(|(last, slots)| {
                    slots
                        .iter()
                        .take(last)
                        .enumerate()
                        .map(|(index, value)| {
                            if self.insertion_positions.contains(&(index + 1)) {
                                value.as_str()
                            } else {
                                ""
                            }
                        })
                        .collect()
                }),
            event_data: if self.event_data || !self.event_data_names.is_empty() {
                record
                    .event_data
                    .iter()
                    .filter_map(|field| {
                        let named = !self.event_data_names.is_empty()
                            && self.event_data_names.contains(&field.name.to_lowercase());
                        (self.event_data || named).then_some(ComparisonEventValue {
                            name: named.then_some(field.name.as_str()),
                            value: &field.value,
                        })
                    })
                    .collect()
            } else {
                Vec::new()
            },
        }
    }
}

#[cfg(any(target_os = "windows", test))]
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ComparisonCountRecord {
    timestamp_epoch: Option<i64>,
    provider: String,
    channel: String,
    event_id: u32,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    provider_missing: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    event_id_missing: bool,
    level: EvtxLevel,
}

#[cfg(any(target_os = "windows", test))]
#[derive(Default)]
pub(super) struct QueryBatch {
    pub records: Vec<EvtxRecord>,
    pub counts: Vec<ComparisonCountRecord>,
}

#[cfg(any(target_os = "windows", test))]
impl QueryBatch {
    pub(super) fn len(&self) -> usize {
        self.records.len() + self.counts.len()
    }

    pub(super) fn push_event(
        &mut self,
        projection: Option<&ComparisonProjection>,
        parsed: &EventNode,
        channel: &str,
        resolve: impl FnOnce(&SystemFields, &EventFields) -> Option<String>,
        build: impl FnOnce(SystemFields, EventFields, Option<&str>) -> EvtxRecord,
    ) {
        let mut system = extract_system_fields(parsed);
        if projection.is_some_and(|projection| {
            projection.fields.is_empty()
                && projection.mapped_properties.is_empty()
                && !projection.all_mapped
                && !projection.event_data
                && projection.event_data_names.is_empty()
                && projection.last_insertion_position().is_none()
        }) {
            let provider_missing = system.provider.is_none();
            let header = take_record_header(&mut system);
            self.counts.push(ComparisonCountRecord {
                timestamp_epoch: header.timestamp_epoch,
                provider: header.provider,
                provider_missing,
                channel: channel.to_string(),
                event_id: header.event_id,
                event_id_missing: system.event_id.is_none(),
                level: header.level,
            });
            return;
        }

        let event_fields = extract_event_data(parsed);
        let message = if projection
            .is_none_or(|projection| projection.fields.contains(&ComparisonField::Message))
        {
            resolve(&system, &event_fields)
        } else {
            None
        };
        self.records
            .push(build(system, event_fields, message.as_deref()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, to_value, to_vec};

    fn insertion_projection(positions: &[usize]) -> ComparisonProjection {
        serde_json::from_value(json!({
            "fields": [], "mappedProperties": [], "allMapped": false, "eventData": false,
            "insertionPositions": positions,
        }))
        .unwrap()
    }

    #[test]
    fn selected_insertions_preserve_offsets_and_hide_unrequested_text() {
        let mut sample = record();
        let counts = ComparisonProjection::default();
        let mut expected = to_value(counts.record(&sample)).unwrap();
        let projection = insertion_projection(&[1, 3, 10]);
        assert_eq!(to_value(projection.record(&sample)).unwrap(), expected);

        let mut slots = vec!["hidden".to_string(); 11];
        slots[0] = "alpha".into();
        slots[2] = "gamma".into();
        slots[9] = "tenth".into();
        sample.insertion_strings = Some(slots);
        assert_eq!(to_value(counts.record(&sample)).unwrap(), expected);
        expected["insertionStrings"] =
            json!(["alpha", "", "gamma", "", "", "", "", "", "", "tenth"]);
        assert_eq!(to_value(projection.record(&sample)).unwrap(), expected);

        sample.insertion_strings = Some(Vec::new());
        expected["insertionStrings"] = json!([]);
        assert_eq!(to_value(projection.record(&sample)).unwrap(), expected);
    }

    #[test]
    fn insertion_only_live_comparison_builds_a_record_without_resolving_text() {
        use super::super::{event_node::parse_event_xml, rendered};
        use cmtraceopen_parser::eventmap::MapRegistry;

        let xml = "<Event><EventData><Data>alpha</Data><Data></Data><Data>gamma</Data></EventData></Event>";
        let parsed = parse_event_xml(xml).unwrap();
        let projection = insertion_projection(&[3]);
        let maps = MapRegistry::new();
        let mut batch = QueryBatch::default();
        batch.push_event(
            Some(&projection),
            &parsed,
            "Application",
            |_, _| panic!("insertion-only comparison resolved a message"),
            |system, fields, message| {
                rendered::record_from_parts(
                    &parsed,
                    system,
                    fields,
                    xml,
                    "Application",
                    &maps,
                    message,
                )
            },
        );
        assert!(batch.counts.is_empty());
        assert_eq!(batch.records.len(), 1);
        let payload = to_value(projection.record(&batch.records[0])).unwrap();
        assert_eq!(payload["insertionStrings"], json!(["", "", "gamma"]));
    }

    #[test]
    fn named_data_preserves_duplicates_and_only_exposes_requested_names() {
        use super::super::{event_node::parse_event_xml, rendered};
        use cmtraceopen_parser::eventmap::MapRegistry;

        let xml = "<Event><EventData><Data Name='User'>alpha</Data>\
                   <Data Name='Other'>blocked</Data><Data Name='User'>gamma</Data>\
                   </EventData></Event>";
        let parsed = parse_event_xml(xml).unwrap();
        let maps = MapRegistry::new();
        let mut projection: ComparisonProjection = serde_json::from_value(json!({
            "fields": [], "mappedProperties": [], "allMapped": false,
            "eventData": false, "eventDataNames": ["user"]
        }))
        .unwrap();
        let mut batch = QueryBatch::default();
        batch.push_event(
            Some(&projection),
            &parsed,
            "Application",
            |_, _| panic!("names-only comparison resolved a message"),
            |system, fields, message| {
                rendered::record_from_parts(
                    &parsed,
                    system,
                    fields,
                    xml,
                    "Application",
                    &maps,
                    message,
                )
            },
        );
        assert!(batch.counts.is_empty());
        assert_eq!(batch.records.len(), 1);
        let row = &batch.records[0];
        let mut expected = to_value(ComparisonProjection::default().record(row)).unwrap();
        expected["eventData"] = json!([
            {"name": "User", "value": "alpha"},
            {"name": "User", "value": "gamma"}
        ]);
        assert_eq!(to_value(projection.record(row)).unwrap(), expected);

        projection.event_data = true;
        projection
            .fields
            .insert(serde_json::from_value(json!("sourceLabel")).unwrap());
        expected["sourceLabel"] = json!(row.source_label);
        expected["eventData"] = json!([
            {"name": "User", "value": "alpha"},
            {"value": "blocked"},
            {"name": "User", "value": "gamma"}
        ]);
        assert_eq!(to_value(projection.record(row)).unwrap(), expected);
    }

    fn record() -> EvtxRecord {
        serde_json::from_value(json!({
            "id": 1,
            "eventRecordId": 9007199254740999u64,
            "eventRecordIdText": "9007199254740999",
            "timestamp": "2026-03-08T17:32:01.0012345Z",
            "timestampEpoch": 1_772_991_121_001i64,
            "provider": "Test Provider",
            "channel": "System",
            "eventId": 42,
            "level": "Error",
            "computer": "fixture-pc",
            "message": "test description",
            "eventData": [{"name":"unused field name", "value":"searchable value"}],
            "rawXml": "unrequested raw XML payload".repeat(128),
            "sourceLabel": "test source",
            "userSid": "unrequested identity",
            "mapped": [
                {"property":"RemoteHost", "text":"selected value", "complete":true},
                {"property":"remotehost", "text":"different column", "complete":true}
            ]
        }))
        .expect("valid test record")
    }

    const COUNT_EVENT_XML: &str = "<Event><System><Provider Name='Fixture Provider'/><EventID>42</EventID>                   <Level>2</Level><TimeCreated SystemTime='2026-08-11T12:00:00.001Z'/>                   <Channel>Application</Channel></System>                   <EventData><Data Name='detail'>fixture text</Data></EventData></Event>";

    #[test]
    fn default_live_comparison_skips_provider_resolution_and_record_build() {
        use super::super::{event_node::parse_event_xml, rendered};
        use cmtraceopen_parser::eventmap::MapRegistry;

        let xml = COUNT_EVENT_XML;
        let parsed = parse_event_xml(xml).expect("well-formed fixture");
        let channel = "ForwardedEvents";
        let maps = MapRegistry::new();
        let projection = ComparisonProjection::default();
        let expected = rendered::parse_xml_to_record(xml, channel, &maps, None)
            .expect("ordinary parsed record");
        let mut resolution_calls = 0;
        let mut record_builds = 0;
        let mut batch = QueryBatch::default();

        batch.push_event(
            Some(&projection),
            &parsed,
            channel,
            |_, _| {
                resolution_calls += 1;
                None
            },
            |system, fields, message| {
                record_builds += 1;
                rendered::record_from_parts(&parsed, system, fields, xml, channel, &maps, message)
            },
        );

        assert!(batch.records.is_empty());
        assert_eq!(batch.len(), 1);
        let payload = to_value(&batch.counts[0]).expect("comparison row");
        assert_eq!(payload, to_value(projection.record(&expected)).unwrap());
        assert_eq!(payload["channel"], "ForwardedEvents");
        assert_eq!((resolution_calls, record_builds), (0, 0));
    }

    #[test]
    #[ignore = "opt-in count-only comparison payload measurement"]
    fn measure_count_only_comparison_batches() {
        use super::super::event_node::parse_event_xml;

        const TOTAL: usize = 100_000;
        const CHUNK: usize = 256;
        let keys = ["timestampEpoch", "provider", "channel", "eventId", "level"];
        let parsed = parse_event_xml(COUNT_EVENT_XML).expect("well-formed fixture");
        let projection = ComparisonProjection::default();
        let (mut rows, mut bytes) = (0usize, 0usize);
        for start in (0..TOTAL).step_by(CHUNK) {
            let size = CHUNK.min(TOTAL - start);
            let mut batch = QueryBatch::default();
            for _ in 0..size {
                batch.push_event(
                    Some(&projection),
                    &parsed,
                    "ForwardedEvents",
                    |_, _| panic!("unexpected provider resolution"),
                    |_, _, _| panic!("unexpected full-record build"),
                );
            }
            assert!(batch.records.is_empty());
            let payload = to_vec(&batch.counts).unwrap();
            let decoded: Vec<serde_json::Value> = serde_json::from_slice(&payload).unwrap();
            assert_eq!(decoded.len(), size);
            for row in &decoded {
                let fields = row.as_object().expect("count row");
                assert_eq!(fields.len(), keys.len());
                assert!(keys.iter().all(|key| fields.contains_key(*key)));
            }
            rows += decoded.len();
            bytes += payload.len();
        }
        assert_eq!(rows, TOTAL);
        println!("count-only JSON arrays: {rows} rows, {bytes} bytes");
    }

    #[test]
    fn comparison_batches_preserve_epoch_zero_and_unknown_time() {
        use super::super::{event_node::parse_event_xml, rendered};
        use cmtraceopen_parser::eventmap::MapRegistry;

        let maps = MapRegistry::new();
        let counts = ComparisonProjection::default();
        let filtered = ComparisonProjection {
            fields: HashSet::from([ComparisonField::Timestamp]),
            ..Default::default()
        };
        for (time, expected) in [
            ("<TimeCreated SystemTime='1970-01-01T00:00:00Z'/>", json!(0)),
            ("", json!(null)),
        ] {
            let xml = format!(
                "<Event><System><Provider Name='Fixture Provider'/><EventID>42</EventID>\
                 <Level>2</Level>{time}<Channel>Application</Channel></System></Event>"
            );
            let parsed = parse_event_xml(&xml).expect("well-formed fixture");
            let mut batch = QueryBatch::default();
            batch.push_event(
                Some(&counts),
                &parsed,
                "Application",
                |_, _| panic!("count-only query resolved a message"),
                |_, _, _| panic!("count-only query built a record"),
            );
            let record = rendered::parse_xml_to_record(&xml, "Application", &maps, None).unwrap();
            for payload in [
                to_value(&record).unwrap(),
                to_value(&batch.counts[0]).unwrap(),
                to_value(filtered.record(&record)).unwrap(),
            ] {
                assert_eq!(payload.get("timestampEpoch"), Some(&expected));
            }
        }
    }

    #[test]
    fn only_message_comparisons_and_ordinary_rows_resolve_provider_text() {
        use super::super::{event_node::parse_event_xml, rendered};
        use cmtraceopen_parser::eventmap::MapRegistry;

        let xml = "<Event><System><Provider Name='Fixture Provider'/></System>                   <EventData><Data Name='detail'>fixture text</Data></EventData></Event>";
        let parsed = parse_event_xml(xml).expect("well-formed fixture");
        let channel = "System";
        let maps = MapRegistry::new();
        let message = ComparisonProjection {
            fields: HashSet::from([ComparisonField::Message]),
            ..Default::default()
        };
        let computer = ComparisonProjection {
            fields: HashSet::from([ComparisonField::Computer]),
            ..Default::default()
        };

        for (projection, resolved, expected_calls, expected_message) in [
            (None, Some("provider text"), 1, "provider text"),
            (Some(&message), Some("provider text"), 1, "provider text"),
            (Some(&message), None, 1, "detail: fixture text"),
            (
                Some(&computer),
                Some("provider text"),
                0,
                "detail: fixture text",
            ),
        ] {
            let mut resolution_calls = 0;
            let mut batch = QueryBatch::default();
            batch.push_event(
                projection,
                &parsed,
                channel,
                |_, _| {
                    resolution_calls += 1;
                    resolved.map(str::to_string)
                },
                |system, fields, text| {
                    rendered::record_from_parts(&parsed, system, fields, xml, channel, &maps, text)
                },
            );
            assert_eq!(resolution_calls, expected_calls);
            assert!(batch.counts.is_empty());
            assert_eq!(batch.records[0].message, expected_message);
            if let Some(projection) = projection {
                let payload = to_value(projection.record(&batch.records[0])).unwrap();
                if projection.fields.contains(&ComparisonField::Message) {
                    assert_eq!(payload["message"], expected_message);
                } else {
                    assert!(payload.get("message").is_none());
                }
            }
        }
    }

    #[test]
    fn a_count_only_batch_emits_the_five_count_fields() {
        let sample = record();
        let projection = ComparisonProjection::default();
        let payload = to_value(projection.record(&sample)).expect("serializable projection");
        assert_eq!(
            payload,
            json!({
                "timestampEpoch": sample.timestamp_epoch,
                "provider": "Test Provider",
                "channel": "System",
                "eventId": 42,
                "level": "Error"
            })
        );

        let full_batch = vec![&sample; 256];
        let projected_batch: Vec<_> = full_batch
            .iter()
            .map(|record| projection.record(record))
            .collect();
        let ordinary_bytes = to_vec(&full_batch).expect("serializable full batch").len();
        let comparison_bytes = to_vec(&projected_batch)
            .expect("serializable count batch")
            .len();
        assert!(comparison_bytes < ordinary_bytes / 10);
    }

    fn check_mapped_duplicates(all_mapped: bool, complete: bool) {
        let mut sample = record();
        let mut duplicate = sample.mapped[0].clone();
        duplicate.text = sample.message.clone();
        sample.mapped.push(duplicate);
        sample.mapped[0].complete = complete;

        let mut projection = ComparisonProjection::default();
        let mut expected = to_value(projection.record(&sample)).unwrap();
        projection.all_mapped = all_mapped;
        if !all_mapped {
            projection.mapped_properties.insert("RemoteHost".into());
        }
        let mut mapped = Vec::new();
        if complete {
            mapped.push(&sample.mapped[0]);
        }
        if all_mapped {
            mapped.push(&sample.mapped[1]); // distinct lowercase property
        }
        if !mapped.is_empty() {
            expected["mapped"] = json!(mapped);
        }
        assert_eq!(to_value(projection.record(&sample)).unwrap(), expected);
    }

    #[test]
    fn mapped_selected_complete_first() {
        check_mapped_duplicates(false, true);
    }

    #[test]
    fn mapped_selected_partial_first() {
        check_mapped_duplicates(false, false);
    }

    #[test]
    fn mapped_all_complete_first() {
        check_mapped_duplicates(true, true);
    }

    #[test]
    fn mapped_all_partial_first() {
        check_mapped_duplicates(true, false);
    }

    #[test]
    fn visible_filter_fields_keep_precision_and_selected_map_values() {
        let sample = record();
        let projection: ComparisonProjection = serde_json::from_value(json!({
            "fields": ["timestamp", "recordId", "computer"],
            "mappedProperties": ["RemoteHost"],
            "allMapped": false,
            "eventData": false,
        }))
        .expect("valid comparison request");
        let payload = to_value(projection.record(&sample)).expect("serializable projection");
        assert_eq!(payload["timestamp"], sample.timestamp);
        assert_eq!(payload["eventRecordIdText"], "9007199254740999");
        assert_eq!(payload["computer"], "fixture-pc");
        assert_eq!(
            payload["mapped"],
            json!([{"property":"RemoteHost", "text":"selected value", "complete": true}])
        );
        for key in ["message", "eventData", "rawXml", "userSid"] {
            assert!(payload.get(key).is_none(), "unexpected field: {key}");
        }
    }

    #[test]
    fn all_column_search_emits_values_without_event_data_names_or_xml() {
        let sample = record();
        let projection = ComparisonProjection {
            fields: HashSet::from([ComparisonField::Message]),
            all_mapped: true,
            event_data: true,
            ..Default::default()
        };
        let payload = to_value(projection.record(&sample)).expect("serializable projection");
        assert_eq!(payload["message"], "test description");
        assert_eq!(payload["mapped"].as_array().unwrap().len(), 2);
        assert_eq!(payload["eventData"], json!([{"value": "searchable value"}]));
        assert!(payload.get("rawXml").is_none());
    }
}
