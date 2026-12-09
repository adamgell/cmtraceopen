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
}

/// Display values the frontend's current comparison criteria can examine.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComparisonProjection {
    pub fields: HashSet<ComparisonField>,
    pub mapped_properties: HashSet<String>,
    pub all_mapped: bool,
    pub event_data: bool,
}

#[cfg(any(target_os = "windows", test))]
use super::{
    maps::MappedColumn,
    models::{canonical_event_record_id_text, EvtxLevel, EvtxRecord},
};
#[cfg(any(target_os = "windows", test))]
use serde::Serialize;

#[cfg(any(target_os = "windows", test))]
#[derive(Clone, Serialize)]
struct ComparisonEventValue<'a> {
    value: &'a str,
}

#[cfg(any(target_os = "windows", test))]
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ComparisonRecord<'a> {
    timestamp_epoch: i64,
    provider: &'a str,
    channel: &'a str,
    event_id: u32,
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    mapped: Vec<&'a MappedColumn>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    event_data: Vec<ComparisonEventValue<'a>>,
}

#[cfg(any(target_os = "windows", test))]
impl ComparisonProjection {
    pub(super) fn record<'a>(&self, record: &'a EvtxRecord) -> ComparisonRecord<'a> {
        use ComparisonField as Field;

        let has = |field| self.fields.contains(&field);
        ComparisonRecord {
            timestamp_epoch: record.timestamp_epoch,
            provider: &record.provider,
            channel: &record.channel,
            event_id: record.event_id,
            level: record.level,
            timestamp: has(Field::Timestamp).then_some(record.timestamp.as_str()),
            event_record_id_text: has(Field::RecordId)
                .then(|| canonical_event_record_id_text(record)),
            computer: has(Field::Computer).then_some(record.computer.as_str()),
            task: record.task.filter(|_| has(Field::Task)),
            opcode: record.opcode.filter(|_| has(Field::Opcode)),
            process_id: record.process_id.filter(|_| has(Field::ProcessId)),
            thread_id: record.thread_id.filter(|_| has(Field::ThreadId)),
            keywords: record.keywords.as_deref().filter(|_| has(Field::Keywords)),
            message: has(Field::Message).then_some(record.message.as_str()),
            mapped: if self.all_mapped || !self.mapped_properties.is_empty() {
                record
                    .mapped
                    .iter()
                    .filter(|value| {
                        self.all_mapped || self.mapped_properties.contains(&value.property)
                    })
                    .collect()
            } else {
                Vec::new()
            },
            event_data: if self.event_data {
                record
                    .event_data
                    .iter()
                    .map(|field| ComparisonEventValue {
                        value: &field.value,
                    })
                    .collect()
            } else {
                Vec::new()
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, to_value, to_vec};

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
