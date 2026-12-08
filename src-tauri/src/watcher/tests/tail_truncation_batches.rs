use super::*;
use crate::commands::parsing::TailPayload;
use std::fs;

const INVENTORY: &str =
    include_str!("../../../tests/corpus/intune_device_inventory/clean/InventoryAdaptor.log_");

#[test]
fn truncation_retry_keeps_retired_rows_out_of_current_reset_batch() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("InventoryAdaptor.log_");
    let old = INVENTORY
        .replace("Completed action", "Old completed action")
        .repeat(3);
    fs::write(&path, &old).unwrap();
    let selection =
        ResolvedParser::intune_device_inventory(DeviceInventoryLogDialect::InventoryAdaptor);
    let mut reader = TailReader::new(path.clone(), 0, selection.clone(), 0, 1);
    let initial = reader.read_new_entries().unwrap();
    let last_published_id = initial.entries.last().unwrap().id;
    assert!(reader.pending_logical_record.is_some());

    fs::write(&path, [0xff]).unwrap();
    assert!(reader.read_new_entries().is_err());
    // Regrow the same file beyond the old byte position without adding physical lines.
    let repaired = INVENTORY
        .replace("Adapter result:", "New adapter result:")
        .replace("value", &"value".repeat(old.len()))
        .repeat(2);
    assert!(repaired.len() > old.len());
    fs::write(&path, repaired).unwrap();

    let clean = TailReader::new(path, 0, selection, 0, 1)
        .read_new_entries()
        .unwrap();
    assert!(clean.entries[0].message.starts_with("New adapter result:"));
    assert!(clean.observed_through_line.unwrap() < old.lines().count() as u32);
    let mut emitted = Vec::new();
    emit_read_tail_batches(&mut reader, |batch, first_id| {
        emitted.push((batch, first_id))
    });
    let [(retired, retired_first_id), (reset, replacement_first_id)] = emitted.as_slice() else {
        panic!("expected a retired append followed by the replacement reset");
    };
    assert!(!retired.reset);
    assert_eq!(*retired_first_id, 0);
    assert_eq!(
        retired.entries[0].id - retired_first_id,
        last_published_id + 1
    );
    assert!(reset.reset);
    let lines = |batch: &TailBatch| {
        batch
            .entries
            .iter()
            .map(|entry| entry.line_number)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        (reset.observed_through_line, lines(reset)),
        (clean.observed_through_line, lines(&clean)),
        "the reset must carry only replacement rows and physical coverage"
    );
    assert!(reset.entries[0].message.starts_with("New adapter result:"));
    assert!(reset.amendments.is_empty());
    assert_eq!(reset.parse_errors, clean.parse_errors);
    assert_eq!(reset.entries[0].id, last_published_id + 2);
    let ordinals = reset
        .entries
        .iter()
        .map(|entry| entry.id - replacement_first_id)
        .collect::<Vec<_>>();
    assert_eq!(
        ordinals,
        clean
            .entries
            .iter()
            .map(|entry| entry.id)
            .collect::<Vec<_>>()
    );

    let wire = emitted
        .into_iter()
        .map(|(batch, first_id)| {
            serde_json::to_value(TailPayload::ordinary(
                "InventoryAdaptor.log_".into(),
                1,
                batch,
                first_id,
            ))
            .unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        wire[0]["entries"][0]["sourceRecordId"],
        last_published_id + 1
    );
    assert_eq!(wire[1]["entries"][0]["sourceRecordId"], 0);
    assert_eq!(wire[1]["entries"][0]["id"], last_published_id + 2);
}
