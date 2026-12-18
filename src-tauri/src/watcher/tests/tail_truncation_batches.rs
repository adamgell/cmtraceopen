use super::*;
use crate::commands::parsing::TailPayload;
use std::fs;

const INVENTORY: &str =
    include_str!("../../../tests/corpus/intune_device_inventory/clean/InventoryAdaptor.log_");

fn read_wide_log(path: &Path) -> TailReader {
    let flank = "x".repeat(70_000);
    fs::write(path, format!("{flank}\nfirst\n{flank}\n")).unwrap();
    let mut reader = TailReader::new(path.to_owned(), 0, ResolvedParser::plain_text(), 0, 1);
    let first = reader.read_new_entries().unwrap();
    assert_eq!(first.entries.len(), 3);
    assert_eq!(first.entries[1].message, "first");
    assert!(reader.file_identity.is_some());
    reader
}

fn change_consumed_line(path: &Path, append: bool) {
    use std::io::Write;

    let modified = path.metadata().unwrap().modified().unwrap();
    let mut file = fs::OpenOptions::new().write(true).open(path).unwrap();
    file.seek(SeekFrom::Start(70_001)).unwrap();
    file.write_all(b"other").unwrap();
    if append {
        file.seek(SeekFrom::End(0)).unwrap();
        writeln!(file, "next").unwrap();
        file.set_modified(modified).unwrap();
    }
}

#[test]
fn known_identity_growth_rechecks_the_consumed_middle() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("basic.log");
    let mut reader = read_wide_log(&path);
    let identity = reader.file_identity;
    change_consumed_line(&path, true);
    let batch = reader.read_new_entries().unwrap();
    assert_eq!(batch.source_identity, identity);
    assert!(batch.replaced_identity.is_none());
    assert!(
        batch.reset,
        "the displayed prefix was overwritten before growth"
    );
    assert_eq!(batch.entries.len(), 4);
    assert_eq!(batch.entries[1].message, "other");
    assert_eq!(batch.entries[3].message, "next");
}

#[cfg(windows)]
#[test]
fn missing_path_releases_pending_delete_but_keeps_renamed_archive() {
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::DeleteFileW;

    for renamed in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("A.log");
        fs::write(&path, "first\n").unwrap();
        let mut reader = TailReader::new(path.clone(), 0, ResolvedParser::plain_text(), 0, 1);
        let first = reader.read_new_entries().unwrap();
        let old = first.source_identity.unwrap();
        let mut writer = fs::OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(writer, "last old row").unwrap();
        drop(writer);
        if renamed {
            fs::rename(&path, path.with_extension("lo_")).unwrap();
        } else {
            let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
            // SAFETY: wide is NUL-terminated and lives through this call.
            unsafe { DeleteFileW(PCWSTR(wide.as_ptr())) }.unwrap();
        }
        let mut gap = Vec::new();
        emit_read_tail_batches(&mut reader, |batch, _| gap.push(batch));
        let mut replacement = fs::File::create_new(&path)
            .expect("the watcher must release a delete-pending handle on the failed poll");
        writeln!(replacement, "fresh\nnext").unwrap();
        drop(replacement);
        let reset = reader.read_new_entries().unwrap();
        assert!(reset.reset);
        assert_eq!(reset.entries.len(), 2);
        assert_eq!(reset.entries[0].line_number, 1);
        assert_eq!(reset.entries[0].message, "fresh");
        assert_eq!(reset.retired_source.is_some(), renamed);
        if renamed {
            assert!(gap.is_empty());
            let archive = reset.retired_source.unwrap().open().unwrap();
            assert_eq!(
                file_identity(&archive, &archive.metadata().unwrap()),
                Some(old)
            );
            assert_eq!(
                reset.retired_final_batch.unwrap().batch.entries[0].message,
                "last old row"
            );
        } else {
            assert_eq!(gap.len(), 1);
            assert_eq!(gap[0].source_identity, Some(old));
            assert_eq!(gap[0].entries[0].message, "last old row");
            assert!(reset.retired_final_batch.is_none());
        }
        assert!(!reader.read_new_entries().unwrap().is_reportable());
    }
}

#[cfg(windows)]
#[test]
fn retired_same_length_rewrite_withholds_verified_archive() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("basic.log");
    let archive = path.with_extension("lo_");
    let mut reader = read_wide_log(&path);
    let old = reader.file_identity;
    fs::rename(&path, &archive).unwrap();
    change_consumed_line(&archive, false);
    assert_eq!(archive.metadata().unwrap().len(), reader.byte_offset);
    fs::write(&path, "fresh\n").unwrap();
    let batch = reader.read_new_entries().unwrap();
    assert!(batch.reset);
    assert_eq!(batch.replaced_identity, old);
    assert_eq!(batch.entries[0].message, "fresh");
    assert!(
        batch.retired_source.is_none(),
        "archive bytes changed after rename"
    );
    assert!(batch.retired_final_batch.is_none());
}

#[test]
fn identity_recovery_after_silent_polls_distinguishes_replacement_from_append() {
    for replace in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("A.log");
        fs::write(&path, "first\n").unwrap();
        let mut reader = TailReader::new(path.clone(), 0, ResolvedParser::plain_text(), 0, 1);
        let original = reader.read_new_entries().unwrap().source_identity.unwrap();
        // No batch was published during either poll without an ID.
        for _ in 0..2 {
            let file = fs::File::open(&path).unwrap();
            reader.commit_opened_generation(file, None, false, reader.consumed.clone().unwrap());
        }
        if replace {
            fs::rename(&path, path.with_extension("lo_")).unwrap();
        }
        fs::write(&path, "first\nsecond\n").unwrap();
        let batch = reader.read_new_entries().unwrap();
        assert_eq!(batch.source_identity.unwrap() != original, replace);
        assert_eq!(batch.reset, replace);
        assert_eq!(batch.entries.len(), if replace { 2 } else { 1 });
        assert_eq!(batch.entries.last().unwrap().line_number, 2);
        assert!(!reader.read_new_entries().unwrap().is_reportable());
    }
}

#[test]
fn unidentifiable_growth_must_match_every_consumed_byte() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("basic.log");
    let first = "15/01/2024 08:00:00 First entry\n";
    let second = "15/01/2024 08:00:01 Second entry\n";
    let third = "15/01/2024 08:00:02 Third entry\n";
    let selection =
        ResolvedParser::generic_timestamped(crate::parser::timestamped::DateOrder::DayFirst);
    let mut reader = TailReader::new(path.clone(), 0, selection, 0, 1);
    fs::write(&path, first).unwrap();
    assert_eq!(reader.read_new_entries().unwrap().entries.len(), 1);

    // Model a provider that lost file identity at the preceding poll.
    reader.seed_file_identity(None);
    fs::write(&path, format!("{first}{second}")).unwrap();
    let append = reader.read_new_entries().unwrap();
    assert!(!append.reset);
    assert_eq!(append.entries.len(), 1);

    reader.seed_file_identity(None);
    let changed = second.replace("Second", "Newest");
    fs::write(&path, format!("{first}{changed}{third}")).unwrap();
    let batch = reader.read_new_entries().unwrap();
    assert!(batch.reset);
    assert!(batch.replaced_identity.is_none());
    assert_eq!(batch.entries.len(), 3);
    assert_eq!(batch.entries[1].message, "Newest entry");
    assert_eq!(batch.entries[2].line_number, 3);
}

#[cfg(windows)]
#[test]
fn retired_growth_after_length_sample_marks_coverage_incomplete() {
    use std::io::Write;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("A.lo_");
    fs::write(&path, "closed row\nopen").unwrap();
    let mut reader = TailReader::new(path.clone(), 0, ResolvedParser::plain_text(), 0, 1);
    let mut held = fs::File::open(&path).unwrap();
    let end = held.metadata().unwrap().len();
    let mut writer = fs::OpenOptions::new().append(true).open(&path).unwrap();
    writeln!(writer, " row").unwrap();
    drop(writer);

    let (batch, incomplete) = reader
        .read_retired_input(&mut held, end, Instant::now())
        .unwrap();
    assert!(incomplete, "archive grew beyond the sampled read boundary");
    assert_eq!(batch.entries.len(), 1);
    assert_eq!(batch.entries[0].message, "closed row");
    assert_eq!(batch.observed_through_line, Some(1));
}

#[cfg(windows)]
#[test]
fn retired_writer_can_finish_a_row_after_the_reset() {
    use std::io::Write;

    let lines: Vec<_> = include_str!("../../../tests/corpus/simple/clean/basic.log")
        .lines()
        .collect();
    let (prefix, suffix) = lines[2].split_once("$$").unwrap();
    for buffered in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("A.log");
        let archive = path.with_extension("lo_");
        fs::write(&path, format!("{}\n", lines[0])).unwrap();
        let mut reader = TailReader::new(path.clone(), 0, ResolvedParser::plain_text(), 0, 1);
        assert_eq!(reader.read_new_entries().unwrap().entries.len(), 1);
        let mut writer = fs::OpenOptions::new().append(true).open(&path).unwrap();
        write!(writer, "{}\n{prefix}", lines[1]).unwrap();
        let mut old = Vec::new();
        if buffered {
            old.extend(reader.read_new_entries().unwrap().entries);
        }
        fs::rename(&path, &archive).unwrap();
        fs::write(&path, format!("{}\n", lines[0])).unwrap();
        let reset = reader.read_new_entries().unwrap();
        writeln!(writer, "$${suffix}").unwrap();
        drop(writer);
        assert_eq!(
            fs::read_to_string(&archive).unwrap().lines().last(),
            Some(lines[2])
        );
        assert!(reset.reset);
        assert_eq!(reset.entries[0].line_number, 1);
        let retired = reset.retired_final_batch.expect("retired read evidence");
        assert!(retired.read_incomplete, "buffered={buffered}");
        assert_eq!(
            retired.batch.observed_through_line,
            (!buffered).then_some(2)
        );
        old.extend(retired.batch.entries);
        assert_eq!(old.len(), 1, "buffered={buffered}");
        assert_eq!(old[0].message, lines[1]);
    }
}

#[test]
fn tail_counter_limits_preserve_the_safe_prefix_and_report_omissions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("A.log");
    fs::write(&path, "first\nsecond\n").unwrap();
    for (first_id, first_line) in [(9_007_199_254_740_991u64, 1u32), (0, u32::MAX - 1)] {
        let mut reader = TailReader::new(
            path.clone(),
            0,
            ResolvedParser::plain_text(),
            first_id,
            first_line,
        );
        let batch = reader.read_new_entries().unwrap();
        assert_eq!(batch.entries.len(), 1);
        assert_eq!(batch.entries[0].id, first_id);
        assert_eq!(batch.entries[0].line_number, first_line);
        assert_eq!(batch.entries[0].message, "first");
        assert!(batch.observed_through_line.unwrap() >= first_line);
        assert_eq!(batch.parse_errors, 1);
        assert!(reader.read_new_entries().unwrap().entries.is_empty());
    }
}

#[test]
fn exhausted_lines_keep_only_whole_company_portal_records() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Log_1.log");
    let header = concat!(
        "2024-11-15T16:50:07.2850341Z  INFO  Event  None  0  ",
        "1487dc30-3bb0-46bf-98ee-76771bd9953e  12-0-0  [Sync] A\n"
    );
    let second = header.replace("[Sync] A", "[Sync] B");
    fs::write(&path, format!("{header}{second}continuation\n{header}")).unwrap();
    let mut reader = TailReader::new(path, 0, ResolvedParser::company_portal(), 0, u32::MAX - 2);
    let batch = reader.read_new_entries().unwrap();
    assert_eq!(batch.entries.len(), 1);
    assert_eq!(batch.entries[0].line_number, u32::MAX - 2);
    assert_eq!(batch.entries[0].message, "[Sync] A");
    assert_eq!(batch.observed_through_line, Some(u32::MAX - 1));
    assert_eq!(batch.parse_errors, 1);
}

#[test]
fn exhausted_lines_cap_an_initial_continuation_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Log_1.log");
    fs::write(&path, "first\nsecond\nthird\n").unwrap();
    let initial = InitialLogicalRecord {
        entry_id: 0,
        entry_line_number: u32::MAX - 2,
        next_continuation_line: u32::MAX - 1,
        message_utf16_len: 8,
    };
    let mut reader = TailReader::new_with_initial_logical_record(
        path,
        0,
        ResolvedParser::company_portal(),
        1,
        u32::MAX - 1,
        initial,
    );
    let batch = reader.read_new_entries().unwrap();
    assert_eq!(batch.parse_errors, 1);
    assert_eq!(batch.amendments.len(), 1);
    let amendment = &batch.amendments[0];
    assert_eq!(amendment.message_suffix, "\nfirst");
    assert_eq!(amendment.continuation_start_line, u32::MAX - 1);
    assert_eq!(amendment.continuation_end_line, u32::MAX - 1);
    assert_eq!(reader.read_new_entries().unwrap().parse_errors, 0);
}

#[test]
fn stale_seed_company_portal_reset_waits_for_idle() {
    assert_stale_seed_reset(false);
}

#[test]
fn stale_seed_company_portal_reset_waits_for_next_header() {
    assert_stale_seed_reset(true);
}

fn assert_stale_seed_reset(next_header: bool) {
    use std::io::Write;

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("Log_1.log");
    let header = concat!(
        "2024-11-15T16:50:07.2850341Z  INFO  Event  None  0  ",
        "1487dc30-3bb0-46bf-98ee-76771bd9953e  12-0-0  [Sync] started\n"
    );
    fs::write(&path, header).unwrap();
    let old = fs::File::open(&path).unwrap();
    let seed = file_identity(&old, &old.metadata().unwrap()).unwrap();
    drop(old);
    fs::rename(&path, path.with_extension("lo_")).unwrap();
    let last = header.replace("started", "finished");
    fs::write(&path, format!("{header}{last}")).unwrap();
    let mut reader = TailReader::new(
        path.clone(),
        header.len() as u64,
        ResolvedParser::company_portal(),
        1,
        2,
    );
    reader.seed_file_identity(Some(seed));
    let mut emitted = Vec::new();
    let mut now = Instant::now();
    emit_read_tail_batches_at(&mut reader, now, |batch, id| emitted.push((batch, id)));
    assert!(emitted.is_empty(), "the second record is still held");

    if next_header {
        let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
        write!(file, "first continuation\n{header}").unwrap();
    } else {
        now += LOGICAL_RECORD_DEBOUNCE;
    }
    emit_read_tail_batches_at(&mut reader, now, |batch, id| emitted.push((batch, id)));
    let [(reset, first_id)] = emitted.as_slice() else {
        panic!("expected one complete reset");
    };
    assert!(reset.reset);
    assert_eq!(reset.replaced_identity, Some(seed));
    assert_eq!(reset.source_identity, reader.file_identity);
    assert_eq!(*first_id, 1);
    assert_eq!(reset.entries.len(), 2);
    assert_eq!(reset.entries[0].message, "[Sync] started");
    assert_eq!(reset.entries[1].line_number, 2);
    if next_header {
        assert_eq!(
            reset.entries[1].message,
            "[Sync] finished\nfirst continuation"
        );
        assert_eq!(reset.observed_through_line, Some(3));
    } else {
        assert_eq!(reset.entries[1].message, "[Sync] finished");
        assert_eq!(reset.observed_through_line, Some(2));
    }
}

#[cfg(windows)]
#[test]
fn stale_seed_company_portal_retries_verified_rollover_after_repair() {
    use std::io::Write;

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("Log_1.log");
    let identity = || {
        let file = fs::File::open(&path).unwrap();
        file_identity(&file, &file.metadata().unwrap()).unwrap()
    };
    let header = concat!(
        "2024-11-15T16:50:07.2850341Z  INFO  Event  None  0  ",
        "1487dc30-3bb0-46bf-98ee-76771bd9953e  12-0-0  [Sync] started\n"
    );
    fs::write(&path, header).unwrap();
    let seed = identity();
    fs::rename(&path, temp.path().join("seed.lo_")).unwrap();
    let last = header.replace("started", "finished");
    fs::write(&path, format!("{header}{last}")).unwrap();
    let previous = identity();
    let mut reader = TailReader::new(
        path.clone(),
        header.len() as u64,
        ResolvedParser::company_portal(),
        1,
        2,
    );
    reader.seed_file_identity(Some(seed));
    let mut emitted = Vec::new();
    emit_read_tail_batches(&mut reader, |batch, id| emitted.push((batch, id)));
    assert!(emitted.is_empty());
    assert!(reader.deferred_reset.is_some());

    // Only the verified retired handle can complete the record with this unread line.
    let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
    writeln!(file, "first continuation").unwrap();
    drop(file);
    fs::rename(&path, path.with_extension("lo_")).unwrap();
    let repaired = header.replace("started", "repaired").repeat(2);
    let mut corrupt = repaired.as_bytes().to_vec();
    corrupt.push(0xff);
    fs::write(&path, corrupt).unwrap();
    let replacement = identity();
    assert_ne!(previous, replacement);

    // A failed read must not consume the old generation or publish a partial reset.
    for _ in 0..2 {
        emit_read_tail_batches(&mut reader, |batch, id| emitted.push((batch, id)));
        assert!(emitted.is_empty());
        assert_eq!(reader.file_identity, Some(previous));
    }
    fs::write(&path, repaired).unwrap();
    assert_eq!(identity(), replacement);
    emit_read_tail_batches(&mut reader, |batch, id| emitted.push((batch, id)));
    let [(middle, middle_id), (current, current_id)] = emitted.as_slice() else {
        panic!("expected the completed retired generation followed by the repaired reset");
    };
    assert!(middle.reset);
    assert_eq!(middle.replaced_identity, Some(seed));
    assert_eq!(middle.source_identity, Some(previous));
    assert_eq!(*middle_id, 1);
    assert_eq!(middle.entries.len(), 2);
    assert_eq!(middle.entries[0].message, "[Sync] started");
    assert_eq!(
        middle.entries[1].message,
        "[Sync] finished\nfirst continuation"
    );
    assert_eq!(middle.observed_through_line, Some(3));
    assert!(current.reset);
    assert_eq!(current.replaced_identity, Some(previous));
    assert_eq!(current.source_identity, Some(replacement));
    assert_eq!(*current_id, 3);
    assert_eq!(current.entries.len(), 1);
    assert_eq!(current.entries[0].message, "[Sync] repaired");
    assert_eq!(current.entries[0].line_number, 1);
    let archived = current.retired_source.as_ref().unwrap().open().unwrap();
    assert_eq!(
        file_identity(&archived, &archived.metadata().unwrap()),
        Some(previous)
    );
    if let Some(retired) = &current.retired_final_batch {
        assert!(retired.batch.entries.is_empty());
    }
}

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
