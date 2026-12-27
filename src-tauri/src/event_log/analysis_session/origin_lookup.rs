use std::collections::{HashMap, HashSet};

use cmtraceopen_parser::unified_timeline::{origin_id, TimelineItem};
use serde::Serialize;

use super::{
    converge_serialized_bytes, serialized_array_bytes, serialized_len,
    MAX_ANALYSIS_TIMELINE_PAGE_BYTES, MAX_SERIALIZED_TIMELINE_ITEM_BYTES,
};

const MAX_ANALYSIS_ORIGIN_LOOKUP_ITEMS: usize = 10_000;
const MAX_ORIGIN_ID_BYTES: usize = 4 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum OriginLookupOmission {
    Rows,
    Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventLogAnalysisTimelineOriginPage {
    pub session_id: String,
    pub revision: u64,
    pub offset: u32,
    pub occurrence_offset: u32,
    /// Resume with the same ID list at the first result left out by a cap.
    pub next_offset: Option<u32>,
    pub next_occurrence_offset: u32,
    pub items: Vec<TimelineItem>,
    /// IDs checked against the finalized placed-item index and absent from it.
    pub not_found_ids: Vec<String>,
    pub omitted_by: Option<OriginLookupOmission>,
    pub serialized_bytes: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LookupRequest<'a> {
    session_id: &'a str,
    revision: u64,
    origin_ids: &'a [String],
    offset: u32,
    occurrence_offset: u32,
}

/// All placed rows for each canonical edge endpoint ID, in finalized timeline order.
#[derive(Default)]
pub(super) struct OriginIndex(HashMap<String, Vec<usize>>);

impl OriginIndex {
    pub(super) fn new(items: &[TimelineItem]) -> Self {
        let mut positions = HashMap::<String, Vec<usize>>::new();
        for (position, item) in items.iter().enumerate() {
            positions
                .entry(origin_id(&item.origin))
                .or_default()
                .push(position);
        }
        Self(positions)
    }

    pub(super) fn page(
        &self,
        items: &[TimelineItem],
        session_id: &str,
        revision: u64,
        origin_ids: &[String],
        offset: u32,
        occurrence_offset: u32,
    ) -> Result<EventLogAnalysisTimelineOriginPage, String> {
        if origin_ids.len() > MAX_ANALYSIS_ORIGIN_LOOKUP_ITEMS {
            return Err(format!(
                "timeline origin lookup accepts at most {MAX_ANALYSIS_ORIGIN_LOOKUP_ITEMS} IDs"
            ));
        }
        if origin_ids
            .iter()
            .any(|id| id.is_empty() || id.len() > MAX_ORIGIN_ID_BYTES)
        {
            return Err(format!(
                "timeline origin lookup IDs must be 1 to {MAX_ORIGIN_ID_BYTES} bytes"
            ));
        }
        // Reserve both widest cursors so every continuation fits with the same ID list.
        let base_request_bytes = serialized_len(&LookupRequest {
            session_id,
            revision,
            origin_ids: &[],
            offset: u32::MAX,
            occurrence_offset: u32::MAX,
        })?;
        if base_request_bytes + serialized_array_bytes(origin_ids)? - 2
            > MAX_ANALYSIS_TIMELINE_PAGE_BYTES
        {
            return Err(
                "timeline origin lookup request exceeded its serialized byte budget".into(),
            );
        }

        let start = offset as usize;
        let start_occurrence = occurrence_offset as usize;
        let prefix = origin_ids
            .get(..start)
            .ok_or("invalid timeline origin lookup offset")?;
        let mut seen: HashSet<&str> = prefix.iter().map(String::as_str).collect();
        if start_occurrence > 0 {
            let valid = origin_ids.get(start).is_some_and(|id| {
                !seen.contains(id.as_str())
                    && self
                        .0
                        .get(id)
                        .is_some_and(|rows| start_occurrence < rows.len())
            });
            if !valid {
                return Err("invalid timeline origin lookup occurrence offset".into());
            }
        }

        // Reserve the widest metadata while fitting the two result arrays.
        let mut page = EventLogAnalysisTimelineOriginPage {
            session_id: session_id.to_string(),
            revision,
            offset,
            occurrence_offset,
            next_offset: Some(u32::MAX),
            next_occurrence_offset: u32::MAX,
            items: Vec::new(),
            not_found_ids: Vec::new(),
            omitted_by: Some(OriginLookupOmission::Bytes),
            serialized_bytes: u64::MAX,
        };
        let mut bytes = serialized_len(&page)?;
        let mut continuation = None;
        'ids: for (id_index, id) in origin_ids.iter().enumerate().skip(start) {
            if !seen.insert(id.as_str()) {
                continue;
            }
            let rows: &[usize] = self.0.get(id).map_or(&[], Vec::as_slice);
            let skip = if id_index == start {
                start_occurrence
            } else {
                0
            };
            let candidates = rows[skip..]
                .iter()
                .map(|&position| Some(&items[position]))
                .chain(rows.is_empty().then_some(None));
            for (position, item) in candidates.enumerate() {
                let omitted_by = if page.items.len() + page.not_found_ids.len()
                    == MAX_ANALYSIS_ORIGIN_LOOKUP_ITEMS
                {
                    OriginLookupOmission::Rows
                } else {
                    let added_bytes = match item {
                        Some(item) => {
                            let row_bytes = serialized_len(item)?;
                            if row_bytes > MAX_SERIALIZED_TIMELINE_ITEM_BYTES {
                                return Err(
                                    "stored timeline item exceeded its serialized byte budget"
                                        .into(),
                                );
                            }
                            row_bytes + usize::from(!page.items.is_empty())
                        }
                        None => serialized_len(id)? + usize::from(!page.not_found_ids.is_empty()),
                    };
                    if bytes + added_bytes <= MAX_ANALYSIS_TIMELINE_PAGE_BYTES {
                        bytes += added_bytes;
                        match item {
                            Some(item) => page.items.push(item.clone()),
                            None => page.not_found_ids.push(id.clone()),
                        }
                        continue;
                    }
                    OriginLookupOmission::Bytes
                };
                continuation = Some((id_index, skip + position, omitted_by));
                break 'ids;
            }
        }
        page.next_offset = continuation.map(|(id, _, _)| id as u32);
        page.next_occurrence_offset = match continuation {
            Some((_, occurrence, _)) => u32::try_from(occurrence)
                .map_err(|_| "timeline origin lookup occurrence offset is not representable")?,
            None => 0,
        };
        page.omitted_by = continuation.map(|(_, _, omission)| omission);
        converge_serialized_bytes(
            &mut page,
            |value| value.serialized_bytes,
            |value, bytes| value.serialized_bytes = bytes,
        )?;
        Ok(page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cmtraceopen_parser::unified_timeline::{origin_id, TimelineItem};

    fn engine_items() -> Vec<TimelineItem> {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../e2e/fixtures/event-log-engine-replies.json"
        ))
        .unwrap();
        fixture["timelinePages"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|page| page["page"]["items"].as_array().unwrap())
            .map(|item| serde_json::from_value(item.clone()).unwrap())
            .collect()
    }

    fn assert_bounded(page: &EventLogAnalysisTimelineOriginPage) {
        assert!(page.items.len() + page.not_found_ids.len() <= MAX_ANALYSIS_ORIGIN_LOOKUP_ITEMS);
        let wire_bytes = serialized_len(page).unwrap();
        assert_eq!(page.serialized_bytes, wire_bytes as u64);
        assert!(wire_bytes <= MAX_ANALYSIS_TIMELINE_PAGE_BYTES);
    }

    #[test]
    fn origin_lookup_returns_duplicate_rows_and_reports_each_missing_id_once() {
        let first = engine_items().swap_remove(0);
        let mut last = first.clone();
        last.timestamp_ms += 1;
        let timeline = [first, last];
        let id = origin_id(&timeline[0].origin);
        let ids = [
            id.clone(),
            "missing|example".to_string(),
            id,
            "missing|example".to_string(),
        ];
        let page = OriginIndex::new(&timeline)
            .page(&timeline, "session", 7, &ids, 0, 0)
            .unwrap();

        assert_eq!(page.items, timeline);
        assert_eq!(page.not_found_ids, ["missing|example"]);
        assert_eq!(page.next_offset, None);
        assert_eq!(page.omitted_by, None);
        assert_bounded(&page);
    }

    #[test]
    fn origin_lookup_row_cap_resumes_duplicate_groups_before_reporting_misses() {
        let template = engine_items()
            .into_iter()
            .min_by_key(|item| serialized_len(item).unwrap())
            .unwrap();
        let timeline = (0..10_002)
            .map(|offset| {
                let mut item = template.clone();
                item.timestamp_ms += offset;
                item
            })
            .collect::<Vec<_>>();
        let id = origin_id(&template.origin);
        let ids = [id.clone(), "absent".to_owned(), id];
        let index = OriginIndex::new(&timeline);
        let first = index.page(&timeline, "session", 7, &ids, 0, 0).unwrap();
        assert_bounded(&first);
        assert_eq!(first.items.len(), 10_000);
        assert!(first.items == timeline[..10_000]);
        assert!(first.not_found_ids.is_empty());
        assert_eq!(
            (first.next_offset, first.next_occurrence_offset),
            (Some(0), 10_000)
        );
        assert_eq!(first.omitted_by, Some(OriginLookupOmission::Rows));
        let next = index
            .page(&timeline, "session", 7, &ids, 0, 10_000)
            .unwrap();
        assert_bounded(&next);
        assert_eq!(next.items, timeline[10_000..]);
        assert_eq!(next.not_found_ids, ["absent"]);
        assert_eq!(next.next_offset, None);
        assert!(index
            .page(&timeline, "session", 7, &ids, 0, 10_002)
            .is_err());
    }

    #[test]
    fn origin_lookup_byte_cap_resumes_without_converting_omission_to_missing() {
        let mut template = engine_items().swap_remove(0);
        // Repeat observed display text to pressure the transport without adding new event claims.
        let count = (64 * 1024) / template.message.len();
        template.message = template.message.repeat(count);
        let timeline = (0..160)
            .map(|offset| {
                let mut item = template.clone();
                item.timestamp_ms += offset;
                item
            })
            .collect::<Vec<_>>();
        let ids = [origin_id(&template.origin), "absent".to_owned()];
        let index = OriginIndex::new(&timeline);
        let first = index.page(&timeline, "session", 7, &ids, 0, 0).unwrap();
        assert_bounded(&first);
        assert_eq!(first.omitted_by, Some(OriginLookupOmission::Bytes));
        assert!(first.not_found_ids.is_empty());
        let count = first.items.len();
        assert!((1..timeline.len()).contains(&count));
        assert_eq!(first.items, timeline[..count]);
        assert_eq!(first.next_offset, Some(0));
        assert_eq!(first.next_occurrence_offset as usize, count);

        let next = index
            .page(
                &timeline,
                "session",
                7,
                &ids,
                0,
                first.next_occurrence_offset,
            )
            .unwrap();
        assert_bounded(&next);
        assert_eq!(next.items, timeline[count..]);
        assert_eq!(next.not_found_ids, ["absent"]);
        assert_eq!(next.next_offset, None);
        println!(
            "byte cap: {count} + {} rows, {} + {} bytes",
            next.items.len(),
            first.serialized_bytes,
            next.serialized_bytes
        );
    }

    #[test]
    fn origin_lookup_rejects_oversized_requests() {
        let index = OriginIndex::default();
        let too_many = vec!["absent".to_owned(); MAX_ANALYSIS_ORIGIN_LOOKUP_ITEMS + 1];
        assert!(index
            .page(&[], "session", 7, &too_many, 0, 0)
            .unwrap_err()
            .contains("at most"));
        // Each control character occupies six bytes in JSON.
        let count = MAX_ANALYSIS_TIMELINE_PAGE_BYTES / (6 * MAX_ORIGIN_ID_BYTES) + 1;
        let escaped = vec!["\u{1}".repeat(MAX_ORIGIN_ID_BYTES); count];
        assert!(index
            .page(&[], "session", 7, &escaped, 0, 0)
            .unwrap_err()
            .contains("serialized byte budget"));
    }

    #[test]
    fn origin_lookup_25k_distinct_endpoints_on_a_100k_timeline() {
        use cmtraceopen_parser::unified_timeline::TimelineOrigin;

        let exemplars = engine_items()
            .into_iter()
            .filter(|item| matches!(item.origin, TimelineOrigin::Event { .. }))
            .collect::<Vec<_>>();
        let mut timeline = Vec::with_capacity(100_000);
        for index in 0..100_000 {
            let mut item = exemplars[index % exemplars.len()].clone();
            item.timestamp_ms = index as i64;
            if let TimelineOrigin::Event { stable_id, .. } = &mut item.origin {
                stable_id.push_str(&format!("|{index}"));
            }
            timeline.push(item);
        }
        let index = OriginIndex::new(&timeline);
        let ids = timeline
            .iter()
            .step_by(4)
            .map(|item| origin_id(&item.origin))
            .collect::<Vec<_>>();
        let mut replies = 0;
        let mut reply_sizes = Vec::new();
        for (batch, origins) in ids.chunks(MAX_ANALYSIS_ORIGIN_LOOKUP_ITEMS).enumerate() {
            let page = index
                .page(
                    &timeline,
                    "00000000-0000-4000-8000-000000000956",
                    7,
                    origins,
                    0,
                    0,
                )
                .unwrap();
            assert_bounded(&page);
            assert_eq!(page.next_offset, None);
            assert!(page.not_found_ids.is_empty());
            assert_eq!(page.items.len(), origins.len());
            for (row, item) in page.items.iter().enumerate() {
                assert_eq!(
                    item,
                    &timeline[(batch * MAX_ANALYSIS_ORIGIN_LOOKUP_ITEMS + row) * 4]
                );
            }
            replies += 1;
            reply_sizes.push(page.serialized_bytes);
        }
        assert_eq!(ids.len(), 25_000);
        assert_eq!(replies, 3);
        let total = reply_sizes.iter().sum::<u64>();
        assert!(total < 24 * 1024 * 1024);
        println!(
            "{} distinct endpoints: {replies} replies, {} to {} bytes each, {total} bytes total",
            ids.len(),
            reply_sizes.iter().min().unwrap(),
            reply_sizes.iter().max().unwrap()
        );
    }
}
