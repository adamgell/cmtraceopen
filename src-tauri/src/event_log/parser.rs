use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use cmtraceopen_parser::eventmap::MapRegistry;
use evtx::EvtxParser;
use serde::{Deserialize, Serialize};

// `extract_event_data` sits in `event_node` alongside `extract_system_fields`: both read a parsed
// tree, and both are needed by the live path as well as this one. Keeping the data extractor here
// while the live path scanned raw XML for itself is what let the two drift apart.
use super::event_node::{extract_event_data, EventFields};
use super::provider_db::{ProviderEventLookup, ProviderStore};

use super::models::{
    ChannelEnabledState, ChannelSourceType, EvtxArchiveMember, EvtxArchiveMemberKind,
    EvtxArchiveMemberOutcome, EvtxChannelInfo, EvtxCoverageGap, EvtxCoverageGapKind, EvtxField,
    EvtxLevel, EvtxParseResult, EvtxRecord,
};
use super::{parse_timestamp_to_epoch_ms, sanitize_control_chars};

/// Maximum entries to parse from a single .evtx file to prevent memory issues.
const MAX_ENTRIES_PER_FILE: usize = 100_000;
const MAX_SOURCE_INPUTS: usize = 256;
const MAX_SOURCE_MANIFEST_DEPTH: usize = 32;
const MAX_SOURCE_RECORDS: usize = 1_000_000;
const MAX_SOURCE_BYTES: u64 = 512 * 1024 * 1024;
/// EVTX uses a fixed 4096-byte file header followed by 64 KiB chunks.
const EVTX_FILE_HEADER_BYTES: usize = 4 * 1024;
const EVTX_CHUNK_BYTES: usize = 64 * 1024;

/// Keeps the normalized manifest member path as the record's source identity.
///
/// A basename is only a display label: two folder members commonly share one and would otherwise
/// collide in a merged timeline.
fn source_label_for_path(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}
///
/// This is deliberately applied before parsing. A folder or wildcard is user input and must not
/// turn into an unbounded parser workload.
pub const MAX_SOURCE_MANIFEST_ENTRIES: usize = 4_096;
/// Bounds the number of per-region diagnostics while preserving the parser error count.
const MAX_COVERAGE_GAPS_PER_FILE: usize = 4_096;
/// Bounds the combined diagnostics returned for a multi-file source selection.
const MAX_COVERAGE_GAPS_RESULT: usize = MAX_SOURCE_MANIFEST_ENTRIES;
const MAX_ARCHIVE_MEMBER_METADATA: usize = MAX_SOURCE_MANIFEST_ENTRIES;
const MAX_SOURCE_MANIFEST_WORK: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum EventLogSourceKind {
    File,
    Folder,
    Wildcard,
    Archive,
    Vss,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventLogSourceSelection {
    pub path: String,
    pub kind: EventLogSourceKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventLogSource {
    pub source_id: String,
    pub path: String,
    pub kind: EventLogSourceKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SourceCoverageKind {
    Unsupported,
    AccessDenied,
    Missing,
    Empty,
    InvalidPattern,
    LimitReached,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceCoverage {
    pub kind: SourceCoverageKind,
    pub path: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub source_is_pattern: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventLogSourceManifest {
    pub entries: Vec<EventLogSource>,
    pub coverage: Vec<SourceCoverage>,
}

/// Expand files, folders, and wildcard selections into one bounded, deterministic manifest.
///
/// Expansion uses the existing bounded folder-listing command rather than walking arbitrary
/// directories directly. Source IDs are lexical, separator-normalized, and case-folded so the
/// same member selected through two paths is represented once.
fn is_wildcard_source(source: &str) -> bool {
    if is_vss_path(source) {
        return false;
    }
    let pattern = source.strip_prefix("\\\\?\\").unwrap_or(source);
    pattern.contains('*') || pattern.contains('?') || pattern.contains('[')
}

pub fn build_source_manifest(paths: &[String]) -> Result<EventLogSourceManifest, String> {
    let mut selections = Vec::with_capacity(paths.len().min(MAX_SOURCE_INPUTS));
    for path in paths.iter().take(MAX_SOURCE_INPUTS) {
        selections.push(EventLogSourceSelection {
            path: path.clone(),
            kind: EventLogSourceKind::File,
        });
    }
    let mut manifest = build_source_manifest_for_selections(&selections)?;
    if paths.len() > MAX_SOURCE_INPUTS {
        manifest.coverage.push(SourceCoverage {
            kind: SourceCoverageKind::LimitReached,
            source_is_pattern: false,
            path: "<source inputs>".to_string(),
            reason: format!("source input count exceeds {MAX_SOURCE_INPUTS}"),
        });
    }
    Ok(manifest)
}

pub fn build_source_manifest_for_selections(
    sources: &[EventLogSourceSelection],
) -> Result<EventLogSourceManifest, String> {
    let mut manifest = EventLogSourceManifest {
        entries: Vec::new(),
        coverage: Vec::new(),
    };
    let mut inspected_work = 0usize;
    let mut source_indices = HashMap::<String, usize>::new();
    'selections: for (index, selection) in sources.iter().enumerate() {
        if index >= MAX_SOURCE_INPUTS {
            manifest.coverage.push(SourceCoverage {
                kind: SourceCoverageKind::LimitReached,
                source_is_pattern: false,
                path: "<source inputs>".to_string(),
                reason: format!("source input count exceeds {MAX_SOURCE_INPUTS}"),
            });
            break;
        }
        let source = &selection.path;
        let requested_kind = selection.kind;
        let source_metadata = fs::symlink_metadata(source).ok();
        let is_directory = source_metadata.as_ref().map(|metadata| metadata.is_dir());
        let effective_kind =
            classify_source_kind_with_directory(source, requested_kind, is_directory);
        let is_wildcard = is_wildcard_source(source)
            && !source_metadata
                .as_ref()
                .is_some_and(|metadata| metadata.is_file() || metadata.is_dir());
        if let Some(mut gap) = gated_source(source, effective_kind, is_directory) {
            gap.source_is_pattern = is_wildcard;
            manifest.coverage.push(gap);
            continue;
        }
        let coverage_start = manifest.coverage.len();
        let paths = if is_wildcard {
            expand_wildcard(source, &mut manifest.coverage, &mut inspected_work)
        } else {
            vec![PathBuf::from(source)]
        };

        if is_wildcard && paths.is_empty() && manifest.coverage.len() == coverage_start {
            manifest.coverage.push(SourceCoverage {
                kind: SourceCoverageKind::Missing,
                source_is_pattern: false,
                path: source.clone(),
                reason: "wildcard did not match any filesystem path".to_string(),
            });
        }
        if is_wildcard {
            for gap in &mut manifest.coverage[coverage_start..] {
                // Discovery failures belong to the selection even when they name
                // a directory or path encountered while looking for matches.
                gap.source_is_pattern = true;
            }
        }
        for path in paths {
            expand_path(
                &path,
                if is_wildcard
                    && !matches!(
                        effective_kind,
                        EventLogSourceKind::Archive | EventLogSourceKind::Vss
                    )
                {
                    EventLogSourceKind::Wildcard
                } else {
                    effective_kind
                },
                0,
                &mut inspected_work,
                &mut source_indices,
                &mut manifest,
            )?;
        }
        if manifest.coverage.len() >= MAX_SOURCE_MANIFEST_ENTRIES {
            record_manifest_limit(
                &mut manifest,
                Path::new("<source coverage>"),
                "source coverage limit reached while expanding selections",
            );
            break 'selections;
        }
    }

    manifest.entries.sort_by(|left, right| {
        left.source_id
            .to_ascii_lowercase()
            .cmp(&right.source_id.to_ascii_lowercase())
            .then_with(|| left.source_id.cmp(&right.source_id))
            .then_with(|| left.path.cmp(&right.path))
    });
    deduplicate_coverage(&mut manifest.coverage);
    manifest.coverage.sort_by(|left, right| {
        left.path
            .as_str()
            .to_ascii_lowercase()
            .cmp(&right.path.as_str().to_ascii_lowercase())
            .then_with(|| left.path.as_str().cmp(right.path.as_str()))
            .then_with(|| left.reason.cmp(&right.reason))
    });
    if manifest.coverage.len() > MAX_SOURCE_MANIFEST_ENTRIES {
        manifest.coverage.truncate(MAX_SOURCE_MANIFEST_ENTRIES - 1);
        record_manifest_limit(
            &mut manifest,
            Path::new("<source coverage>"),
            "source coverage limit reached",
        );
    }
    Ok(manifest)
}

fn deduplicate_coverage(coverage: &mut Vec<SourceCoverage>) {
    let mut seen = std::collections::HashSet::new();
    coverage.retain(|item| {
        let key = (
            item.kind,
            coverage_identity_path(&item.path),
            item.source_is_pattern,
        );
        seen.insert(key)
    });
}

fn coverage_identity_path(path: &str) -> String {
    let normalized = normalize_source_path(Path::new(path));
    #[cfg(target_os = "windows")]
    {
        normalized.to_ascii_lowercase()
    }
    #[cfg(not(target_os = "windows"))]
    {
        normalized
    }
}

fn expand_wildcard(
    pattern: &str,
    coverage: &mut Vec<SourceCoverage>,
    inspected_work: &mut usize,
) -> Vec<PathBuf> {
    if pattern.matches('[').count() != pattern.matches(']').count() {
        coverage.push(SourceCoverage {
            kind: SourceCoverageKind::InvalidPattern,
            source_is_pattern: false,
            path: pattern.to_string(),
            reason: "wildcard character class is not balanced".to_string(),
        });
        return Vec::new();
    }
    let normalized = pattern.replace('\\', "/");
    let trailing_directory = normalized.ends_with('/');
    let components: Vec<String> = normalized
        .trim_end_matches('/')
        .split('/')
        .filter(|component| !component.is_empty() && *component != ".")
        .map(ToOwned::to_owned)
        .collect();
    let Some(first_wildcard) = components.iter().position(|component| {
        component == "**"
            || component.contains('*')
            || component.contains('?')
            || component.contains('[')
    }) else {
        coverage.push(SourceCoverage {
            kind: SourceCoverageKind::InvalidPattern,
            source_is_pattern: false,
            path: pattern.to_string(),
            reason: "pattern does not contain a wildcard".to_string(),
        });
        return Vec::new();
    };
    for component in &components {
        if component != "**" {
            if let Err(error) = glob::Pattern::new(&component.to_ascii_lowercase()) {
                coverage.push(SourceCoverage {
                    kind: SourceCoverageKind::InvalidPattern,
                    source_is_pattern: false,
                    path: pattern.to_string(),
                    reason: format!("invalid wildcard pattern: {error}"),
                });
                return Vec::new();
            }
        }
    }
    let mut root = PathBuf::new();
    for component in Path::new(&normalized).components() {
        let value = component.as_os_str().to_string_lossy();
        if value == "**" || value.contains('*') || value.contains('?') || value.contains('[') {
            break;
        }
        root.push(component.as_os_str());
    }
    if root.as_os_str().is_empty() {
        root.push(".");
    }
    match first_reparse_component(&root) {
        Ok(Some(component)) => {
            coverage.push(SourceCoverage {
                kind: SourceCoverageKind::Unsupported,
                source_is_pattern: false,
                path: component.to_string_lossy().to_string(),
                reason: "symbolic link or reparse-point ancestor is not followed during wildcard expansion"
                    .to_string(),
            });
            return Vec::new();
        }
        Ok(None) => {}
        Err(error) => {
            push_wildcard_io_coverage(coverage, &root, error);
            return Vec::new();
        }
    }
    let mut paths = Vec::new();
    collect_wildcard_dir(
        &root,
        pattern,
        &components,
        first_wildcard,
        trailing_directory,
        0,
        coverage,
        inspected_work,
        None,
        &mut paths,
    );
    paths.sort_by(|left, right| {
        let left_path = normalize_source_path(left);
        let right_path = normalize_source_path(right);
        left_path
            .to_ascii_lowercase()
            .cmp(&right_path.to_ascii_lowercase())
            .then_with(|| left_path.cmp(&right_path))
            .then_with(|| left.cmp(right))
    });
    paths
}

#[allow(clippy::too_many_arguments)]
fn collect_wildcard_dir(
    directory: &Path,
    pattern: &str,
    components: &[String],
    component_index: usize,
    trailing_directory: bool,
    depth: usize,
    coverage: &mut Vec<SourceCoverage>,
    inspected_work: &mut usize,
    prefetched: Option<Vec<PathBuf>>,
    paths: &mut Vec<PathBuf>,
) {
    if depth >= MAX_SOURCE_MANIFEST_DEPTH {
        coverage.push(SourceCoverage {
            kind: SourceCoverageKind::LimitReached,
            source_is_pattern: false,
            path: directory.to_string_lossy().to_string(),
            reason: format!("wildcard nesting exceeds {MAX_SOURCE_MANIFEST_DEPTH} levels"),
        });
        return;
    }
    if component_index >= components.len() {
        return;
    }
    let component = &components[component_index];
    let Some(mut entries) = (match prefetched {
        Some(entries) => Some(entries),
        None => read_wildcard_children(directory, coverage, inspected_work),
    }) else {
        return;
    };
    if component == "**" {
        if component_index + 1 < components.len() {
            collect_wildcard_dir(
                directory,
                pattern,
                components,
                component_index + 1,
                trailing_directory,
                depth + 1,
                coverage,
                inspected_work,
                Some(entries.clone()),
                paths,
            );
        }
        for path in entries.drain(..) {
            let Some(metadata) = wildcard_entry_metadata(&path, coverage) else {
                continue;
            };
            if component_index + 1 == components.len() {
                if !trailing_directory || metadata.is_dir() {
                    if paths.len() >= MAX_SOURCE_MANIFEST_ENTRIES {
                        coverage.push(SourceCoverage {
                            kind: SourceCoverageKind::LimitReached,
                            source_is_pattern: false,
                            path: directory.to_string_lossy().to_string(),
                            reason: format!(
                                "wildcard matches exceed the {} file manifest limit",
                                MAX_SOURCE_MANIFEST_ENTRIES
                            ),
                        });
                        return;
                    }
                    paths.push(path.clone());
                }
            } else if metadata.is_dir() {
                collect_wildcard_dir(
                    &path,
                    pattern,
                    components,
                    component_index,
                    trailing_directory,
                    depth + 1,
                    coverage,
                    inspected_work,
                    None,
                    paths,
                );
            }
        }
        return;
    }
    let matcher = match glob::Pattern::new(&component.to_ascii_lowercase()) {
        Ok(matcher) => matcher,
        Err(error) => {
            coverage.push(SourceCoverage {
                kind: SourceCoverageKind::InvalidPattern,
                source_is_pattern: false,
                path: pattern.to_string(),
                reason: format!("invalid wildcard pattern: {error}"),
            });
            return;
        }
    };
    for path in entries.drain(..) {
        let Some(metadata) = wildcard_entry_metadata(&path, coverage) else {
            continue;
        };
        let name = path
            .file_name()
            .map(|value| value.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if !matcher.matches(&name) {
            continue;
        }
        if component_index + 1 == components.len() {
            if !trailing_directory || metadata.is_dir() {
                if paths.len() >= MAX_SOURCE_MANIFEST_ENTRIES {
                    coverage.push(SourceCoverage {
                        kind: SourceCoverageKind::LimitReached,
                        source_is_pattern: false,
                        path: directory.to_string_lossy().to_string(),
                        reason: format!(
                            "wildcard matches exceed the {} file manifest limit",
                            MAX_SOURCE_MANIFEST_ENTRIES
                        ),
                    });
                    return;
                }
                paths.push(path);
            }
        } else if metadata.is_dir() {
            collect_wildcard_dir(
                &path,
                pattern,
                components,
                component_index + 1,
                trailing_directory,
                depth + 1,
                coverage,
                inspected_work,
                None,
                paths,
            );
        }
    }
}

fn read_wildcard_children(
    directory: &Path,
    coverage: &mut Vec<SourceCoverage>,
    inspected_work: &mut usize,
) -> Option<Vec<PathBuf>> {
    match first_reparse_component(directory) {
        Ok(Some(component)) => {
            coverage.push(SourceCoverage {
                kind: SourceCoverageKind::Unsupported,
                source_is_pattern: false,
                path: component.to_string_lossy().to_string(),
                reason: "symbolic link or reparse-point ancestor is not followed during wildcard expansion"
                    .to_string(),
            });
            return None;
        }
        Ok(None) => {}
        Err(error) => {
            push_wildcard_io_coverage(coverage, directory, error);
            return None;
        }
    }
    *inspected_work = inspected_work.saturating_add(1);
    if *inspected_work > MAX_SOURCE_MANIFEST_WORK {
        coverage.push(SourceCoverage {
            kind: SourceCoverageKind::LimitReached,
            source_is_pattern: false,
            path: directory.to_string_lossy().to_string(),
            reason: format!("source expansion work exceeds {MAX_SOURCE_MANIFEST_WORK}"),
        });
        return None;
    }
    let read_dir = match fs::read_dir(directory) {
        Ok(value) => value,
        Err(error) => {
            push_wildcard_io_coverage(coverage, directory, error);
            return None;
        }
    };
    let mut entries = Vec::new();
    let mut work_exhausted = false;
    for entry in read_dir {
        *inspected_work = inspected_work.saturating_add(1);
        if *inspected_work > MAX_SOURCE_MANIFEST_WORK {
            work_exhausted = true;
            break;
        }
        match entry {
            Ok(entry) => entries.push(entry.path()),
            Err(error) => push_wildcard_io_coverage(coverage, directory, error),
        }
    }
    entries.sort_by(|left, right| {
        let left_name = left
            .file_name()
            .map(|value| value.to_string_lossy().to_string())
            .unwrap_or_default();
        let right_name = right
            .file_name()
            .map(|value| value.to_string_lossy().to_string())
            .unwrap_or_default();
        left_name
            .to_ascii_lowercase()
            .cmp(&right_name.to_ascii_lowercase())
            .then_with(|| left_name.cmp(&right_name))
            .then_with(|| left.cmp(right))
    });
    let entry_limit_reached = entries.len() > MAX_SOURCE_MANIFEST_ENTRIES;
    if work_exhausted {
        // A partial directory prefix is not deterministic across filesystem enumeration orders.
        // Fail closed with the explicit work-limit coverage instead of returning an arbitrary
        // subset of children.
        entries.clear();
    } else if entry_limit_reached {
        entries.truncate(MAX_SOURCE_MANIFEST_ENTRIES);
    }
    if entry_limit_reached {
        coverage.push(SourceCoverage {
            kind: SourceCoverageKind::LimitReached,
            source_is_pattern: false,
            path: directory.to_string_lossy().to_string(),
            reason: format!(
                "wildcard directory exceeds the {} entry limit",
                MAX_SOURCE_MANIFEST_ENTRIES
            ),
        });
    }
    if work_exhausted {
        coverage.push(SourceCoverage {
            kind: SourceCoverageKind::LimitReached,
            source_is_pattern: false,
            path: directory.to_string_lossy().to_string(),
            reason: format!("source expansion work exceeds {MAX_SOURCE_MANIFEST_WORK}"),
        });
    }
    Some(entries)
}

fn wildcard_entry_metadata(
    path: &Path,
    coverage: &mut Vec<SourceCoverage>,
) -> Option<fs::Metadata> {
    match first_reparse_component(path) {
        Ok(Some(component)) => {
            coverage.push(SourceCoverage {
                kind: SourceCoverageKind::Unsupported,
                source_is_pattern: false,
                path: component.to_string_lossy().to_string(),
                reason: "symbolic link or reparse point is not followed during wildcard expansion"
                    .to_string(),
            });
            return None;
        }
        Ok(None) => {}
        Err(error) => {
            push_wildcard_io_coverage(coverage, path, error);
            return None;
        }
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if is_reparse_or_symlink(&metadata) => {
            coverage.push(SourceCoverage {
                kind: SourceCoverageKind::Unsupported,
                source_is_pattern: false,
                path: path.to_string_lossy().to_string(),
                reason: "symbolic link or reparse point is not followed during wildcard expansion"
                    .to_string(),
            });
            None
        }
        Ok(metadata) => Some(metadata),
        Err(error) => {
            push_wildcard_io_coverage(coverage, path, error);
            None
        }
    }
}

fn push_wildcard_io_coverage(
    coverage: &mut Vec<SourceCoverage>,
    path: &Path,
    error: std::io::Error,
) {
    let path = path.to_string_lossy().to_string();
    let reason = error.to_string();
    coverage.push(match error.kind() {
        std::io::ErrorKind::PermissionDenied => SourceCoverage {
            kind: SourceCoverageKind::AccessDenied,
            path,
            reason,
            source_is_pattern: false,
        },
        std::io::ErrorKind::NotFound => SourceCoverage {
            kind: SourceCoverageKind::Missing,
            path,
            reason,
            source_is_pattern: false,
        },
        _ => SourceCoverage {
            kind: SourceCoverageKind::Unsupported,
            path,
            reason,
            source_is_pattern: false,
        },
    });
}
fn expand_path(
    path: &Path,
    requested_kind: EventLogSourceKind,
    depth: usize,
    inspected_work: &mut usize,
    source_indices: &mut HashMap<String, usize>,
    manifest: &mut EventLogSourceManifest,
) -> Result<(), String> {
    *inspected_work = inspected_work.saturating_add(1);
    if *inspected_work > MAX_SOURCE_MANIFEST_WORK {
        record_manifest_limit(manifest, path, "source expansion work limit reached");
        return Ok(());
    }
    if manifest.entries.len() >= MAX_SOURCE_MANIFEST_ENTRIES {
        record_manifest_limit(
            manifest,
            path,
            "source selection exceeds the file manifest limit",
        );
        return Ok(());
    }

    let path_string = path.to_string_lossy().to_string();
    let initial_kind = classify_source_kind_with_directory(&path_string, requested_kind, None);

    // GLOBALROOT VSS paths are device handles, not filesystem trees. Windows metadata APIs may
    // reject their synthetic ancestors, so do not walk those ancestors as a reparse check.
    if !matches!(initial_kind, EventLogSourceKind::Vss) {
        match first_reparse_component(path) {
            Ok(Some(component)) => {
                manifest.coverage.push(SourceCoverage {
                    kind: SourceCoverageKind::Unsupported,
                    source_is_pattern: false,
                    path: path_string.clone(),
                    reason: format!(
                        "symbolic link or reparse-point ancestor is not followed: {}",
                        component.to_string_lossy()
                    ),
                });
                return Ok(());
            }
            Ok(None) => {}
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                manifest.coverage.push(SourceCoverage {
                    kind: SourceCoverageKind::AccessDenied,
                    source_is_pattern: false,
                    path: path_string.clone(),
                    reason: "source ancestor metadata access was denied".to_string(),
                });
                return Ok(());
            }
            Err(error) => {
                return Err(format!(
                    "cannot inspect source ancestors {path_string}: {error}"
                ));
            }
        }
    }

    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if let Some(gap) = gated_source(&path_string, initial_kind, None) {
                manifest.coverage.push(gap);
                return Ok(());
            }
            manifest.coverage.push(SourceCoverage {
                kind: SourceCoverageKind::Missing,
                source_is_pattern: false,
                path: path_string,
                reason: "source path does not exist".to_string(),
            });
            return Ok(());
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            if let Some(gap) = gated_source(&path_string, initial_kind, None) {
                manifest.coverage.push(gap);
                return Ok(());
            }
            manifest.coverage.push(SourceCoverage {
                kind: SourceCoverageKind::AccessDenied,
                source_is_pattern: false,
                path: path_string,
                reason: "source metadata access was denied".to_string(),
            });
            return Ok(());
        }
        Err(error) => {
            if let Some(gap) = gated_source(&path_string, initial_kind, None) {
                manifest.coverage.push(gap);
                return Ok(());
            }
            return Err(format!("cannot inspect source {path_string}: {error}"));
        }
    };

    let kind =
        classify_source_kind_with_directory(&path_string, requested_kind, Some(metadata.is_dir()));
    if matches!(requested_kind, EventLogSourceKind::Archive)
        && !matches!(kind, EventLogSourceKind::Vss)
        && is_evtx_candidate(path)
        && !is_archive_candidate(path)
        && !is_archived_event_log_filename(&path_string)
    {
        manifest.coverage.push(SourceCoverage {
            kind: SourceCoverageKind::Unsupported,
            source_is_pattern: false,
            path: path_string.clone(),
            reason: "archive sources must name an archive container, not an EVTX file".to_string(),
        });
        return Ok(());
    }
    // Archived and VSS paths are privileged source types even when wildcard expansion found the
    // concrete path only after the initial selection-kind check.
    if let Some(gap) = gated_source(&path_string, kind, Some(metadata.is_dir())) {
        manifest.coverage.push(gap);
        return Ok(());
    }

    if is_reparse_or_symlink(&metadata) {
        manifest.coverage.push(SourceCoverage {
            kind: SourceCoverageKind::Unsupported,
            source_is_pattern: false,
            path: path_string,
            reason: "symbolic links and reparse points are not followed during source expansion"
                .to_string(),
        });
        return Ok(());
    }

    if metadata.is_dir() {
        if depth >= MAX_SOURCE_MANIFEST_DEPTH {
            manifest.coverage.push(SourceCoverage {
                kind: SourceCoverageKind::LimitReached,
                source_is_pattern: false,
                path: path_string,
                reason: format!("folder nesting exceeds {MAX_SOURCE_MANIFEST_DEPTH} levels"),
            });
            return Ok(());
        }
        let listing = match crate::commands::file_ops::list_log_folder(path_string.clone()) {
            Ok(listing) => listing,
            Err(crate::error::AppError::AccessDenied { .. }) => {
                manifest.coverage.push(SourceCoverage {
                    kind: SourceCoverageKind::AccessDenied,
                    source_is_pattern: false,
                    path: path_string,
                    reason: "folder listing access was denied".to_string(),
                });
                return Ok(());
            }
            Err(crate::error::AppError::InvalidInput(reason))
            | Err(crate::error::AppError::PlatformUnsupported(reason)) => {
                manifest.coverage.push(SourceCoverage {
                    kind: SourceCoverageKind::Unsupported,
                    source_is_pattern: false,
                    path: path_string,
                    reason,
                });
                return Ok(());
            }
            Err(crate::error::AppError::Io(error)) => {
                let coverage = match error.kind() {
                    std::io::ErrorKind::NotFound => SourceCoverage {
                        kind: SourceCoverageKind::Missing,
                        source_is_pattern: false,
                        path: path_string,
                        reason: error.to_string(),
                    },
                    std::io::ErrorKind::PermissionDenied => SourceCoverage {
                        kind: SourceCoverageKind::AccessDenied,
                        source_is_pattern: false,
                        path: path_string,
                        reason: error.to_string(),
                    },
                    _ => SourceCoverage {
                        kind: SourceCoverageKind::Unsupported,
                        source_is_pattern: false,
                        path: path_string,
                        reason: error.to_string(),
                    },
                };
                manifest.coverage.push(coverage);
                return Ok(());
            }
            Err(error) => {
                manifest.coverage.push(SourceCoverage {
                    kind: SourceCoverageKind::Unsupported,
                    source_is_pattern: false,
                    path: path_string,
                    reason: error.to_string(),
                });
                return Ok(());
            }
        };
        if listing.entries.is_empty() && listing.child_errors.is_empty() {
            manifest.coverage.push(SourceCoverage {
                kind: SourceCoverageKind::Empty,
                source_is_pattern: false,
                path: path_string.clone(),
                reason: "folder contains no EVTX files".to_string(),
            });
        }
        for child_error in &listing.child_errors {
            let coverage = if child_error.reason.contains("limit")
                || child_error.reason.contains("truncated")
            {
                SourceCoverage {
                    kind: SourceCoverageKind::LimitReached,
                    source_is_pattern: false,
                    path: child_error.path.clone(),
                    reason: child_error.reason.clone(),
                }
            } else if child_error.reason.contains("unsupported")
                || child_error.reason.contains("symbolic link")
                || child_error.reason.contains("reparse point")
            {
                SourceCoverage {
                    kind: SourceCoverageKind::Unsupported,
                    source_is_pattern: false,
                    path: child_error.path.clone(),
                    reason: child_error.reason.clone(),
                }
            } else if child_error.reason.contains("denied")
                || child_error.reason.contains("Permission denied")
            {
                SourceCoverage {
                    kind: SourceCoverageKind::AccessDenied,
                    source_is_pattern: false,
                    path: child_error.path.clone(),
                    reason: child_error.reason.clone(),
                }
            } else {
                SourceCoverage {
                    kind: SourceCoverageKind::Missing,
                    source_is_pattern: false,
                    path: child_error.path.clone(),
                    reason: child_error.reason.clone(),
                }
            };
            manifest.coverage.push(coverage);
        }

        for entry in listing.entries {
            if manifest.entries.len() >= MAX_SOURCE_MANIFEST_ENTRIES {
                manifest.coverage.push(SourceCoverage {
                    kind: SourceCoverageKind::LimitReached,
                    source_is_pattern: false,
                    path: path_string.clone(),
                    reason: format!(
                        "source selection exceeds the {} file manifest limit",
                        MAX_SOURCE_MANIFEST_ENTRIES
                    ),
                });
                break;
            }
            let entry_path = Path::new(&entry.path);
            let entry_kind = if matches!(requested_kind, EventLogSourceKind::Vss) {
                EventLogSourceKind::Vss
            } else if !entry.is_dir && is_archive_candidate(entry_path) {
                EventLogSourceKind::Archive
            } else if entry.is_dir {
                EventLogSourceKind::Folder
            } else {
                EventLogSourceKind::File
            };
            expand_path(
                entry_path,
                entry_kind,
                depth + 1,
                inspected_work,
                source_indices,
                manifest,
            )?;
        }
        return Ok(());
    }

    if let Some(gap) = gated_source(&path_string, kind, Some(false)) {
        manifest.coverage.push(gap);
        return Ok(());
    }

    if !(is_evtx_candidate(path)
        || matches!(kind, EventLogSourceKind::Archive) && is_archive_candidate(path))
    {
        manifest.coverage.push(SourceCoverage {
            kind: SourceCoverageKind::Unsupported,
            source_is_pattern: false,
            path: path_string,
            reason: "source path is not an EVTX file or supported diagnostic ZIP".to_string(),
        });
        return Ok(());
    }

    let normalized_path = normalize_source_path(path);
    let source_id = source_identity(&normalized_path);
    if let Some(existing_index) = source_indices.get(&source_id).copied() {
        let existing = &mut manifest.entries[existing_index];
        if source_kind_priority(kind) > source_kind_priority(existing.kind) {
            existing.kind = kind;
        }
        return Ok(());
    }
    let entry_index = manifest.entries.len();
    manifest.entries.push(EventLogSource {
        source_id: source_id.clone(),
        path: normalized_path,
        kind,
    });
    source_indices.insert(source_id, entry_index);
    Ok(())
}

fn record_manifest_limit(manifest: &mut EventLogSourceManifest, path: &Path, reason: &str) {
    if manifest.coverage.iter().any(|coverage| {
        matches!(
            coverage,
            SourceCoverage {
                kind: SourceCoverageKind::LimitReached,
                ..
            }
        )
    }) {
        return;
    }
    manifest.coverage.push(SourceCoverage {
        kind: SourceCoverageKind::LimitReached,
        source_is_pattern: false,
        path: path.to_string_lossy().to_string(),
        reason: reason.to_string(),
    });
}

fn first_reparse_component(path: &Path) -> std::io::Result<Option<PathBuf>> {
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(metadata)
                if is_reparse_or_symlink(&metadata) && !is_platform_temp_alias(ancestor) =>
            {
                return Ok(Some(ancestor.to_path_buf()));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(None)
}

fn is_platform_temp_alias(path: &Path) -> bool {
    // macOS exposes /tmp and /var as OS-owned symlinks into /private. Other
    // Unix platforms must keep the no-follow guard enabled for those paths.
    #[cfg(target_os = "macos")]
    {
        path == Path::new("/var") || path == Path::new("/tmp")
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

fn is_reparse_or_symlink(metadata: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        if metadata.file_type().is_symlink() {
            return true;
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(target_os = "windows"))]
    false
}
#[cfg(test)]
fn classify_source_kind(path: &str, requested_kind: EventLogSourceKind) -> EventLogSourceKind {
    let is_directory = if is_archive_like_source(path, requested_kind) {
        fs::metadata(path).ok().map(|metadata| metadata.is_dir())
    } else {
        None
    };
    classify_source_kind_with_directory(path, requested_kind, is_directory)
}

fn classify_source_kind_with_directory(
    path: &str,
    requested_kind: EventLogSourceKind,
    is_directory: Option<bool>,
) -> EventLogSourceKind {
    if is_vss_path(path) {
        return EventLogSourceKind::Vss;
    }
    if is_archive_like_source(path, requested_kind) && is_directory != Some(true) {
        EventLogSourceKind::Archive
    } else {
        requested_kind
    }
}

fn is_archive_like_source(path: &str, requested_kind: EventLogSourceKind) -> bool {
    is_archived_event_log_filename(path)
        || (!matches!(
            requested_kind,
            EventLogSourceKind::Archive | EventLogSourceKind::Vss
        ) && is_archive_candidate(Path::new(path)))
}

fn source_kind_priority(kind: EventLogSourceKind) -> u8 {
    match kind {
        EventLogSourceKind::File => 1,
        EventLogSourceKind::Folder => 2,
        EventLogSourceKind::Wildcard => 3,
        EventLogSourceKind::Archive => 4,
        EventLogSourceKind::Vss => 5,
    }
}

fn is_archive_container_source(source: &EventLogSource, is_directory: bool) -> bool {
    matches!(source.kind, EventLogSourceKind::Archive)
        && !is_directory
        && !is_archived_event_log_filename(&source.path)
}

fn gated_source(
    path: &str,
    kind: EventLogSourceKind,
    is_directory: Option<bool>,
) -> Option<SourceCoverage> {
    let requires_windows = matches!(kind, EventLogSourceKind::Vss)
        || (matches!(kind, EventLogSourceKind::Archive)
            && is_archived_event_log_filename(path)
            && is_directory != Some(true));
    if !requires_windows {
        return None;
    }

    #[cfg(not(target_os = "windows"))]
    {
        let reason = if matches!(kind, EventLogSourceKind::Archive) {
            "archived event-log sources are only available on Windows"
        } else {
            "VSS event-log sources are only available on Windows"
        };
        Some(SourceCoverage {
            kind: SourceCoverageKind::Unsupported,
            source_is_pattern: false,
            path: path.to_string(),
            reason: reason.to_string(),
        })
    }

    #[cfg(target_os = "windows")]
    {
        if !crate::elevation::current_elevation_state().is_elevated {
            let reason = if matches!(kind, EventLogSourceKind::Archive) {
                "archived event-log sources require an elevated process"
            } else {
                "VSS event-log sources require an elevated process"
            };
            Some(SourceCoverage {
                kind: SourceCoverageKind::AccessDenied,
                source_is_pattern: false,
                path: path.to_string(),
                reason: reason.to_string(),
            })
        } else {
            None
        }
    }
}

fn is_vss_path(path: &str) -> bool {
    let normalized = path.replace('/', "\\").to_lowercase();
    let Some(rest) = normalized.strip_prefix("\\\\?\\globalroot\\device\\harddiskvolumeshadowcopy")
    else {
        return false;
    };
    let digits = rest
        .chars()
        .take_while(|character| character.is_ascii_digit())
        .count();
    digits > 0 && (rest[digits..].is_empty() || rest[digits..].starts_with('\\'))
}
fn is_evtx_candidate(path: &Path) -> bool {
    let lower = path
        .file_name()
        .map(|name| name.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    lower.ends_with(".evtx") || lower.contains(".evtx.") || lower.ends_with(".evtx~")
}
fn is_archived_event_log_filename(path: &str) -> bool {
    let Some(filename) = path.rsplit(['\\', '/']).next() else {
        return false;
    };
    let lower = filename.to_ascii_lowercase();
    lower.starts_with("archive-")
        && !lower.ends_with(".zip")
        && (lower.ends_with(".evtx") || lower.contains(".evtx.") || lower.ends_with(".evtx~"))
}

fn is_archive_candidate(path: &Path) -> bool {
    path.file_name()
        .map(|name| {
            name.to_string_lossy()
                .eq_ignore_ascii_case("MDMDiagReport.zip")
                || name
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .ends_with(".zip")
        })
        .unwrap_or(false)
}
fn normalize_source_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let windows_native = raw.starts_with("\\\\")
        || raw.starts_with("//")
        || (raw.len() >= 3
            && raw.as_bytes()[1] == b':'
            && (raw.as_bytes()[2] == b'\\' || raw.as_bytes()[2] == b'/'));
    if windows_native {
        return normalize_windows_path(&raw);
    }
    #[cfg(windows)]
    if raw.contains('\\') {
        let slash_normalized = raw.replace('\\', "/");
        return normalize_source_path(Path::new(&slash_normalized));
    }
    #[cfg(not(windows))]
    if raw.contains('\\')
        && raw
            .split('\\')
            .any(|component| component == "." || component == "..")
    {
        let slash_normalized = raw.replace('\\', "/");
        return normalize_source_path(Path::new(&slash_normalized));
    }
    let is_absolute = raw.starts_with('/');
    let mut components: Vec<&str> = Vec::new();
    for component in raw.split('/') {
        match component {
            "" | "." if components.is_empty() && !is_absolute => {}
            "" | "." => {}
            ".." if components.last().is_some_and(|last| *last != "..") => {
                components.pop();
            }
            ".." if !is_absolute => components.push(component),
            ".." => {}
            value => components.push(value),
        }
    }
    let normalized = components.join("/");
    if is_absolute {
        format!("/{normalized}")
    } else {
        normalized
    }
}

fn normalize_windows_path(raw: &str) -> String {
    let raw = raw.replace('/', "\\");
    let (prefix, rest) = if let Some(stripped) = raw.strip_prefix("\\\\?\\") {
        ("\\\\?\\".to_string(), stripped)
    } else if let Some(stripped) = raw.strip_prefix("\\\\") {
        ("\\\\".to_string(), stripped)
    } else if raw.len() >= 3 && raw.as_bytes()[1] == b':' {
        (raw[..3].to_string(), &raw[3..])
    } else {
        (String::new(), raw.as_str())
    };
    let minimum_components = if prefix == "\\\\" {
        2
    } else if prefix == "\\\\?\\"
        && (rest
            .split('\\')
            .next()
            .is_some_and(|component| component.eq_ignore_ascii_case("UNC"))
            || {
                let mut components = rest.split('\\');
                components
                    .next()
                    .is_some_and(|component| component.eq_ignore_ascii_case("GLOBALROOT"))
                    && components
                        .next()
                        .is_some_and(|component| component.eq_ignore_ascii_case("Device"))
                    && components.next().is_some_and(|component| {
                        component
                            .to_ascii_lowercase()
                            .starts_with("harddiskvolumeshadowcopy")
                    })
            })
    {
        3
    } else if prefix == "\\\\?\\" && rest.len() >= 2 && rest.as_bytes()[1] == b':' {
        1
    } else {
        0
    };
    let mut components: Vec<&str> = Vec::new();
    for component in rest.split('\\') {
        match component {
            "" | "." => {}
            ".." if components.len() > minimum_components => {
                components.pop();
            }
            ".." => {}
            value => components.push(value),
        }
    }
    if prefix == "\\\\?\\"
        && components
            .first()
            .is_some_and(|component| component.eq_ignore_ascii_case("UNC"))
    {
        return format!("\\\\{}", components[1..].join("\\"));
    }
    if prefix == "\\\\?\\"
        && components
            .first()
            .is_some_and(|component| component.len() == 2 && component.as_bytes()[1] == b':')
    {
        return components.join("\\");
    }
    format!("{prefix}{}", components.join("\\"))
}
fn source_identity(path: &str) -> String {
    #[cfg(target_os = "windows")]
    {
        path.to_ascii_lowercase()
    }
    #[cfg(not(target_os = "windows"))]
    {
        path.to_string()
    }
}
fn validate_source_manifest(input: &EventLogSourceManifest) -> EventLogSourceManifest {
    let mut coverage: Vec<SourceCoverage> = input
        .coverage
        .iter()
        .take(MAX_SOURCE_MANIFEST_ENTRIES)
        .cloned()
        .collect();
    if input.coverage.len() > MAX_SOURCE_MANIFEST_ENTRIES {
        coverage.push(SourceCoverage {
            kind: SourceCoverageKind::LimitReached,
            source_is_pattern: false,
            path: "<manifest coverage>".to_string(),
            reason: "source manifest coverage exceeds the file manifest limit".to_string(),
        });
    }
    let mut validated = EventLogSourceManifest {
        entries: Vec::new(),
        coverage,
    };
    for (inspected, source) in input.entries.iter().enumerate() {
        if inspected >= MAX_SOURCE_MANIFEST_ENTRIES {
            record_manifest_limit(
                &mut validated,
                Path::new(&source.path),
                "source manifest entry inspection exceeds the file manifest limit",
            );
            break;
        }
        let path = Path::new(&source.path);
        if validated.entries.len() >= MAX_SOURCE_MANIFEST_ENTRIES {
            record_manifest_limit(
                &mut validated,
                path,
                "source manifest exceeds the file manifest limit",
            );
            break;
        }
        let source_metadata = if is_vss_path(&source.path) {
            None
        } else {
            fs::symlink_metadata(path).ok()
        };
        let is_directory = source_metadata.as_ref().map(|metadata| metadata.is_dir());
        let kind = classify_source_kind_with_directory(&source.path, source.kind, is_directory);
        if matches!(source.kind, EventLogSourceKind::Archive)
            && !matches!(kind, EventLogSourceKind::Vss)
            && is_evtx_candidate(path)
            && !is_archive_candidate(path)
            && !is_archived_event_log_filename(&source.path)
        {
            validated.coverage.push(SourceCoverage {
                kind: SourceCoverageKind::Unsupported,
                source_is_pattern: false,
                path: source.path.clone(),
                reason: "archive sources must name an archive container, not an EVTX file"
                    .to_string(),
            });
            continue;
        }
        if let Some(gap) = gated_source(&source.path, kind, is_directory) {
            validated.coverage.push(gap);
            continue;
        }
        if !matches!(kind, EventLogSourceKind::Vss) {
            match first_reparse_component(path) {
                Ok(Some(component)) => {
                    validated.coverage.push(SourceCoverage {
                        kind: SourceCoverageKind::Unsupported,
                        source_is_pattern: false,
                        path: source.path.clone(),
                        reason: format!(
                            "symbolic link or reparse-point ancestor is not followed: {}",
                            component.to_string_lossy()
                        ),
                    });
                    continue;
                }
                Ok(None) => {}
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                    validated.coverage.push(SourceCoverage {
                        kind: SourceCoverageKind::AccessDenied,
                        source_is_pattern: false,
                        path: source.path.clone(),
                        reason: "source ancestor metadata access was denied".to_string(),
                    });
                    continue;
                }
                Err(_) => {
                    validated.coverage.push(SourceCoverage {
                        kind: SourceCoverageKind::Missing,
                        source_is_pattern: false,
                        path: source.path.clone(),
                        reason: "source ancestor metadata could not be read".to_string(),
                    });
                    continue;
                }
            }
        }
        if !(is_evtx_candidate(path)
            || matches!(kind, EventLogSourceKind::Archive) && is_archive_candidate(path))
        {
            validated.coverage.push(SourceCoverage {
                kind: SourceCoverageKind::Unsupported,
                source_is_pattern: false,
                path: source.path.clone(),
                reason: "manifest entry is not an EVTX filename or supported diagnostic ZIP"
                    .to_string(),
            });
            continue;
        }
        let normalized_path = normalize_source_path(path);
        let source_id = source_identity(&normalized_path);
        if validated
            .entries
            .iter()
            .any(|entry| entry.source_id == source_id)
        {
            continue;
        }
        validated.entries.push(EventLogSource {
            source_id,
            path: normalized_path,
            kind,
        });
    }
    if validated.coverage.len() > MAX_SOURCE_MANIFEST_ENTRIES {
        validated.coverage.truncate(MAX_SOURCE_MANIFEST_ENTRIES - 1);
        validated.coverage.push(SourceCoverage {
            kind: SourceCoverageKind::LimitReached,
            source_is_pattern: false,
            path: "<manifest coverage>".to_string(),
            reason: "source manifest diagnostics exceed the file manifest limit".to_string(),
        });
    }
    validated
}

fn coverage_gap_from_source_coverage(coverage: &SourceCoverage) -> EvtxCoverageGap {
    let kind = match coverage.kind {
        SourceCoverageKind::Unsupported => EvtxCoverageGapKind::Unsupported,
        SourceCoverageKind::AccessDenied => EvtxCoverageGapKind::AccessDenied,
        SourceCoverageKind::Missing => EvtxCoverageGapKind::Missing,
        SourceCoverageKind::Empty => EvtxCoverageGapKind::Empty,
        SourceCoverageKind::InvalidPattern => EvtxCoverageGapKind::InvalidPattern,
        SourceCoverageKind::LimitReached => EvtxCoverageGapKind::LimitReached,
    };
    let mut gap = EvtxCoverageGap::new(coverage.path.clone(), kind, coverage.reason.clone());
    gap.source_is_pattern = coverage.source_is_pattern;
    gap
}

fn coverage_gap_from_evtx_error(source: &str, error: &evtx::err::EvtxError) -> EvtxCoverageGap {
    match error {
        evtx::err::EvtxError::FailedToParseChunk { chunk_id, .. } => {
            let mut gap =
                EvtxCoverageGap::new(source, EvtxCoverageGapKind::Chunk, error.to_string());
            gap.chunk_id = Some(*chunk_id);
            gap
        }
        evtx::err::EvtxError::FailedToParseRecord { record_id, .. } => {
            let mut gap =
                EvtxCoverageGap::new(source, EvtxCoverageGapKind::Record, error.to_string());
            gap.set_event_record_id(*record_id);
            gap
        }
        _ => EvtxCoverageGap::new(source, EvtxCoverageGapKind::File, error.to_string()),
    }
}

fn coverage_gap_for_record_xml(
    source: &str,
    event_record_id: u64,
    reason: &str,
) -> EvtxCoverageGap {
    let mut gap = EvtxCoverageGap::new(
        source,
        EvtxCoverageGapKind::Xml,
        format!("event XML could not be parsed: {reason}"),
    );
    gap.set_event_record_id(event_record_id);
    gap
}

fn empty_coverage_gap(source: &str) -> EvtxCoverageGap {
    EvtxCoverageGap::new(
        source,
        EvtxCoverageGapKind::Empty,
        "source produced no readable records",
    )
}
fn source_record_budget_gap(source: &str) -> EvtxCoverageGap {
    EvtxCoverageGap::new(
        source,
        EvtxCoverageGapKind::Limit,
        format!(
            "source manifest record budget of {MAX_SOURCE_RECORDS} records was exhausted; \
             records from this source were omitted"
        ),
    )
}

fn aggregate_budget_gap_reason(total_source_records: usize, total_source_bytes: u64) -> String {
    match (
        total_source_records >= MAX_SOURCE_RECORDS,
        total_source_bytes >= MAX_SOURCE_BYTES,
    ) {
        (true, true) => format!(
            "source manifest aggregate record budget of {MAX_SOURCE_RECORDS} records and byte \
             budget of {MAX_SOURCE_BYTES} bytes were exhausted"
        ),
        (true, false) => format!(
            "source manifest aggregate record budget of {MAX_SOURCE_RECORDS} records was \
             exhausted"
        ),
        (false, true) => format!(
            "source manifest aggregate byte budget of {MAX_SOURCE_BYTES} bytes was exhausted"
        ),
        (false, false) => unreachable!("aggregate budget gap requires an exhausted budget"),
    }
}

fn skipped_source_coverage(
    sources: &[EventLogSource],
    reason: &str,
) -> (Vec<EvtxCoverageGap>, String) {
    let gaps = sources
        .iter()
        .map(|source| EvtxCoverageGap::new(&source.path, EvtxCoverageGapKind::Limit, reason))
        .collect();
    let summary = format!(
        "<source manifest>: {reason}. {} sources were not read",
        sources.len()
    );
    (gaps, summary)
}

fn format_coverage_gap(gap: &EvtxCoverageGap) -> String {
    let location = match (gap.chunk_id, gap.event_record_id) {
        (Some(chunk_id), _) => format!(" chunk {chunk_id}"),
        (_, Some(record_id)) => format!(" record {record_id}"),
        _ => String::new(),
    };
    format!("{}{}: {}", gap.source, location, gap.reason)
}

fn source_prefixed_message(source_path: &str, message: String) -> String {
    let already_prefixed = message.strip_prefix(source_path).is_some_and(|suffix| {
        suffix.is_empty() || matches!(suffix.chars().next(), Some(':' | ' '))
    });
    if already_prefixed {
        message
    } else {
        format!("{source_path}: {message}")
    }
}
fn bound_coverage_gaps(gaps: &mut Vec<EvtxCoverageGap>, source: &str) {
    let mut provider_reasons = BTreeSet::new();
    gaps.retain(|gap| {
        gap.kind != EvtxCoverageGapKind::Provider
            || provider_reasons.insert((gap.source.clone(), gap.reason.clone()))
    });
    if gaps.len() <= MAX_COVERAGE_GAPS_PER_FILE {
        return;
    }
    let omitted = gaps.len() - (MAX_COVERAGE_GAPS_PER_FILE - 1);
    gaps.truncate(MAX_COVERAGE_GAPS_PER_FILE - 1);
    gaps.push(EvtxCoverageGap::new(
        source,
        EvtxCoverageGapKind::Limit,
        format!("{omitted} additional recovery gaps were coalesced"),
    ));
}
fn bound_result_coverage(
    gaps: &mut Vec<EvtxCoverageGap>,
    messages: &mut Vec<String>,
    protected_budget_gaps: usize,
) {
    if gaps.len() > MAX_COVERAGE_GAPS_RESULT {
        // Exact budget gaps are bounded by the number of validated sources.
        // If they fill the result, retain the coalescing summary as an operator message.
        let retained = (MAX_COVERAGE_GAPS_RESULT - 1).max(protected_budget_gaps);
        let omitted = gaps.len() - retained;
        let omitted_sources: BTreeSet<&str> = gaps[retained..]
            .iter()
            .map(|gap| gap.source.as_str())
            .collect();
        let preview = omitted_sources
            .iter()
            .take(8)
            .copied()
            .collect::<Vec<_>>()
            .join(", ");
        let reason = format!(
            "{omitted} additional recovery gaps across {} sources were coalesced; affected sources include {preview}",
            omitted_sources.len()
        );
        gaps.truncate(retained);
        if retained < MAX_COVERAGE_GAPS_RESULT {
            gaps.push(EvtxCoverageGap::new(
                "<coverage>",
                EvtxCoverageGapKind::Limit,
                reason.clone(),
            ));
        }
        messages.truncate(MAX_COVERAGE_GAPS_RESULT - 1);
        messages.push(format!("<coverage>: {reason}"));
    } else if messages.len() > MAX_COVERAGE_GAPS_RESULT {
        let omitted = messages.len() - (MAX_COVERAGE_GAPS_RESULT - 1);
        messages.truncate(MAX_COVERAGE_GAPS_RESULT - 1);
        messages.push(format!(
            "<coverage>: {omitted} additional recovery messages were coalesced"
        ));
    }
}

/// Parse source selections after bounded expansion into a deterministic manifest.
pub fn parse_evtx_files(
    paths: &[String],
    maps: &RwLock<MapRegistry>,
    providers: &RwLock<ProviderStore>,
) -> Result<EvtxParseResult, String> {
    let manifest = build_source_manifest(paths)?;
    parse_evtx_manifest(&manifest, maps, providers)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvtxParseSummary {
    pub total_records: u64,
    pub parse_errors: u32,
    pub error_messages: Vec<String>,
}

pub fn parse_evtx_manifest(
    manifest: &EventLogSourceManifest,
    maps: &RwLock<MapRegistry>,
    providers: &RwLock<ProviderStore>,
) -> Result<EvtxParseResult, String> {
    let mut records = Vec::new();
    let mut result = parse_evtx_manifest_with_batches(manifest, maps, providers, |batch| {
        records.extend(batch);
        Ok(())
    })?;
    records.sort_by_key(|record| record.timestamp_epoch);
    for (index, record) in records.iter_mut().enumerate() {
        record.id = index as u64;
    }
    result.total_records = records.len() as u64;
    result.records = records;
    Ok(result)
}

pub fn parse_evtx_manifest_batches<F>(
    manifest: &EventLogSourceManifest,
    maps: &RwLock<MapRegistry>,
    providers: &RwLock<ProviderStore>,
    emit: F,
) -> Result<EvtxParseSummary, String>
where
    F: FnMut(Vec<EvtxRecord>) -> Result<(), String>,
{
    let result = parse_evtx_manifest_with_batches(manifest, maps, providers, emit)?;
    Ok(EvtxParseSummary {
        total_records: result.total_records,
        parse_errors: result.parse_errors,
        error_messages: result.error_messages,
    })
}

fn parse_evtx_manifest_with_batches<F>(
    manifest: &EventLogSourceManifest,
    maps: &RwLock<MapRegistry>,
    providers: &RwLock<ProviderStore>,
    mut emit: F,
) -> Result<EvtxParseResult, String>
where
    F: FnMut(Vec<EvtxRecord>) -> Result<(), String>,
{
    let manifest = validate_source_manifest(manifest);
    let mut channels = Vec::new();
    let mut parse_errors = manifest.coverage.len() as u32;
    let mut coverage_gaps: Vec<EvtxCoverageGap> = manifest
        .coverage
        .iter()
        .map(coverage_gap_from_source_coverage)
        .collect();
    let mut error_messages: Vec<String> = coverage_gaps.iter().map(format_coverage_gap).collect();
    let mut total_source_bytes = 0u64;
    let mut total_source_records = 0usize;
    let mut archive_members = Vec::new();
    let mut omitted_archive_members = 0usize;
    let mut cutoff_gaps = Vec::new();
    let mut cutoff_message = None;
    let mut record_budget_gap_index = None;

    for (source_index, source) in manifest.entries.iter().enumerate() {
        let path = Path::new(&source.path);
        let source_metadata = fs::metadata(path).ok();
        let source_bytes = source_metadata
            .as_ref()
            .map_or(0, |metadata| metadata.len());
        let is_directory = source_metadata
            .as_ref()
            .is_some_and(|metadata| metadata.is_dir());
        if total_source_bytes.saturating_add(source_bytes) > MAX_SOURCE_BYTES {
            parse_errors = parse_errors.saturating_add(1);
            let reason = format!(
                "source manifest aggregate byte budget of {MAX_SOURCE_BYTES} bytes cannot accommodate the next source"
            );
            let (gaps, message) =
                skipped_source_coverage(&manifest.entries[source_index..], &reason);
            cutoff_gaps = gaps;
            cutoff_message = Some(message);
            break;
        }
        total_source_bytes = total_source_bytes.saturating_add(source_bytes);
        if is_archive_container_source(source, is_directory) {
            let mut emit_error = None;
            let archive = super::archive::parse_archive_batches(
                path,
                maps,
                providers,
                MAX_SOURCE_RECORDS.saturating_sub(total_source_records),
                |member| match append_parsed_file(
                    &member.source_label,
                    member.parsed,
                    &mut channels,
                    &mut parse_errors,
                    &mut coverage_gaps,
                    &mut error_messages,
                    &mut total_source_records,
                    &mut record_budget_gap_index,
                    &mut emit,
                ) {
                    Ok(()) => true,
                    Err(error) => {
                        emit_error = Some(error);
                        false
                    }
                },
            );
            if let Some(error) = emit_error {
                return Err(error);
            }
            match archive {
                Ok(archive) => {
                    parse_errors = parse_errors.saturating_add(archive.parse_errors);
                    coverage_gaps.extend(archive.coverage);
                    let remaining_metadata =
                        MAX_ARCHIVE_MEMBER_METADATA.saturating_sub(archive_members.len());
                    if archive.metadata.len() > remaining_metadata {
                        omitted_archive_members = omitted_archive_members.saturating_add(
                            archive.metadata.len().saturating_sub(remaining_metadata),
                        );
                    }
                    archive_members.extend(archive.metadata.into_iter().take(remaining_metadata));
                    error_messages.extend(archive.messages);
                }
                Err(gap) => {
                    log::warn!(
                        "event=evtx_archive_parse_error file=\"{}\" error=\"{}\"",
                        source.path,
                        gap.reason
                    );
                    parse_errors = parse_errors.saturating_add(1);
                    error_messages.push(format_coverage_gap(&gap));
                    coverage_gaps.push(gap);
                }
            }
        } else {
            match parse_single_file(path, maps, providers) {
                Ok(file) => append_parsed_file(
                    &source.path,
                    file,
                    &mut channels,
                    &mut parse_errors,
                    &mut coverage_gaps,
                    &mut error_messages,
                    &mut total_source_records,
                    &mut record_budget_gap_index,
                    &mut emit,
                )?,
                Err(gap) => {
                    log::warn!(
                        "event=evtx_parse_error file=\"{}\" error=\"{}\"",
                        source.path,
                        gap.reason
                    );
                    parse_errors = parse_errors.saturating_add(1);
                    error_messages.push(format_coverage_gap(&gap));
                    coverage_gaps.push(gap);
                }
            }
        }
        if source_index + 1 < manifest.entries.len()
            && (total_source_records >= MAX_SOURCE_RECORDS
                || total_source_bytes >= MAX_SOURCE_BYTES)
        {
            parse_errors = parse_errors.saturating_add(1);
            let reason = aggregate_budget_gap_reason(total_source_records, total_source_bytes);
            let (gaps, message) =
                skipped_source_coverage(&manifest.entries[source_index + 1..], &reason);
            cutoff_gaps = gaps;
            cutoff_message = Some(message);
            break;
        }
    }
    if omitted_archive_members > 0 {
        if archive_members.len() >= MAX_ARCHIVE_MEMBER_METADATA {
            archive_members.truncate(MAX_ARCHIVE_MEMBER_METADATA - 1);
            omitted_archive_members = omitted_archive_members.saturating_add(1);
        }
        archive_members.push(EvtxArchiveMember {
            path: format!("<archive member metadata: {omitted_archive_members} omitted>"),
            kind: EvtxArchiveMemberKind::Binary,
            sha256: None,
            outcome: EvtxArchiveMemberOutcome::Limit,
        });
        let gap = EvtxCoverageGap::new(
            "<archive metadata>",
            EvtxCoverageGapKind::Limit,
            format!(
                "archive member metadata limit of {MAX_ARCHIVE_MEMBER_METADATA} rows omitted \
                 {omitted_archive_members} member outcomes"
            ),
        );
        parse_errors = parse_errors.saturating_add(1);
        error_messages.push(format_coverage_gap(&gap));
        coverage_gaps.push(gap);
    }
    if let Some(index) = record_budget_gap_index {
        cutoff_gaps.insert(0, coverage_gaps.remove(index));
    }
    if let Some(message) = cutoff_message {
        error_messages.insert(0, message);
    }
    let protected_budget_gaps = cutoff_gaps.len();
    cutoff_gaps.append(&mut coverage_gaps);
    let mut coverage_gaps = cutoff_gaps;
    bound_result_coverage(
        &mut coverage_gaps,
        &mut error_messages,
        protected_budget_gaps,
    );

    Ok(EvtxParseResult {
        total_records: total_source_records as u64,
        records: Vec::new(),
        channels,
        parse_errors,
        error_messages,
        coverage_gaps,
        coverage: manifest.coverage,
        archive_members,
    })
}

#[allow(clippy::too_many_arguments)]
fn append_parsed_file<F>(
    source_path: &str,
    file: ParsedFile,
    channels: &mut Vec<EvtxChannelInfo>,
    parse_errors: &mut u32,
    coverage_gaps: &mut Vec<EvtxCoverageGap>,
    error_messages: &mut Vec<String>,
    total_source_records: &mut usize,
    record_budget_gap_index: &mut Option<usize>,
    emit: &mut F,
) -> Result<(), String>
where
    F: FnMut(Vec<EvtxRecord>) -> Result<(), String> + ?Sized,
{
    let mut records = file.records;
    for record in &mut records {
        record.source_label = source_path.to_string();
    }
    let remaining = MAX_SOURCE_RECORDS.saturating_sub(*total_source_records);
    if records.len() > remaining {
        records.truncate(remaining);
        *parse_errors = (*parse_errors).saturating_add(1);
        let gap = source_record_budget_gap(source_path);
        error_messages.push(format_coverage_gap(&gap));
        if record_budget_gap_index.is_none() {
            *record_budget_gap_index = Some(coverage_gaps.len());
            coverage_gaps.push(gap);
        }
    } else if records.len() == remaining && record_budget_gap_index.is_none() {
        // Archive readers may truncate the limiting member before it reaches the manifest.
        *record_budget_gap_index = file
            .record_budget_gap_index
            .map(|index| coverage_gaps.len() + index);
    }
    *total_source_records = (*total_source_records).saturating_add(records.len());
    *parse_errors = (*parse_errors).saturating_add(file.parse_errors);
    coverage_gaps.extend(file.coverage_gaps.iter().cloned().map(|mut gap| {
        gap.source = source_path.to_string();
        gap
    }));
    let legacy_message_start = error_messages.len();
    error_messages.extend(
        file.messages
            .into_iter()
            .map(|message| source_prefixed_message(source_path, message)),
    );
    let legacy_message_end = error_messages.len();
    let mut matched_legacy_messages = vec![false; legacy_message_end - legacy_message_start];
    let mut legacy_message_indices = HashMap::<String, Vec<usize>>::new();
    for (index, message) in error_messages[legacy_message_start..legacy_message_end]
        .iter()
        .enumerate()
    {
        legacy_message_indices
            .entry(message.clone())
            .or_default()
            .push(index);
    }
    for gap in &file.coverage_gaps {
        let message = format_coverage_gap(gap);
        let matched = legacy_message_indices
            .get_mut(&message)
            .and_then(|indices| {
                while let Some(index) = indices.pop() {
                    if !matched_legacy_messages[index] {
                        matched_legacy_messages[index] = true;
                        return Some(index);
                    }
                }
                None
            });
        if matched.is_none() {
            error_messages.push(message);
        }
    }

    let mut channel_counts = std::collections::HashMap::<String, u64>::new();
    for record in &records {
        *channel_counts.entry(record.channel.clone()).or_insert(0) += 1;
    }
    if channel_counts.is_empty() {
        channels.push(EvtxChannelInfo {
            name: source_path.to_string(),
            event_count: 0,
            source_type: ChannelSourceType::File {
                path: source_path.to_string(),
            },
            // The file was read, so the channel was recording when these events were written.
            enabled_state: ChannelEnabledState::Enabled,
        });
    } else {
        channels.extend(
            channel_counts
                .into_iter()
                .map(|(name, event_count)| EvtxChannelInfo {
                    name,
                    event_count,
                    source_type: ChannelSourceType::File {
                        path: source_path.to_string(),
                    },
                    enabled_state: ChannelEnabledState::Enabled,
                }),
        );
    }
    if !records.is_empty() {
        emit(records)?;
    }
    Ok(())
}

/// What one file yielded, including why anything was missing from it.
#[derive(Debug)]
pub(crate) struct ParsedFile {
    pub(crate) records: Vec<EvtxRecord>,
    /// Records that could not be read.
    pub(crate) parse_errors: u32,
    /// Operator-facing explanations, already summarised.
    pub(crate) messages: Vec<String>,
    pub(crate) coverage_gaps: Vec<EvtxCoverageGap>,
    pub(crate) record_budget_gap_index: Option<usize>,
}
fn append_chunk_gaps(
    gaps: &mut Vec<EvtxCoverageGap>,
    source: &str,
    chunk_gaps: impl IntoIterator<Item = (usize, &'static str)>,
) {
    let mut omitted = 0usize;
    for (chunk_id, reason) in chunk_gaps {
        if gaps.len() < MAX_COVERAGE_GAPS_PER_FILE.saturating_sub(1) {
            let mut gap = EvtxCoverageGap::new(
                source,
                EvtxCoverageGapKind::Chunk,
                format!("chunk {chunk_id} {reason}"),
            );
            gap.chunk_id = Some(chunk_id as u64);
            gaps.push(gap);
        } else {
            omitted = omitted.saturating_add(1);
        }
    }
    if omitted > 0 {
        gaps.push(EvtxCoverageGap::new(
            source,
            EvtxCoverageGapKind::Limit,
            format!("{omitted} additional chunk coverage gaps were coalesced"),
        ));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkIoOperation {
    Read,
    Seek,
}

#[derive(Debug)]
struct ChunkIoFailure {
    operation: ChunkIoOperation,
    chunk_id: Option<usize>,
    detail: String,
}

#[derive(Debug, Default)]
struct ChunkObservation {
    prefix_len: usize,
    nonzero: bool,
}

/// Coverage observed while the EVTX parser reads its source.
///
/// The parser already reads each complete 64 KiB chunk in full. Inspecting those returned bytes
/// here retains dirty-file coverage without opening and scanning the source a second time. A chunk
/// is non-empty when any observed byte is nonzero, including bytes after its 512-byte header.
/// evtx 0.16 first inspects the chunk headers to locate the oldest record. A header probe
/// alone cannot establish whether the rest of a chunk is empty.
#[derive(Debug, Default)]
struct ChunkReadCoverage {
    stream_length: Option<u64>,
    chunks: BTreeMap<usize, ChunkObservation>,
    failures: Vec<ChunkIoFailure>,
}

impl ChunkReadCoverage {
    fn chunk_id_at(position: u64) -> Option<usize> {
        let payload_position = position.checked_sub(EVTX_FILE_HEADER_BYTES as u64)?;
        usize::try_from(payload_position / EVTX_CHUNK_BYTES as u64).ok()
    }

    fn observe(&mut self, position: u64, bytes: &[u8]) {
        let mut absolute = position;
        let mut offset = 0usize;
        if absolute < EVTX_FILE_HEADER_BYTES as u64 {
            let header_bytes =
                usize::try_from((EVTX_FILE_HEADER_BYTES as u64 - absolute).min(bytes.len() as u64))
                    .unwrap_or(bytes.len());
            absolute = absolute.saturating_add(header_bytes as u64);
            offset = header_bytes;
        }

        while offset < bytes.len() {
            let Some(chunk_id) = Self::chunk_id_at(absolute) else {
                break;
            };
            let within_chunk = usize::try_from(
                (absolute - EVTX_FILE_HEADER_BYTES as u64) % EVTX_CHUNK_BYTES as u64,
            )
            .unwrap_or(0);
            let available = EVTX_CHUNK_BYTES - within_chunk;
            let take = available.min(bytes.len() - offset);
            let observed = &bytes[offset..offset + take];
            let chunk = self.chunks.entry(chunk_id).or_default();
            // The header probe and sequential body read overlap. Count their shared prefix once.
            if within_chunk <= chunk.prefix_len {
                chunk.prefix_len = chunk.prefix_len.max(within_chunk + take);
            }
            chunk.nonzero |= observed.iter().any(|byte| *byte != 0);
            offset += take;
            absolute = absolute.saturating_add(take as u64);
        }
    }

    fn record_failure(
        &mut self,
        operation: ChunkIoOperation,
        chunk_id: Option<usize>,
        detail: String,
    ) {
        if self
            .failures
            .iter()
            .any(|failure| failure.operation == operation && failure.chunk_id == chunk_id)
        {
            return;
        }
        self.failures.push(ChunkIoFailure {
            operation,
            chunk_id,
            detail,
        });
    }

    fn gaps(&self, source: &str) -> Vec<EvtxCoverageGap> {
        let Some(length) = self.stream_length else {
            return vec![EvtxCoverageGap::new(
                source,
                EvtxCoverageGapKind::File,
                "the EVTX parser did not expose the source length while reading it",
            )];
        };
        let payload = length.saturating_sub(EVTX_FILE_HEADER_BYTES as u64);
        let complete_chunks =
            usize::try_from(payload / EVTX_CHUNK_BYTES as u64).unwrap_or(usize::MAX);
        let partial_bytes = payload % EVTX_CHUNK_BYTES as u64;
        let mut gaps = Vec::new();

        if partial_bytes > 0 {
            let mut gap = EvtxCoverageGap::new(
                source,
                EvtxCoverageGapKind::Chunk,
                format!(
                    "chunk {complete_chunks} is truncated at the end of the source \
                     ({partial_bytes} of {EVTX_CHUNK_BYTES} bytes present)"
                ),
            );
            gap.chunk_id = Some(complete_chunks as u64);
            gaps.push(gap);
        }

        let failed_chunks: BTreeSet<usize> = self
            .failures
            .iter()
            .filter_map(|failure| failure.chunk_id)
            .filter(|chunk_id| *chunk_id < complete_chunks)
            .collect();
        let last_non_empty = self
            .chunks
            .range(..complete_chunks)
            .rev()
            .find_map(|(&id, chunk)| {
                (chunk.prefix_len == EVTX_CHUNK_BYTES && chunk.nonzero).then_some(id)
            });
        let chunk_gaps =
            self.chunks
                .range(..complete_chunks)
                .filter_map(|(&id, chunk)| {
                    if failed_chunks.contains(&id) {
                        return None;
                    }
                    if chunk.prefix_len < EVTX_CHUNK_BYTES {
                        return Some((
                            id,
                            "was incompletely read despite the reported source length",
                        ));
                    }
                    (!chunk.nonzero && last_non_empty.is_some_and(|last| id < last)).then_some((
                id, "is missing or zero-filled; readable records after this region were retained",
            ))
                });
        append_chunk_gaps(&mut gaps, source, chunk_gaps);

        for failure in &self.failures {
            if failure
                .chunk_id
                .is_some_and(|chunk_id| chunk_id >= complete_chunks)
            {
                continue;
            }
            let operation = match failure.operation {
                ChunkIoOperation::Read => "inspect",
                ChunkIoOperation::Seek => "seek to",
            };
            let location = failure.chunk_id.map_or_else(
                || "chunks".to_string(),
                |chunk_id| format!("chunk {chunk_id}"),
            );
            let mut gap = EvtxCoverageGap::new(
                source,
                EvtxCoverageGapKind::File,
                format!("failed to {operation} EVTX {location}: {}", failure.detail),
            );
            gap.chunk_id = failure.chunk_id.map(|chunk_id| chunk_id as u64);
            gaps.push(gap);
        }
        gaps
    }
}

struct ObservedEvtxReader<R> {
    inner: R,
    position: u64,
    coverage: Arc<Mutex<ChunkReadCoverage>>,
}

impl<R> ObservedEvtxReader<R> {
    fn new(inner: R) -> (Self, Arc<Mutex<ChunkReadCoverage>>) {
        let coverage = Arc::new(Mutex::new(ChunkReadCoverage::default()));
        (
            Self {
                inner,
                position: 0,
                coverage: Arc::clone(&coverage),
            },
            coverage,
        )
    }

    fn coverage(&self) -> std::sync::MutexGuard<'_, ChunkReadCoverage> {
        self.coverage
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl<R: Read> Read for ObservedEvtxReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.inner.read(buffer) {
            Ok(read) => {
                let position = self.position;
                self.coverage().observe(position, &buffer[..read]);
                self.position = self.position.saturating_add(read as u64);
                Ok(read)
            }
            Err(error) => {
                let chunk_id = ChunkReadCoverage::chunk_id_at(self.position);
                self.coverage()
                    .record_failure(ChunkIoOperation::Read, chunk_id, error.to_string());
                Err(error)
            }
        }
    }
}

impl<R: Seek> Seek for ObservedEvtxReader<R> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        match self.inner.seek(position) {
            Ok(offset) => {
                if position == SeekFrom::End(0) {
                    self.coverage().stream_length = Some(offset);
                }
                self.position = offset;
                Ok(offset)
            }
            Err(error) => {
                let chunk_id = match position {
                    SeekFrom::Start(offset) => ChunkReadCoverage::chunk_id_at(offset),
                    SeekFrom::End(_) | SeekFrom::Current(_) => None,
                };
                self.coverage()
                    .record_failure(ChunkIoOperation::Seek, chunk_id, error.to_string());
                Err(error)
            }
        }
    }
}

fn attach_recovery_gaps(parsed: &mut ParsedFile, gaps: impl IntoIterator<Item = EvtxCoverageGap>) {
    let gaps: Vec<_> = gaps.into_iter().collect();
    if gaps.is_empty() {
        return;
    }
    let source = gaps
        .first()
        .map(|gap| gap.source.clone())
        .or_else(|| parsed.coverage_gaps.first().map(|gap| gap.source.clone()));
    for gap in gaps {
        if gap.kind == EvtxCoverageGapKind::File {
            if let Some(chunk_id) = gap.chunk_id {
                parsed.coverage_gaps.retain(|existing| {
                    !(existing.source == gap.source
                        && existing.kind == EvtxCoverageGapKind::Chunk
                        && existing.chunk_id == Some(chunk_id))
                });
            }
        }
        if parsed.coverage_gaps.iter().any(|existing| existing == &gap) {
            continue;
        }
        let message = format_coverage_gap(&gap);
        if !parsed.messages.iter().any(|existing| existing == &message) {
            parsed.messages.push(message);
        }
        parsed.coverage_gaps.push(gap);
    }
    let before_bound = parsed.coverage_gaps.len();
    if let Some(source) = source {
        bound_coverage_gaps(&mut parsed.coverage_gaps, &source);
    }
    if parsed.coverage_gaps.len() < before_bound {
        if let Some(limit) = parsed
            .coverage_gaps
            .last()
            .filter(|gap| gap.kind == EvtxCoverageGapKind::Limit)
        {
            let message = format_coverage_gap(limit);
            if !parsed.messages.iter().any(|existing| existing == &message) {
                parsed.messages.push(message);
            }
        }
    }
}

/// Parse a single .evtx file.
///
/// Anything missing from the result is explained rather than merely counted. A damaged file, a
/// record whose XML will not parse, and a file so large it was truncated are all cases where the
/// view is incomplete, and a view that is silently incomplete is worse than one that is empty:
/// the absent events look like evidence that the thing being investigated did not happen.
fn parse_single_file(
    path: &Path,
    maps: &RwLock<MapRegistry>,
    providers: &RwLock<ProviderStore>,
) -> Result<ParsedFile, EvtxCoverageGap> {
    let source_path = path.to_string_lossy().into_owned();
    let file = fs::File::open(path).map_err(|error| {
        EvtxCoverageGap::new(
            source_path.clone(),
            EvtxCoverageGapKind::File,
            format!("failed to open EVTX file: {error}"),
        )
    })?;
    parse_evtx_reader(
        file,
        &source_path,
        &source_label_for_path(path),
        "failed to open EVTX file",
        maps,
        providers,
    )
}

pub(crate) fn parse_evtx_buffer(
    bytes: Vec<u8>,
    source_label: &str,
    maps: &RwLock<MapRegistry>,
    providers: &RwLock<ProviderStore>,
) -> Result<ParsedFile, EvtxCoverageGap> {
    parse_evtx_reader(
        std::io::Cursor::new(bytes),
        source_label,
        source_label,
        "failed to parse EVTX member",
        maps,
        providers,
    )
}

fn parse_evtx_reader<R: Read + Seek>(
    reader: R,
    source_path: &str,
    source_label: &str,
    parser_error_context: &str,
    maps: &RwLock<MapRegistry>,
    providers: &RwLock<ProviderStore>,
) -> Result<ParsedFile, EvtxCoverageGap> {
    let (reader, coverage) = ObservedEvtxReader::new(reader);
    let parser = EvtxParser::from_read_seek(reader).map_err(|error| {
        EvtxCoverageGap::new(
            source_path,
            EvtxCoverageGapKind::File,
            format!("{parser_error_context}: {error}"),
        )
    })?;
    let mut parsed = parse_evtx_parser(parser, source_path, source_label, maps, providers)?;
    let gaps = coverage
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .gaps(source_path);
    attach_recovery_gaps(&mut parsed, gaps);
    Ok(parsed)
}

fn parse_evtx_parser<T>(
    mut parser: EvtxParser<T>,
    source_path: &str,
    source_label: &str,
    maps: &RwLock<MapRegistry>,
    providers: &RwLock<ProviderStore>,
) -> Result<ParsedFile, EvtxCoverageGap>
where
    T: std::io::Read + std::io::Seek,
{
    let source_path = source_path.to_string();
    let source_label = source_label.to_string();

    let mut records = Vec::new();
    let mut parse_errors = 0u32;
    let mut messages = Vec::new();
    let mut coverage_gaps = Vec::new();
    let mut provider_gap_reasons = BTreeSet::new();
    let mut truncated = false;

    // Locked once for the whole file rather than per record. A hundred thousand lock round trips
    // would cost more than the parsing does.
    let maps = maps.read().map_err(|_| {
        EvtxCoverageGap::new(
            source_path.clone(),
            EvtxCoverageGapKind::File,
            "map registry lock was poisoned",
        )
    })?;
    // A read guard: looking a provider up caches internally, so it needs no exclusive access.
    // Taking the write lock here blocked every other reader for the length of the file.
    let providers = providers.read().map_err(|_| {
        EvtxCoverageGap::new(
            source_path.clone(),
            EvtxCoverageGapKind::File,
            "provider store lock was poisoned",
        )
    })?;
    // XML rather than JSON. The JSON projection cannot be re-parsed into an event tree, which is
    // what the map engine, the System block, and the XML export all consume; reading XML here is
    // what makes those work on an opened file at all.
    for record_result in parser.records() {
        if records.len() >= MAX_ENTRIES_PER_FILE {
            log::warn!(
                "event=evtx_entry_cap_reached file=\"{}\" cap={}",
                source_path,
                MAX_ENTRIES_PER_FILE
            );
            truncated = true;
            break;
        }

        let record = match record_result {
            Ok(r) => r,
            Err(error) => {
                log::warn!(
                    "event=evtx_record_skip file=\"{}\" error=\"{}\"",
                    source_path,
                    error
                );
                parse_errors += 1;
                coverage_gaps.push(coverage_gap_from_evtx_error(&source_path, &error));
                // `evtx` 0.12.2 yields a failed chunk/record as one iterator item and then keeps
                // walking. Do not turn this `Err` into an early return: later readable records are
                // part of the recoverable evidence.
                continue;
            }
        };

        let raw_xml = record.data;
        let event_record_id = record.event_record_id;

        let parsed = match super::event_node::parse_event_xml(&raw_xml) {
            Ok(root) => root,
            Err(error) => {
                log::warn!(
                    "event=evtx_record_unparsable file=\"{}\" error=\"{}\"",
                    source_path,
                    error
                );
                parse_errors += 1;
                coverage_gaps.push(coverage_gap_for_record_xml(
                    &source_path,
                    event_record_id,
                    &error.to_string(),
                ));
                continue;
            }
        };

        let system = super::event_node::extract_system_fields(&parsed);
        let provider = system.provider.clone().unwrap_or_else(|| "Unknown".into());
        let channel = system.channel.clone().unwrap_or_else(|| "Unknown".into());
        let event_id = system.event_id.unwrap_or(0);
        let evtx_level = EvtxLevel::from_level_value(system.level.unwrap_or(0));
        let computer = system.computer.clone().unwrap_or_else(|| "Unknown".into());
        let timestamp_str = system.time_created.clone().unwrap_or_default();
        let timestamp_epoch = parse_timestamp_to_epoch_ms(&timestamp_str);

        let EventFields {
            mut fields,
            insertions,
        } = extract_event_data(&parsed);

        // Same treatment as the live path: a trace-backed event carries its message as hex, and
        // without decoding it the row is a wall of digits.
        let payload = cmtraceopen_parser::event_payload::decode_payload_in(&parsed)
            .map(|decoded| sanitize_control_chars(&decoded.text));
        if let Some(text) = &payload {
            // Appended after every real field, so it cannot disturb the positional insertions.
            fields.push(EvtxField {
                name: "EventPayload".to_string(),
                value: text.clone(),
            });
        }
        let identity = super::event_node::extract_event_identity(&fields);

        // A provider database, when one is loaded, turns raw field values into the sentence the
        // provider intended. Without it the file path can only summarise EventData, which is what
        // every other cross-platform reader shows and why they are hard to read.
        let (message, provider_gap) = resolve_event_message(
            describe_event(
                &providers,
                &provider,
                &channel,
                event_id,
                system.version,
                &insertions,
            ),
            &source_path,
            event_record_id,
            &provider,
            event_id,
            payload.as_deref(),
            &fields,
        );
        if let Some(gap) = provider_gap {
            if provider_gap_reasons.insert(gap.reason.clone()) {
                messages.push(format_coverage_gap(&gap));
                coverage_gaps.push(gap);
            }
        }

        let mapped = super::maps::apply_registered(&maps, &channel, &provider, event_id, &parsed);
        records.push(EvtxRecord {
            id: 0, // Will be reassigned after sorting
            event_record_id,
            event_record_id_text: system.event_record_id.map(|value| value.to_string()),
            timestamp: timestamp_str,
            timestamp_epoch,
            provider,
            channel,
            event_id,
            level: evtx_level,
            computer,
            message,
            event_data: fields,
            raw_xml,
            source_label: source_label.clone(),
            origin_kind: super::models::EvtxOriginKind::Event,
            task: system.task,
            opcode: system.opcode,
            process_id: system.process_id,
            thread_id: system.thread_id,
            user_sid: system.user_sid,
            keywords: system.keywords,
            activity_id: system.activity_id.clone().or(identity.activity_id),
            related_activity_id: system
                .related_activity_id
                .clone()
                .or(identity.related_activity_id),
            session_id: identity.session_id,
            device_id: identity.device_id,
            user_id: identity.user_id,
            process_start_time: identity.process_start_time,
            mapped,
        });
    }

    if truncated {
        // Previously only logged. An operator saw exactly the cap as the event count with nothing
        // saying the file held more, which reads as a complete picture of a file that was cut off.
        let mut gap = EvtxCoverageGap::new(
            source_path.clone(),
            EvtxCoverageGapKind::Limit,
            format!("reader stopped at {MAX_ENTRIES_PER_FILE} events; the source may contain more"),
        );
        if let Some(event_record_id) = records.last().map(|record| record.event_record_id) {
            gap.set_event_record_id(event_record_id);
        }
        coverage_gaps.push(gap);
        messages.push(format!(
            "{}: stopped at {} events, the most this reader loads from one file. The file holds more.",
            source_label, MAX_ENTRIES_PER_FILE
        ));
    }
    if parse_errors > 0 {
        messages.push(format!(
            "{source_label}: {parse_errors} of {} records could not be read and are missing from the view.",
            parse_errors as usize + records.len()
        ));
    } else if records.is_empty() {
        coverage_gaps.push(empty_coverage_gap(&source_path));
    }
    bound_coverage_gaps(&mut coverage_gaps, &source_path);

    Ok(ParsedFile {
        records,
        parse_errors,
        messages,
        coverage_gaps,
        record_budget_gap_index: None,
    })
}

/// Outcome of attempting to render a provider description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DescriptionOutcome {
    Rendered(String),
    MissingInsertions(Vec<u32>),
    ChannelMetadataUnavailable { channel: String },
}

fn resolve_event_message(
    described: Result<Option<DescriptionOutcome>, String>,
    source_path: &str,
    event_record_id: u64,
    provider: &str,
    event_id: u32,
    payload: Option<&str>,
    fields: &[EvtxField],
) -> (String, Option<EvtxCoverageGap>) {
    let raw_message = || {
        payload
            .map(str::to_string)
            .unwrap_or_else(|| super::rendered::build_event_data_summary(fields))
    };
    let coverage_gap = |reason| {
        let mut gap = EvtxCoverageGap::new(source_path, EvtxCoverageGapKind::Provider, reason);
        gap.set_event_record_id(event_record_id);
        gap
    };

    match described {
        Ok(Some(DescriptionOutcome::Rendered(message))) => (message, None),
        Ok(Some(DescriptionOutcome::MissingInsertions(missing))) => (
            raw_message(),
            Some(coverage_gap(format!(
                "provider description for {provider} event {event_id} is missing insertion(s): {}",
                missing
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ))),
        ),
        Ok(Some(DescriptionOutcome::ChannelMetadataUnavailable { channel })) => (
            raw_message(),
            Some(coverage_gap(format!(
                "provider channel metadata is unavailable for {provider} event {event_id} on \
                 {channel}; the raw event data is shown instead"
            ))),
        ),
        Ok(None) => (raw_message(), None),
        Err(error) => (
            raw_message(),
            Some(coverage_gap(format!(
                "provider metadata lookup failed for {provider} event {event_id}: {error}"
            ))),
        ),
    }
}

/// Renders the provider's own description for this event, when metadata for it is loaded.
///
/// Returns `Ok(None)` when no database is loaded, the provider is absent from it, or the provider
/// does not define this event on the captured channel. Provider payload failures are returned as
/// errors and unavailable captured channel metadata is returned as a structured outcome, so the
/// caller can attach a coverage gap instead of presenting either as a normal metadata miss.
pub(crate) fn describe_event(
    store: &ProviderStore,
    provider: &str,
    channel: &str,
    event_id: u32,
    version: Option<u32>,
    insertions: &[String],
) -> Result<Option<DescriptionOutcome>, String> {
    let metadata = match store.provider_for_event(provider, channel, event_id, version)? {
        ProviderEventLookup::Found(metadata) => metadata,
        ProviderEventLookup::Missing => return Ok(None),
        ProviderEventLookup::ChannelMetadataUnavailable => {
            return Ok(Some(DescriptionOutcome::ChannelMetadataUnavailable {
                channel: channel.to_string(),
            }));
        }
    };
    let Some(event) = metadata.event(event_id, version, Some(channel)) else {
        return Ok(None);
    };
    let Some(template) = event.description.as_deref() else {
        return Ok(None);
    };

    let rendered = cmtraceopen_parser::provider::render_description(template, insertions);
    if rendered.is_complete() {
        Ok(Some(DescriptionOutcome::Rendered(
            super::sanitize_control_chars(&rendered.text),
        )))
    } else {
        Ok(Some(DescriptionOutcome::MissingInsertions(
            rendered.missing_insertions,
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Error, Read, Seek, SeekFrom, Write};
    use std::sync::Arc;

    use super::*;

    struct CountingReader {
        inner: Cursor<Vec<u8>>,
        read_counts: Arc<Mutex<Vec<u8>>>,
    }

    impl Read for CountingReader {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let start = self.inner.position() as usize;
            let read = self.inner.read(buffer)?;
            if read == 0 {
                return Ok(0);
            }
            for count in &mut self.read_counts.lock().unwrap()[start..start + read] {
                *count += 1;
            }
            Ok(read)
        }
    }

    impl Seek for CountingReader {
        fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(position)
        }
    }

    struct FailOnceAtOffset {
        inner: Cursor<Vec<u8>>,
        fail_at: u64,
        failed: bool,
    }

    impl Read for FailOnceAtOffset {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if !self.failed && self.inner.position() == self.fail_at {
                self.failed = true;
                return Err(Error::other("injected chunk read failure"));
            }
            self.inner.read(buffer)
        }
    }

    impl Seek for FailOnceAtOffset {
        fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(position)
        }
    }

    fn minimal_evtx(chunks: impl IntoIterator<Item = Vec<u8>>, partial: &[u8]) -> Vec<u8> {
        let chunks: Vec<_> = chunks.into_iter().collect();
        let mut bytes = vec![0u8; EVTX_FILE_HEADER_BYTES];
        bytes[..8].copy_from_slice(b"ElfFile\0");
        bytes[32..36].copy_from_slice(&128u32.to_le_bytes());
        bytes[36..38].copy_from_slice(&1u16.to_le_bytes());
        bytes[38..40].copy_from_slice(&3u16.to_le_bytes());
        bytes[40..42].copy_from_slice(&(EVTX_FILE_HEADER_BYTES as u16).to_le_bytes());
        bytes[42..44].copy_from_slice(&(chunks.len() as u16).to_le_bytes());
        for chunk in chunks {
            assert_eq!(chunk.len(), EVTX_CHUNK_BYTES);
            bytes.extend_from_slice(&chunk);
        }
        bytes.extend_from_slice(partial);
        bytes
    }

    fn empty_evtx_chunk() -> Vec<u8> {
        let mut chunk = vec![0u8; EVTX_CHUNK_BYTES];
        chunk[..8].copy_from_slice(b"ElfChnk\0");
        chunk[40..44].copy_from_slice(&128u32.to_le_bytes());
        chunk[44..48].copy_from_slice(&512u32.to_le_bytes());
        chunk[48..52].copy_from_slice(&512u32.to_le_bytes());
        chunk
    }

    #[cfg(not(windows))]
    #[test]
    fn coverage_deduplication_preserves_case_sensitive_paths() {
        let mut coverage = vec![
            SourceCoverage {
                kind: SourceCoverageKind::Missing,
                source_is_pattern: false,
                path: "Logs/App.evtx".to_string(),
                reason: "missing".to_string(),
            },
            SourceCoverage {
                kind: SourceCoverageKind::Missing,
                source_is_pattern: false,
                path: "logs/App.evtx".to_string(),
                reason: "missing".to_string(),
            },
        ];
        deduplicate_coverage(&mut coverage);
        assert_eq!(coverage.len(), 2);
    }
    #[test]
    fn source_prefixed_message_does_not_duplicate_member_source() {
        let source = "bundle.zip::logs/app.log";

        assert_eq!(
            source_prefixed_message(source, format!("{source}: text member is empty")),
            "bundle.zip::logs/app.log: text member is empty"
        );
        assert_eq!(
            source_prefixed_message(source, "text member is empty".to_string()),
            "bundle.zip::logs/app.log: text member is empty"
        );
    }

    #[test]
    fn manifest_batch_parser_emits_archive_members_without_aggregating_their_records() {
        let temporary = tempfile::tempdir().expect("temp directory");
        let path = temporary.path().join("events.zip");
        let file = fs::File::create(&path).expect("create archive fixture");
        let mut archive = zip::ZipWriter::new(file);
        for (name, content) in [
            ("logs/first.log", b"first archive record" as &[u8]),
            ("logs/second.log", b"second archive record" as &[u8]),
        ] {
            archive
                .start_file(name, zip::write::SimpleFileOptions::default())
                .expect("create archive member");
            archive.write_all(content).expect("write archive member");
        }
        archive.finish().expect("finish archive fixture");
        let archive_path = path.to_string_lossy().into_owned();
        let maps = RwLock::new(MapRegistry::new());
        let providers = RwLock::new(ProviderStore::default());
        let mut batch_sizes = Vec::new();
        let mut messages = Vec::new();

        let summary = parse_evtx_manifest_batches(
            &EventLogSourceManifest {
                entries: vec![EventLogSource {
                    source_id: archive_path.clone(),
                    path: archive_path,
                    kind: EventLogSourceKind::Archive,
                }],
                coverage: Vec::new(),
            },
            &maps,
            &providers,
            |records| {
                batch_sizes.push(records.len());
                messages.extend(records.into_iter().map(|record| record.message));
                Ok(())
            },
        )
        .expect("archive batches parse");

        assert_eq!(batch_sizes, vec![1, 1]);
        assert_eq!(
            messages,
            vec!["first archive record", "second archive record"]
        );
        assert_eq!(summary.total_records, 2);
        assert_eq!(summary.parse_errors, 0);
    }

    #[test]
    fn manifest_batch_parser_stops_archive_after_consumer_failure() {
        let temporary = tempfile::tempdir().expect("temp directory");
        let path = temporary.path().join("events.zip");
        let file = fs::File::create(&path).expect("create archive fixture");
        let mut archive = zip::ZipWriter::new(file);
        for (name, content) in [
            ("logs/first.log", b"first archive record" as &[u8]),
            ("logs/second.log", b"second archive record" as &[u8]),
        ] {
            archive
                .start_file(name, zip::write::SimpleFileOptions::default())
                .expect("create archive member");
            archive.write_all(content).expect("write archive member");
        }
        archive.finish().expect("finish archive fixture");
        let archive_path = path.to_string_lossy().into_owned();
        let maps = RwLock::new(MapRegistry::new());
        let providers = RwLock::new(ProviderStore::default());
        let mut emitted_batches = 0usize;

        let error = parse_evtx_manifest_batches(
            &EventLogSourceManifest {
                entries: vec![EventLogSource {
                    source_id: archive_path.clone(),
                    path: archive_path,
                    kind: EventLogSourceKind::Archive,
                }],
                coverage: Vec::new(),
            },
            &maps,
            &providers,
            |_records| {
                emitted_batches += 1;
                Err("injected spool write failure".into())
            },
        )
        .expect_err("consumer failure must abort archive parsing");

        assert_eq!(error, "injected spool write failure");
        assert_eq!(emitted_batches, 1);
    }

    #[test]
    fn append_parsed_file_keeps_source_qualified_text_diagnostic_once() {
        let source = "bundle.zip::logs/app.log";
        let mut records = Vec::new();
        let mut channels = Vec::new();
        let mut parse_errors = 0;
        let mut coverage_gaps = Vec::new();
        let mut error_messages = Vec::new();
        let mut total_source_records = 0;
        let mut record_budget_gap_index = None;
        let mut emit = |batch| {
            records.extend(batch);
            Ok(())
        };

        append_parsed_file(
            source,
            ParsedFile {
                records: Vec::new(),
                parse_errors: 1,
                messages: vec![format!("{source}: text member is empty")],
                coverage_gaps: Vec::new(),
                record_budget_gap_index: None,
            },
            &mut channels,
            &mut parse_errors,
            &mut coverage_gaps,
            &mut error_messages,
            &mut total_source_records,
            &mut record_budget_gap_index,
            &mut emit,
        )
        .expect("batch emits");

        assert_eq!(
            error_messages,
            vec!["bundle.zip::logs/app.log: text member is empty"]
        );
    }
    #[test]
    fn append_parsed_file_deduplicates_only_matching_coverage_messages() {
        let source = "damaged.evtx";
        let mut first_gap =
            EvtxCoverageGap::new(source, EvtxCoverageGapKind::Chunk, "missing chunk");
        first_gap.chunk_id = Some(1);
        let mut second_gap =
            EvtxCoverageGap::new(source, EvtxCoverageGapKind::Chunk, "missing chunk");
        second_gap.chunk_id = Some(2);
        let mut records = Vec::new();
        let mut channels = Vec::new();
        let mut parse_errors = 0;
        let mut coverage_gaps = Vec::new();
        let mut error_messages = Vec::new();
        let mut total_source_records = 0;
        let mut record_budget_gap_index = None;
        let mut emit = |batch| {
            records.extend(batch);
            Ok(())
        };

        append_parsed_file(
            source,
            ParsedFile {
                records: Vec::new(),
                parse_errors: 2,
                messages: vec![format_coverage_gap(&first_gap)],
                coverage_gaps: vec![first_gap.clone(), second_gap.clone()],
                record_budget_gap_index: None,
            },
            &mut channels,
            &mut parse_errors,
            &mut coverage_gaps,
            &mut error_messages,
            &mut total_source_records,
            &mut record_budget_gap_index,
            &mut emit,
        )
        .expect("batch emits");

        assert_eq!(
            error_messages,
            vec![
                format_coverage_gap(&first_gap),
                format_coverage_gap(&second_gap)
            ]
        );
    }
    #[test]
    fn exact_budget_gaps_keep_every_source_when_the_result_is_full() {
        let sources: Vec<_> = (0..MAX_COVERAGE_GAPS_RESULT - 1)
            .map(|id| EventLogSource {
                source_id: id.to_string(),
                path: format!("source-{id}.evtx"),
                kind: EventLogSourceKind::File,
            })
            .collect();
        let (mut gaps, summary) = skipped_source_coverage(&sources, "record budget exhausted");
        let mut recovery = vec![EvtxCoverageGap::new(
            "recovery.evtx",
            EvtxCoverageGapKind::File,
            "unreadable",
        )];
        let mut messages = vec![summary.clone()];
        let mut limiting_gap = None;
        let member = "capture.zip::System.evtx";
        append_parsed_file(
            member,
            ParsedFile {
                records: vec![budget_test_record()],
                parse_errors: 0,
                messages: Vec::new(),
                coverage_gaps: vec![EvtxCoverageGap::new(
                    member,
                    EvtxCoverageGapKind::Limit,
                    "archive record budget omitted parsed records",
                )],
                record_budget_gap_index: Some(0),
            },
            &mut Vec::new(),
            &mut 0,
            &mut recovery,
            &mut messages,
            &mut (MAX_SOURCE_RECORDS - 1),
            &mut limiting_gap,
            &mut |_| Ok(()),
        )
        .expect("append the limiting archive member");
        gaps.insert(
            0,
            recovery.remove(limiting_gap.expect("protect the partial member")),
        );
        let protected = gaps.len();
        gaps.append(&mut recovery);

        bound_result_coverage(&mut gaps, &mut messages, protected);

        assert_eq!(gaps[0].source, member);
        assert!(gaps[1..]
            .iter()
            .map(|gap| &gap.source)
            .eq(sources.iter().map(|source| &source.path)));
        assert_eq!(messages[0], summary);
        assert!(messages
            .last()
            .unwrap()
            .contains("additional recovery gaps"));
    }

    #[test]
    fn append_record_budget_adds_one_structured_gap_and_keeps_legacy_messages() {
        let source = "first.evtx";
        let mut records = Vec::new();
        let mut channels = Vec::new();
        let mut parse_errors = 0;
        let mut coverage_gaps = Vec::new();
        let mut error_messages = Vec::new();
        let mut total_source_records = MAX_SOURCE_RECORDS - 1;
        let mut record_budget_gap_index = None;
        let mut emit = |batch| {
            records.extend(batch);
            Ok(())
        };

        append_parsed_file(
            source,
            ParsedFile {
                records: vec![budget_test_record(), budget_test_record()],
                parse_errors: 0,
                messages: Vec::new(),
                coverage_gaps: Vec::new(),
                record_budget_gap_index: None,
            },
            &mut channels,
            &mut parse_errors,
            &mut coverage_gaps,
            &mut error_messages,
            &mut total_source_records,
            &mut record_budget_gap_index,
            &mut emit,
        )
        .expect("first batch emits");
        append_parsed_file(
            source,
            ParsedFile {
                records: vec![budget_test_record()],
                parse_errors: 0,
                messages: Vec::new(),
                coverage_gaps: Vec::new(),
                record_budget_gap_index: None,
            },
            &mut channels,
            &mut parse_errors,
            &mut coverage_gaps,
            &mut error_messages,
            &mut total_source_records,
            &mut record_budget_gap_index,
            &mut emit,
        )
        .expect("second batch emits");

        assert_eq!(
            coverage_gaps
                .iter()
                .filter(|gap| gap.kind == EvtxCoverageGapKind::Limit)
                .count(),
            1
        );
        let gap = coverage_gaps
            .iter()
            .find(|gap| gap.kind == EvtxCoverageGapKind::Limit)
            .expect("record budget gap");
        assert_eq!(gap.source, source);
        assert!(gap.reason.contains("record budget"));
        assert!(gap.reason.contains("records from this source were omitted"));
        assert_eq!(error_messages.len(), 2);
        assert!(error_messages[0].contains("record budget"));
        assert!(error_messages[1].contains("record budget"));
    }

    #[test]
    fn test_evtx_level_from_level_value() {
        assert_eq!(EvtxLevel::from_level_value(1), EvtxLevel::Critical);
        assert_eq!(EvtxLevel::from_level_value(2), EvtxLevel::Error);
        assert_eq!(EvtxLevel::from_level_value(3), EvtxLevel::Warning);
        assert_eq!(EvtxLevel::from_level_value(4), EvtxLevel::Information);
        assert_eq!(EvtxLevel::from_level_value(5), EvtxLevel::Verbose);
        assert_eq!(EvtxLevel::from_level_value(0), EvtxLevel::Information);
        assert_eq!(EvtxLevel::from_level_value(255), EvtxLevel::Information);
    }

    /// Empty registries, for tests that only care about parsing.
    ///
    /// Each test gets its own, so nothing here can be perturbed by another test on a parallel
    /// thread loading a different set.
    fn empty_state() -> (RwLock<MapRegistry>, RwLock<ProviderStore>) {
        (
            RwLock::new(MapRegistry::new()),
            RwLock::new(ProviderStore::default()),
        )
    }

    fn parse(xml: &str) -> cmtraceopen_parser::eventmap::EventNode {
        super::super::event_node::parse_event_xml(xml).expect("well formed")
    }

    fn fields_of(xml: &str) -> Vec<EvtxField> {
        extract_event_data(&parse(xml)).fields
    }

    fn insertions_of(xml: &str) -> Vec<String> {
        extract_event_data(&parse(xml)).insertions
    }

    fn budget_test_record() -> EvtxRecord {
        EvtxRecord {
            id: 0,
            event_record_id: 1,
            event_record_id_text: Some("1".to_string()),
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            timestamp_epoch: 0,
            provider: "test".to_string(),
            channel: "test".to_string(),
            event_id: 1,
            level: EvtxLevel::Information,
            computer: "test".to_string(),
            message: "test".to_string(),
            event_data: Vec::new(),
            raw_xml: String::new(),
            source_label: String::new(),
            origin_kind: crate::event_log::models::EvtxOriginKind::Event,
            task: None,
            opcode: None,
            process_id: None,
            activity_id: None,
            related_activity_id: None,
            session_id: None,
            device_id: None,
            user_id: None,
            process_start_time: None,
            thread_id: None,
            user_sid: None,
            keywords: None,
            mapped: Vec::new(),
        }
    }

    fn budget_test_source(path: &Path) -> EventLogSource {
        EventLogSource {
            source_id: path.to_string_lossy().into_owned(),
            path: path.to_string_lossy().into_owned(),
            kind: EventLogSourceKind::File,
        }
    }

    #[test]
    fn source_label_keeps_full_manifest_member_path_for_timeline_identity() {
        let path = Path::new("bundle\\server-a\\capture.evtx");
        assert_eq!(
            source_label_for_path(path),
            "bundle\\server-a\\capture.evtx"
        );
    }
    #[test]
    fn byte_budget_before_a_source_has_a_structured_limit_gap() {
        let temp = tempfile::tempdir().expect("create source directory");
        let first = temp.path().join("first.evtx");
        let later = temp.path().join("later.evtx");
        let last = temp.path().join("last.evtx");
        std::fs::write(&first, b"").expect("write first source");
        std::fs::write(&last, b"").expect("write last source");
        std::fs::File::create(&later)
            .and_then(|file| file.set_len(MAX_SOURCE_BYTES + 1))
            .expect("create oversized later source");
        let (maps, providers) = empty_state();
        let result = parse_evtx_manifest(
            &EventLogSourceManifest {
                entries: vec![
                    budget_test_source(&first),
                    budget_test_source(&later),
                    budget_test_source(&last),
                ],
                coverage: Vec::new(),
            },
            &maps,
            &providers,
        )
        .expect("budget exhaustion is a parse result");

        let affected: Vec<_> = result
            .coverage_gaps
            .iter()
            .filter(|gap| {
                gap.kind == EvtxCoverageGapKind::Limit && gap.reason.contains("byte budget")
            })
            .map(|gap| gap.source.as_str())
            .collect();
        assert_eq!(
            affected,
            [
                budget_test_source(&later).path,
                budget_test_source(&last).path
            ]
        );
    }

    #[test]
    fn byte_budget_after_a_source_has_a_structured_limit_gap() {
        let temp = tempfile::tempdir().expect("create source directory");
        let first = temp.path().join("first.evtx");
        let later = temp.path().join("later.evtx");
        let last = temp.path().join("last.evtx");
        std::fs::File::create(&first)
            .and_then(|file| file.set_len(MAX_SOURCE_BYTES))
            .expect("create first source at byte budget");
        std::fs::write(&later, b"").expect("write later source");
        std::fs::write(&last, b"").expect("write last source");
        let (maps, providers) = empty_state();
        let result = parse_evtx_manifest(
            &EventLogSourceManifest {
                entries: vec![
                    budget_test_source(&first),
                    budget_test_source(&later),
                    budget_test_source(&last),
                ],
                coverage: Vec::new(),
            },
            &maps,
            &providers,
        )
        .expect("budget exhaustion is a parse result");

        let affected: Vec<_> = result
            .coverage_gaps
            .iter()
            .filter(|gap| {
                gap.kind == EvtxCoverageGapKind::Limit && gap.reason.contains("byte budget")
            })
            .map(|gap| gap.source.as_str())
            .collect();
        assert_eq!(
            affected,
            [
                budget_test_source(&later).path,
                budget_test_source(&last).path
            ]
        );
    }

    #[test]
    fn a_file_that_cannot_be_opened_is_named_in_the_result() {
        // A count with no file name and no reason leaves an operator with a number and no next
        // step. The message is what makes a missing log actionable.
        let (maps, providers) = empty_state();
        let result = parse_evtx_files(&["/no/such/file.evtx".to_string()], &maps, &providers)
            .expect("returns");
        assert_eq!(result.parse_errors, 1);
        assert_eq!(result.error_messages.len(), 1);
        assert!(
            result.error_messages[0].contains("/no/such/file.evtx"),
            "{:?}",
            result.error_messages
        );
        assert!(result.records.is_empty());
    }
    #[test]
    fn invalid_and_truncated_bytes_produce_a_structured_file_gap() {
        let root = std::env::temp_dir().join(format!(
            "cmtrace-event-recovery-invalid-{}.evtx",
            std::process::id()
        ));
        std::fs::write(&root, b"ElfFile\0").expect("write truncated EVTX bytes");
        let (maps, providers) = empty_state();

        let result = parse_evtx_files(&[root.to_string_lossy().into_owned()], &maps, &providers)
            .expect("invalid EVTX input is a parse result, not a command failure");

        assert_eq!(result.total_records, 0);
        assert_eq!(result.parse_errors, 1);
        assert!(result.coverage_gaps.iter().any(|gap| {
            gap.kind == EvtxCoverageGapKind::File
                && gap.source == root.to_string_lossy()
                && !gap.reason.is_empty()
        }));
        std::fs::remove_file(root).expect("remove invalid EVTX bytes");
    }

    #[test]
    fn unsupported_source_is_a_structured_gap() {
        let root = std::env::temp_dir().join(format!(
            "cmtrace-event-recovery-unsupported-{}.txt",
            std::process::id()
        ));
        std::fs::write(&root, b"not an event log").expect("write unsupported source");
        let (maps, providers) = empty_state();
        let result = parse_evtx_files(&[root.to_string_lossy().into_owned()], &maps, &providers)
            .expect("unsupported source is a parse result");

        assert_eq!(result.total_records, 0);
        assert_eq!(result.parse_errors, 1);
        assert!(result.coverage_gaps.iter().any(|gap| {
            gap.kind == EvtxCoverageGapKind::Unsupported && gap.source == root.to_string_lossy()
        }));
        std::fs::remove_file(root).expect("remove unsupported source");
    }

    #[test]
    fn evtx_chunk_and_record_errors_keep_their_recovery_location() {
        let chunk = evtx::err::EvtxError::FailedToParseChunk {
            chunk_id: 9,
            source: Box::new(evtx::err::ChunkError::IncompleteChunk),
        };
        let record = evtx::err::EvtxError::FailedToParseRecord {
            record_id: 42,
            source: Box::new(evtx::err::EvtxError::DeserializationError(
                evtx::err::DeserializationError::Truncated {
                    what: "record",
                    offset: 7,
                    need: 4,
                    have: 2,
                },
            )),
        };

        let chunk_gap = coverage_gap_from_evtx_error("dirty.evtx", &chunk);
        assert_eq!(chunk_gap.kind, EvtxCoverageGapKind::Chunk);
        assert_eq!(chunk_gap.chunk_id, Some(9));
        assert_eq!(chunk_gap.event_record_id, None);

        let record_gap = coverage_gap_from_evtx_error("dirty.evtx", &record);
        assert_eq!(record_gap.kind, EvtxCoverageGapKind::Record);

        assert_eq!(record_gap.chunk_id, None);
        assert_eq!(record_gap.event_record_id, Some(42));
        assert_eq!(record_gap.event_record_id_text.as_deref(), Some("42"));
    }

    #[test]
    fn coverage_gap_serialization_preserves_the_exact_u64_record_id() {
        let gap = coverage_gap_for_record_xml("dirty.evtx", u64::MAX, "damaged XML");
        let serialized = serde_json::to_value(gap).expect("coverage gap serializes");

        assert_eq!(
            serialized
                .get("eventRecordIdText")
                .and_then(|value| value.as_str()),
            Some("18446744073709551615")
        );
    }
    #[test]
    fn damaged_gap_reporting_is_bounded_with_an_explicit_aggregate_gap() {
        let mut gaps = (0..=MAX_COVERAGE_GAPS_PER_FILE)
            .map(|record_id| {
                let mut gap =
                    EvtxCoverageGap::new("dirty.evtx", EvtxCoverageGapKind::Record, "unreadable");
                gap.set_event_record_id(record_id as u64);
                gap
            })
            .collect();

        bound_coverage_gaps(&mut gaps, "dirty.evtx");

        assert_eq!(gaps.len(), MAX_COVERAGE_GAPS_PER_FILE);
        assert_eq!(
            gaps.last().map(|gap| gap.kind),
            Some(EvtxCoverageGapKind::Limit)
        );
        assert!(gaps
            .last()
            .is_some_and(|gap| gap.reason.contains("additional")));
    }

    #[test]
    fn repeated_provider_gaps_do_not_hide_later_recovery_diagnostics() {
        let provider_reason = "provider description for Example event 7 is incomplete";
        let mut gaps = (0..MAX_COVERAGE_GAPS_PER_FILE)
            .map(|record_id| {
                let mut gap = EvtxCoverageGap::new(
                    "dirty.evtx",
                    EvtxCoverageGapKind::Provider,
                    provider_reason,
                );
                gap.set_event_record_id(record_id as u64);
                gap
            })
            .collect::<Vec<_>>();
        let mut distinct_provider_gap = EvtxCoverageGap::new(
            "dirty.evtx",
            EvtxCoverageGapKind::Provider,
            "provider description for Other event 8 is incomplete",
        );
        distinct_provider_gap.set_event_record_id(u64::MAX - 1);
        gaps.push(distinct_provider_gap);
        gaps.push(coverage_gap_for_record_xml(
            "dirty.evtx",
            u64::MAX,
            "damaged XML",
        ));

        bound_coverage_gaps(&mut gaps, "dirty.evtx");

        assert_eq!(gaps.len(), 3);
        assert_eq!(gaps[0].kind, EvtxCoverageGapKind::Provider);
        assert_eq!(gaps[0].event_record_id, Some(0));
        assert_eq!(gaps[1].kind, EvtxCoverageGapKind::Provider);
        assert_eq!(gaps[1].event_record_id, Some(u64::MAX - 1));
        assert_eq!(gaps[2].kind, EvtxCoverageGapKind::Xml);
        assert!(!gaps
            .iter()
            .any(|gap| gap.kind == EvtxCoverageGapKind::Limit));
    }

    #[test]
    fn aggregate_recovery_diagnostics_are_bounded_across_many_sources() {
        let mut gaps: Vec<_> = (0..=MAX_COVERAGE_GAPS_RESULT)
            .map(|source_id| {
                EvtxCoverageGap::new(
                    format!("/damaged/{source_id}.evtx"),
                    EvtxCoverageGapKind::File,
                    "unreadable",
                )
            })
            .collect();
        let mut messages: Vec<_> = gaps.iter().map(format_coverage_gap).collect();

        bound_result_coverage(&mut gaps, &mut messages, 0);

        assert_eq!(gaps.len(), MAX_COVERAGE_GAPS_RESULT);
        assert_eq!(messages.len(), MAX_COVERAGE_GAPS_RESULT);
        assert_eq!(
            gaps.last().map(|gap| gap.kind),
            Some(EvtxCoverageGapKind::Limit)
        );
        assert!(gaps.last().is_some_and(|gap| {
            gap.reason.contains("additional") && gap.reason.contains("/damaged/")
        }));
        assert!(messages.last().is_some_and(|message| {
            message.contains("additional") && message.contains("/damaged/")
        }));
    }

    #[test]
    fn parser_stream_reads_each_chunk_body_once_and_probes_only_headers() {
        let bytes = minimal_evtx([empty_evtx_chunk(), empty_evtx_chunk()], &[]);
        let read_counts = Arc::new(Mutex::new(vec![0; bytes.len()]));
        let maps = RwLock::new(MapRegistry::new());
        let providers = RwLock::new(ProviderStore::default());

        parse_evtx_reader(
            CountingReader {
                inner: Cursor::new(bytes),
                read_counts: Arc::clone(&read_counts),
            },
            "counting.evtx",
            "counting.evtx",
            "failed to parse counting EVTX",
            &maps,
            &providers,
        )
        .expect("minimal source parses");

        let counts = read_counts.lock().unwrap();
        assert!(counts[..EVTX_FILE_HEADER_BYTES].iter().all(|&n| n == 1));
        for chunk in counts[EVTX_FILE_HEADER_BYTES..].chunks(EVTX_CHUNK_BYTES) {
            assert!(chunk[..512].iter().all(|&n| n == 2));
            assert!(chunk[512..].iter().all(|&n| n == 1));
        }
    }

    #[test]
    fn whole_chunk_with_a_short_body_reports_incomplete_coverage() {
        // Model a file that becomes shorter after the parser measures its length.
        struct ShortSource(Cursor<Vec<u8>>);
        impl Read for ShortSource {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                self.0.read(buffer)
            }
        }
        impl Seek for ShortSource {
            fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
                if from == SeekFrom::End(0) {
                    return self.0.seek(SeekFrom::Start(
                        (EVTX_FILE_HEADER_BYTES + 2 * EVTX_CHUNK_BYTES) as u64,
                    ));
                }
                self.0.seek(from)
            }
        }
        for available in [512, 2048] {
            let mut bytes = minimal_evtx([vec![0; EVTX_CHUNK_BYTES], empty_evtx_chunk()], &[]);
            bytes.truncate(EVTX_FILE_HEADER_BYTES + EVTX_CHUNK_BYTES + available);
            let parsed = parse_evtx_reader(
                ShortSource(Cursor::new(bytes)),
                "short.evtx",
                "short.evtx",
                "short source",
                &RwLock::new(MapRegistry::new()),
                &RwLock::new(ProviderStore::default()),
            )
            .unwrap();
            let chunks: Vec<_> = parsed
                .coverage_gaps
                .iter()
                .filter(|gap| gap.chunk_id.is_some())
                .collect();
            assert_eq!(chunks.len(), 1, "{chunks:?}");
            assert_eq!(chunks[0].chunk_id, Some(1), "{chunks:?}");
            assert_eq!(chunks[0].kind, EvtxCoverageGapKind::Chunk);
            assert!(chunks[0].reason.contains("incompletely read"), "{chunks:?}");
        }
    }

    #[test]
    fn header_probe_alone_does_not_identify_a_zero_filled_chunk() {
        let start = EVTX_FILE_HEADER_BYTES as u64;
        let mut coverage = ChunkReadCoverage {
            stream_length: Some(start + 2 * EVTX_CHUNK_BYTES as u64),
            ..Default::default()
        };
        coverage.observe(start, &[0; 512]);
        coverage.observe(start + EVTX_CHUNK_BYTES as u64, &empty_evtx_chunk());
        let gaps = coverage.gaps("synthetic.evtx");
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].chunk_id, Some(0));
        assert!(gaps[0].reason.contains("incompletely read"));

        coverage.observe(start + 512, &vec![0; EVTX_CHUNK_BYTES - 512]);
        assert!(coverage
            .gaps("synthetic.evtx")
            .iter()
            .any(|gap| gap.chunk_id == Some(0) && gap.reason.contains("zero-filled")));
    }

    #[test]
    fn chunk_observation_checks_the_body_when_the_chunk_header_is_zero() {
        let leading_zero = vec![0u8; EVTX_CHUNK_BYTES];
        let mut body_only = vec![0u8; EVTX_CHUNK_BYTES];
        body_only[512] = 1;
        let maps = RwLock::new(MapRegistry::new());
        let providers = RwLock::new(ProviderStore::default());

        let parsed = parse_evtx_reader(
            Cursor::new(minimal_evtx([leading_zero, body_only], &[])),
            "body-only.evtx",
            "body-only.evtx",
            "failed to parse body-only EVTX",
            &maps,
            &providers,
        )
        .expect("dirty source remains recoverable");

        assert!(parsed.coverage_gaps.iter().any(|gap| {
            gap.chunk_id == Some(0) && gap.reason.contains("missing or zero-filled")
        }));
        assert!(!parsed.coverage_gaps.iter().any(|gap| {
            gap.chunk_id == Some(1) && gap.reason.contains("missing or zero-filled")
        }));
    }

    #[test]
    fn a_later_chunk_read_failure_keeps_prior_recovery_gaps() {
        let bytes = minimal_evtx(
            [
                vec![0u8; EVTX_CHUNK_BYTES],
                empty_evtx_chunk(),
                empty_evtx_chunk(),
            ],
            &[0; 7],
        );
        let maps = RwLock::new(MapRegistry::new());
        let providers = RwLock::new(ProviderStore::default());

        let parsed = parse_evtx_reader(
            FailOnceAtOffset {
                inner: Cursor::new(bytes),
                fail_at: (EVTX_FILE_HEADER_BYTES + EVTX_CHUNK_BYTES * 2) as u64,
                failed: false,
            },
            "dirty.evtx",
            "dirty.evtx",
            "failed to parse dirty EVTX",
            &maps,
            &providers,
        )
        .expect("later chunks remain recoverable after the injected read failure");

        assert!(parsed.coverage_gaps.iter().any(|gap| {
            gap.kind == EvtxCoverageGapKind::Chunk
                && gap.chunk_id == Some(3)
                && gap.reason.contains("truncated")
        }));
        assert!(parsed.coverage_gaps.iter().any(|gap| {
            gap.kind == EvtxCoverageGapKind::Chunk
                && gap.chunk_id == Some(0)
                && gap.reason.contains("readable records after")
        }));
        let failed_chunk_gaps: Vec<_> = parsed
            .coverage_gaps
            .iter()
            .filter(|gap| gap.chunk_id == Some(2))
            .collect();
        assert_eq!(failed_chunk_gaps.len(), 1);
        assert_eq!(failed_chunk_gaps[0].kind, EvtxCoverageGapKind::File);
        assert!(failed_chunk_gaps[0]
            .reason
            .contains("injected chunk read failure"));
    }

    #[test]
    fn audit_review_recovered_chunk_preserves_earlier_zero_fill_gap() {
        let maps = RwLock::new(MapRegistry::new());
        let providers = RwLock::new(ProviderStore::default());
        let bytes = minimal_evtx([vec![0; EVTX_CHUNK_BYTES], empty_evtx_chunk()], &[]);
        let parsed = parse_evtx_reader(
            FailOnceAtOffset {
                inner: Cursor::new(bytes),
                fail_at: (EVTX_FILE_HEADER_BYTES + EVTX_CHUNK_BYTES) as u64,
                failed: false,
            },
            "synthetic.evtx",
            "synthetic.evtx",
            "failed to parse synthetic EVTX",
            &maps,
            &providers,
        )
        .expect("the full chunk read can recover after its probe fails");

        let zero_fill_gaps = parsed.coverage_gaps.iter().filter(|gap| {
            gap.kind == EvtxCoverageGapKind::Chunk
                && gap.chunk_id == Some(0)
                && gap.reason.contains("zero-filled")
        });
        assert_eq!(zero_fill_gaps.count(), 1);
        let failed_chunk_gaps: Vec<_> = parsed
            .coverage_gaps
            .iter()
            .filter(|gap| gap.chunk_id == Some(1))
            .collect();
        assert_eq!(failed_chunk_gaps.len(), 1);
        assert_eq!(failed_chunk_gaps[0].kind, EvtxCoverageGapKind::File);
        assert!(failed_chunk_gaps[0]
            .reason
            .contains("injected chunk read failure"));
    }

    #[test]
    fn truncated_tail_is_a_chunk_gap_with_source_identity() {
        let maps = RwLock::new(MapRegistry::new());
        let providers = RwLock::new(ProviderStore::default());

        let parsed = parse_evtx_reader(
            Cursor::new(minimal_evtx([], &[0; 7])),
            "dirty.evtx",
            "dirty.evtx",
            "failed to parse dirty EVTX",
            &maps,
            &providers,
        )
        .expect("a partial tail remains recoverable");

        let gap = parsed
            .coverage_gaps
            .iter()
            .find(|gap| gap.reason.contains("truncated"))
            .expect("partial tail gap");
        assert_eq!(gap.source, "dirty.evtx");
        assert_eq!(gap.kind, EvtxCoverageGapKind::Chunk);
        assert_eq!(gap.chunk_id, Some(0));
    }

    #[test]
    fn zero_filled_internal_chunk_is_reported_but_trailing_zeroes_are_not() {
        let maps = RwLock::new(MapRegistry::new());
        let providers = RwLock::new(ProviderStore::default());

        let parsed = parse_evtx_reader(
            Cursor::new(minimal_evtx(
                [
                    empty_evtx_chunk(),
                    vec![0u8; EVTX_CHUNK_BYTES],
                    empty_evtx_chunk(),
                    vec![0u8; EVTX_CHUNK_BYTES],
                ],
                &[],
            )),
            "dirty.evtx",
            "dirty.evtx",
            "failed to parse dirty EVTX",
            &maps,
            &providers,
        )
        .expect("zero-filled chunks remain recoverable");

        assert!(parsed.coverage_gaps.iter().any(|gap| {
            gap.kind == EvtxCoverageGapKind::Chunk
                && gap.chunk_id == Some(1)
                && gap.reason.contains("readable records after")
        }));
        assert!(!parsed.coverage_gaps.iter().any(|gap| {
            gap.chunk_id == Some(3) && gap.reason.contains("missing or zero-filled")
        }));
    }

    #[test]
    fn leading_zero_chunk_is_reported_before_a_readable_chunk() {
        let maps = RwLock::new(MapRegistry::new());
        let providers = RwLock::new(ProviderStore::default());

        let parsed = parse_evtx_reader(
            Cursor::new(minimal_evtx(
                [vec![0u8; EVTX_CHUNK_BYTES], empty_evtx_chunk()],
                &[],
            )),
            "dirty.evtx",
            "dirty.evtx",
            "failed to parse dirty EVTX",
            &maps,
            &providers,
        )
        .expect("leading zero chunk remains recoverable");

        assert!(parsed.coverage_gaps.iter().any(|gap| {
            gap.kind == EvtxCoverageGapKind::Chunk
                && gap.chunk_id == Some(0)
                && gap.reason.contains("readable records after")
        }));
    }

    #[test]
    fn recovery_gap_attachment_preserves_records_after_a_damaged_region() {
        let mut parsed = ParsedFile {
            records: vec![budget_test_record()],
            parse_errors: 0,
            messages: Vec::new(),
            coverage_gaps: Vec::new(),
            record_budget_gap_index: None,
        };
        let mut gap = EvtxCoverageGap::new(
            "dirty.evtx",
            EvtxCoverageGapKind::Record,
            "record 2 could not be decoded",
        );
        gap.set_event_record_id(2);

        attach_recovery_gaps(&mut parsed, [gap]);

        assert_eq!(parsed.records.len(), 1);
        assert_eq!(
            parsed.records[0].event_record_id,
            budget_test_record().event_record_id
        );
        assert_eq!(parsed.parse_errors, 0);
        assert_eq!(parsed.coverage_gaps.len(), 1);
        assert_eq!(parsed.coverage_gaps[0].event_record_id, Some(2));
        assert!(parsed.messages[0].contains("dirty.evtx"));
    }

    #[test]
    fn recovery_gap_attachment_is_bounded_with_an_explicit_limit_gap() {
        let mut parsed = ParsedFile {
            records: Vec::new(),
            parse_errors: 0,
            messages: Vec::new(),
            coverage_gaps: Vec::new(),
            record_budget_gap_index: None,
        };
        let gaps = (0..=MAX_COVERAGE_GAPS_PER_FILE)
            .map(|chunk_id| {
                let mut gap =
                    EvtxCoverageGap::new("dirty.evtx", EvtxCoverageGapKind::Chunk, "missing");
                gap.chunk_id = Some(chunk_id as u64);
                gap
            })
            .collect::<Vec<_>>();

        attach_recovery_gaps(&mut parsed, gaps);

        assert_eq!(parsed.coverage_gaps.len(), MAX_COVERAGE_GAPS_PER_FILE);
        assert_eq!(
            parsed.coverage_gaps.last().map(|gap| gap.kind),
            Some(EvtxCoverageGapKind::Limit)
        );
        assert!(parsed
            .messages
            .iter()
            .any(|message| message.contains("additional recovery gaps")));
    }

    #[test]
    fn malformed_xml_is_a_record_gap_with_record_provenance() {
        let error = super::super::event_node::parse_event_xml("<Event><System></Event>")
            .expect_err("malformed XML must be rejected");
        let gap = coverage_gap_for_record_xml("dirty.evtx", 17, &error.to_string());

        assert_eq!(gap.kind, EvtxCoverageGapKind::Xml);
        assert_eq!(gap.source, "dirty.evtx");
        assert_eq!(gap.event_record_id, Some(17));
        assert!(gap.reason.contains("XML"));
    }

    #[test]
    fn an_empty_read_is_explicitly_distinct_from_a_failed_read() {
        let gap = empty_coverage_gap("empty.evtx");
        assert_eq!(gap.kind, EvtxCoverageGapKind::Empty);
        assert_eq!(gap.source, "empty.evtx");
        assert!(gap.reason.contains("no readable"));
    }

    #[test]
    fn a_clean_parse_reports_nothing() {
        // The messages are a gap report, so an empty run must not manufacture one.
        let (maps, providers) = empty_state();
        let result = parse_evtx_files(&[], &maps, &providers).expect("returns");
        assert_eq!(result.parse_errors, 0);
        assert!(result.error_messages.is_empty());
        assert_eq!(result.total_records, 0);
    }
    #[test]
    fn source_manifest_recurses_matches_rotated_files_and_deduplicates_case_insensitively() {
        let root = std::env::temp_dir().join(format!(
            "cmtrace-event-source-manifest-{}",
            std::process::id()
        ));
        let nested = root.join("Nested");
        std::fs::create_dir_all(&nested).expect("create source tree");
        std::fs::write(root.join("Application.EVTX"), b"not an evtx fixture").expect("write evtx");
        std::fs::write(root.join("Application.evtx.1"), b"rotated").expect("write rotated");
        std::fs::write(nested.join("System.evtx"), b"nested").expect("write nested");
        std::fs::write(nested.join("MDMDiagReport.zip"), b"archive")
            .expect("write nested diagnostic archive");

        let manifest =
            build_source_manifest(&[root.to_string_lossy().to_string()]).expect("build manifest");
        let paths: Vec<String> = manifest
            .entries
            .iter()
            .map(|entry| entry.path.clone())
            .collect();
        assert_eq!(paths.len(), 4);
        assert!(paths.windows(2).all(|pair| pair[0] <= pair[1]));
        assert!(paths
            .iter()
            .any(|path| path.ends_with("Application.evtx.1")));
        assert!(manifest.entries.iter().any(|entry| {
            entry.path.ends_with("MDMDiagReport.zip") && entry.kind == EventLogSourceKind::Archive
        }));
        let uppercase = root.join("Application.EVTX");
        let lowercase = root.join("application.evtx");
        std::fs::write(&uppercase, b"uppercase duplicate").expect("write uppercase duplicate");
        std::fs::write(&lowercase, b"lowercase duplicate").expect("write lowercase duplicate");
        #[cfg(not(target_os = "windows"))]
        let names_are_distinct = match (
            std::fs::canonicalize(&uppercase),
            std::fs::canonicalize(&lowercase),
        ) {
            (Ok(uppercase), Ok(lowercase)) => uppercase != lowercase,
            _ => true,
        };

        let duplicate = build_source_manifest(&[
            lowercase.to_string_lossy().to_string(),
            uppercase.to_string_lossy().to_string(),
        ])
        .expect("build duplicate manifest");

        #[cfg(target_os = "windows")]
        {
            assert_eq!(duplicate.entries.len(), 1);
            assert_eq!(
                duplicate.entries[0].source_id,
                duplicate.entries[0].path.to_lowercase()
            );
        }
        #[cfg(not(target_os = "windows"))]
        if names_are_distinct {
            assert_eq!(duplicate.entries.len(), 2);
            assert!(duplicate
                .entries
                .iter()
                .all(|entry| entry.source_id == entry.path));
        }

        std::fs::remove_dir_all(root).expect("remove source tree");
    }

    #[test]
    fn archive_named_folders_still_recurse_into_regular_evtx_members() {
        let root = std::env::temp_dir().join(format!(
            "cmtrace-event-archive-folder-{}",
            std::process::id()
        ));
        let archive_folder = root.join("Archive-logs");
        std::fs::create_dir_all(&archive_folder).expect("create archive-named folder");
        let member = archive_folder.join("Application.evtx");
        std::fs::write(&member, b"member").expect("write regular member");

        let manifest = build_source_manifest(&[archive_folder.to_string_lossy().to_string()])
            .expect("build manifest");

        assert_eq!(manifest.entries.len(), 1);
        assert_eq!(manifest.entries[0].path, normalize_source_path(&member));
        assert!(manifest.coverage.is_empty());
        std::fs::remove_dir_all(root).expect("remove source tree");
    }

    #[test]
    fn zip_named_directories_recurse_as_folders() {
        let root = std::env::temp_dir().join(format!(
            "cmtrace-event-zip-named-folder-{}",
            std::process::id()
        ));
        let nested = root.join("captures.zip");
        let member = nested.join("Application.evtx");
        std::fs::create_dir_all(&nested).expect("create zip-named directory");
        std::fs::write(&member, b"member").expect("write nested event log");

        let manifest =
            build_source_manifest(&[root.to_string_lossy().to_string()]).expect("build manifest");

        assert!(manifest.entries.iter().any(|entry| {
            entry.path == normalize_source_path(&member) && entry.kind == EventLogSourceKind::File
        }));
        assert!(manifest.coverage.is_empty());
        std::fs::remove_dir_all(root).expect("remove source tree");
    }
    #[test]
    fn archive_typed_and_wildcard_zip_directories_recurse_as_folders() {
        let root = std::env::temp_dir().join(format!(
            "cmtrace-event-archive-zip-folder-{}",
            std::process::id()
        ));
        let nested = root.join("captures.zip");
        let member = nested.join("Application.evtx");
        std::fs::create_dir_all(&nested).expect("create zip-named directory");
        std::fs::write(&member, b"member").expect("write nested event log");

        let explicit = build_source_manifest_for_selections(&[EventLogSourceSelection {
            path: nested.to_string_lossy().to_string(),
            kind: EventLogSourceKind::Archive,
        }])
        .expect("build explicit archive manifest");
        assert!(explicit.entries.iter().any(|entry| {
            entry.path == normalize_source_path(&member) && entry.kind == EventLogSourceKind::File
        }));
        assert!(explicit.coverage.is_empty());

        let wildcard = build_source_manifest_for_selections(&[EventLogSourceSelection {
            path: root.join("*.zip").to_string_lossy().to_string(),
            kind: EventLogSourceKind::File,
        }])
        .expect("build wildcard archive manifest");
        assert!(wildcard.entries.iter().any(|entry| {
            entry.path == normalize_source_path(&member) && entry.kind == EventLogSourceKind::File
        }));
        assert!(wildcard.coverage.is_empty());

        std::fs::remove_dir_all(root).expect("remove source tree");
    }

    #[test]
    fn normalization_preserves_windows_unc_verbatim_and_vss_prefixes() {
        assert_eq!(
            normalize_source_path(Path::new(r"\\server\share\logs\..\Application.evtx")),
            r"\\server\share\Application.evtx"
        );
        assert_eq!(
            normalize_source_path(Path::new(r"C:/logs/../Application.evtx")),
            r"C:\Application.evtx"
        );
        assert_eq!(
            normalize_source_path(Path::new(r"\\?\C:\logs\.\Application.evtx")),
            r"C:\logs\Application.evtx"
        );
        assert_eq!(
            normalize_source_path(Path::new(
                r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Logs\Application.evtx"
            )),
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Logs\Application.evtx"
        );
        assert_eq!(
            normalize_source_path(Path::new(
                r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\..\Application.evtx"
            )),
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Application.evtx"
        );

        assert_eq!(
            normalize_source_path(Path::new(r"\\server\share\..\Application.evtx")),
            r"\\server\share\Application.evtx"
        );
        assert_eq!(
            normalize_source_path(Path::new(r"C:\logs\..\Application.evtx")),
            r"C:\Application.evtx"
        );
        assert_eq!(
            normalize_source_path(Path::new(r"logs\.\nested\..\Application.evtx")),
            "logs/Application.evtx"
        );
        assert_eq!(
            normalize_source_path(Path::new("logs/nested/../Application.evtx")),
            "logs/Application.evtx"
        );
        assert_eq!(
            normalize_source_path(Path::new(r"\\?\C:\logs\..\Application.evtx")),
            r"C:\Application.evtx"
        );
        assert!(!is_vss_path(
            r"C:\logs\harddiskvolumeshadowcopy1\Application.evtx"
        ));
        assert!(!is_vss_path(
            r"\\server\share\globalroot\device\harddiskvolumeshadowcopy1.evtx"
        ));
        assert!(!is_wildcard_source(r"\\?\C:\logs\Application.evtx"));
        assert!(!is_wildcard_source(
            r"\\?\UNC\server\share\logs\Application.evtx"
        ));
        assert_eq!(
            classify_source_kind(
                r"C:\Windows\System32\winevt\Logs\MDMDiagReport.zip",
                EventLogSourceKind::File
            ),
            EventLogSourceKind::Archive
        );
    }
    #[cfg(not(target_os = "windows"))]
    #[test]
    fn archived_event_log_is_classified_and_gated() {
        let path = r"C:\Windows\System32\winevt\Logs\Archive-Application-2026-08-19-21-00-00.evtx";
        assert_eq!(
            classify_source_kind(path, EventLogSourceKind::File),
            EventLogSourceKind::Archive
        );
        let manifest = build_source_manifest_for_selections(&[EventLogSourceSelection {
            path: path.to_string(),
            kind: EventLogSourceKind::File,
        }])
        .expect("build manifest");
        assert!(manifest.entries.is_empty());
        assert!(manifest.coverage.iter().any(|coverage| matches!(
            coverage,
            SourceCoverage { kind: SourceCoverageKind::Unsupported, path: covered, reason, .. }
                if covered == path && reason.contains("archived event-log")
        )));
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn explicit_archived_event_log_archive_selection_is_gated() {
        let path = r"C:\Windows\System32\winevt\Logs\Archive-Application-2026-08-19-21-00-00.evtx";
        let manifest = build_source_manifest_for_selections(&[EventLogSourceSelection {
            path: path.to_string(),
            kind: EventLogSourceKind::Archive,
        }])
        .expect("build manifest");
        assert!(manifest.entries.is_empty());
        assert!(manifest.coverage.iter().any(|coverage| matches!(
            coverage,
            SourceCoverage { kind: SourceCoverageKind::Unsupported, path: covered, reason, .. }
                if covered == path && reason.contains("archived event-log")
        )));

        let validated = validate_source_manifest(&EventLogSourceManifest {
            entries: vec![EventLogSource {
                source_id: "archived-event-log".to_string(),
                path: path.to_string(),
                kind: EventLogSourceKind::Archive,
            }],
            coverage: Vec::new(),
        });
        assert!(validated.entries.is_empty());
        assert!(validated.coverage.iter().any(|coverage| matches!(
            coverage,
            SourceCoverage { kind: SourceCoverageKind::Unsupported, path: covered, reason, .. }
                if covered == path && reason.contains("archived event-log")
        )));
    }

    #[test]
    fn archive_dispatch_distinguishes_zip_containers_from_archived_event_logs() {
        let archived_event_log = EventLogSource {
            source_id: "archived-event-log".to_string(),
            path: r"C:\Windows\System32\winevt\Logs\Archive-Application-2026-08-19-21-00-00.evtx"
                .to_string(),
            kind: EventLogSourceKind::Archive,
        };
        assert!(!is_archive_container_source(&archived_event_log, false));

        let archive_container = EventLogSource {
            source_id: "archive-container".to_string(),
            path: r"C:\captures\MDMDiagReport.zip".to_string(),
            kind: EventLogSourceKind::Archive,
        };
        assert!(is_archive_container_source(&archive_container, false));
        let archive_container_with_evtx_name = EventLogSource {
            source_id: "archive-container-with-evtx-name".to_string(),
            path: r"C:\captures\Archive-Application.evtx.zip".to_string(),
            kind: EventLogSourceKind::Archive,
        };
        assert!(is_archive_container_source(
            &archive_container_with_evtx_name,
            false
        ));
    }

    #[test]
    fn archive_named_evtx_zip_is_not_gated_as_archived_log() {
        let root = std::env::temp_dir().join(format!(
            "cmtrace-event-archive-evtx-zip-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create archive root");
        let archive = root.join("Archive-Application.evtx.zip");
        std::fs::write(&archive, b"archive").expect("write archive placeholder");

        let manifest = build_source_manifest_for_selections(&[EventLogSourceSelection {
            path: archive.to_string_lossy().into_owned(),
            kind: EventLogSourceKind::Archive,
        }])
        .expect("build archive manifest");

        assert_eq!(manifest.entries.len(), 1);
        assert_eq!(manifest.entries[0].kind, EventLogSourceKind::Archive);
        assert!(manifest.coverage.is_empty());
        std::fs::remove_dir_all(root).expect("remove archive root");
    }

    #[test]
    fn directory_named_like_archived_event_log_is_not_classified_as_archive() {
        let root = std::env::temp_dir().join(format!(
            "cmtrace-event-archive-directory-{}",
            std::process::id()
        ));
        let directory = root.join("Archive-logs.evtx");
        std::fs::create_dir_all(&directory).expect("create archive-shaped directory");

        assert_eq!(
            classify_source_kind(&directory.to_string_lossy(), EventLogSourceKind::Folder),
            EventLogSourceKind::Folder
        );
        std::fs::remove_dir_all(root).expect("remove archive-shaped directory");
    }

    #[test]
    fn explicit_archive_wildcard_is_expanded_without_platform_gate() {
        let root = std::env::temp_dir().join(format!(
            "cmtrace-event-archive-wildcard-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create archive wildcard root");
        let pattern = root.join("archive-*.zip").to_string_lossy().to_string();
        let manifest = build_source_manifest_for_selections(&[EventLogSourceSelection {
            path: pattern.clone(),
            kind: EventLogSourceKind::Archive,
        }])
        .expect("build manifest");
        assert!(manifest.entries.is_empty());
        assert!(manifest.coverage.iter().any(|coverage| matches!(
            coverage,
            SourceCoverage { kind: SourceCoverageKind::Missing, path, .. } if path == &pattern
        )));
        std::fs::remove_dir_all(root).expect("remove archive wildcard root");
    }

    #[test]
    fn explicit_archive_with_evtx_in_name_is_retained() {
        let root = std::env::temp_dir().join(format!(
            "cmtrace-event-archive-evtx-name-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create archive root");
        let archive = root.join("Application.evtx.zip");
        std::fs::write(&archive, b"archive").expect("write archive placeholder");

        let manifest = build_source_manifest_for_selections(&[EventLogSourceSelection {
            path: archive.to_string_lossy().to_string(),
            kind: EventLogSourceKind::Archive,
        }])
        .expect("build manifest");

        assert_eq!(manifest.entries.len(), 1);
        assert_eq!(manifest.entries[0].kind, EventLogSourceKind::Archive);
        assert!(manifest.coverage.is_empty());
        std::fs::remove_dir_all(root).expect("remove archive root");
    }

    #[test]
    fn validating_explicit_archive_with_evtx_in_name_keeps_archive_kind() {
        let root = std::env::temp_dir().join(format!(
            "cmtrace-event-validate-archive-evtx-name-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create archive root");
        let archive = root.join("Application.evtx.zip");
        std::fs::write(&archive, b"archive").expect("write archive placeholder");
        let manifest = validate_source_manifest(&EventLogSourceManifest {
            entries: vec![EventLogSource {
                source_id: "archive".to_string(),
                path: archive.to_string_lossy().into_owned(),
                kind: EventLogSourceKind::Archive,
            }],
            coverage: Vec::new(),
        });

        assert_eq!(manifest.entries.len(), 1);
        assert_eq!(manifest.entries[0].kind, EventLogSourceKind::Archive);
        assert!(manifest.coverage.is_empty());
        std::fs::remove_dir_all(root).expect("remove archive root");
    }
    #[test]
    fn existing_glob_metacharacter_directory_is_treated_as_literal() {
        let root = std::env::temp_dir().join(format!(
            "cmtrace-event-literal-[dir]-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create literal glob directory");
        let event = root.join("Application.evtx");
        std::fs::write(&event, b"evtx").expect("write event log");

        let manifest =
            build_source_manifest(&[root.to_string_lossy().to_string()]).expect("build manifest");
        assert_eq!(manifest.entries.len(), 1);
        assert_eq!(manifest.entries[0].path, normalize_source_path(&event));

        std::fs::remove_dir_all(root).expect("remove literal glob directory");
    }

    #[cfg(unix)]
    #[test]
    fn symlink_ancestor_is_rejected_before_following_outside_tree() {
        let root =
            std::env::temp_dir().join(format!("cmtrace-event-symlink-root-{}", std::process::id()));
        let outside = std::env::temp_dir().join(format!(
            "cmtrace-event-symlink-outside-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create root");
        std::fs::create_dir_all(&outside).expect("create outside");
        std::fs::write(outside.join("Outside.evtx"), b"outside").expect("write outside");
        std::os::unix::fs::symlink(&outside, root.join("link")).expect("create symlink");

        let manifest = build_source_manifest(&[root
            .join("link")
            .join("Outside.evtx")
            .to_string_lossy()
            .to_string()])
        .expect("build manifest");

        assert!(manifest.entries.is_empty());
        assert!(matches!(
            manifest.coverage.as_slice(),
            [SourceCoverage {
                kind: SourceCoverageKind::Unsupported,
                ..
            }]
        ));
        let wildcard = build_source_manifest(&[root
            .join("link")
            .join("*.evtx")
            .to_string_lossy()
            .to_string()])
        .expect("build wildcard manifest");
        assert!(wildcard.entries.is_empty());
        assert!(wildcard.coverage.iter().any(|coverage| matches!(
            coverage,
            SourceCoverage {
                kind: SourceCoverageKind::Unsupported,
                ..
            }
        )));
        std::fs::remove_dir_all(&root).expect("remove root");
        std::fs::remove_dir_all(&outside).expect("remove outside");
    }

    #[test]
    fn direct_manifest_entries_over_cap_report_limit_coverage() {
        let entries = (0..=MAX_SOURCE_MANIFEST_ENTRIES)
            .map(|index| EventLogSource {
                source_id: format!("/logs/{index}.evtx"),
                path: format!("/logs/{index}.evtx"),
                kind: EventLogSourceKind::File,
            })
            .collect();
        let manifest = validate_source_manifest(&EventLogSourceManifest {
            entries,
            coverage: Vec::new(),
        });
        assert_eq!(manifest.entries.len(), MAX_SOURCE_MANIFEST_ENTRIES);
        assert!(manifest.coverage.iter().any(|coverage| matches!(
            coverage,
            SourceCoverage {
                kind: SourceCoverageKind::LimitReached,
                ..
            }
        )));
    }

    #[test]
    fn all_invalid_oversized_manifest_stops_inspection_and_bounds_diagnostics() {
        let entries = (0..=MAX_SOURCE_MANIFEST_ENTRIES * 2)
            .map(|index| EventLogSource {
                source_id: format!("/logs/{index}.txt"),
                path: format!("/logs/{index}.txt"),
                kind: EventLogSourceKind::File,
            })
            .collect();
        let manifest = validate_source_manifest(&EventLogSourceManifest {
            entries,
            coverage: Vec::new(),
        });
        assert!(manifest.entries.is_empty());
        assert!(manifest.coverage.len() <= MAX_SOURCE_MANIFEST_ENTRIES);
        assert!(manifest.coverage.iter().any(|coverage| matches!(
            coverage,
            SourceCoverage {
                kind: SourceCoverageKind::LimitReached,
                ..
            }
        )));
    }

    #[test]
    fn parsing_direct_manifest_is_bounded_and_reports_oversize_coverage() {
        let (maps, providers) = empty_state();
        let entries = (0..=MAX_SOURCE_MANIFEST_ENTRIES)
            .map(|index| EventLogSource {
                source_id: format!("/missing/{index}.evtx"),
                path: format!("/missing/{index}.evtx"),
                kind: EventLogSourceKind::File,
            })
            .collect();
        let result = parse_evtx_manifest(
            &EventLogSourceManifest {
                entries,
                coverage: Vec::new(),
            },
            &maps,
            &providers,
        )
        .expect("parse bounded manifest");
        assert_eq!(
            result.parse_errors as usize,
            MAX_SOURCE_MANIFEST_ENTRIES + 1
        );
        assert!(result
            .error_messages
            .iter()
            .any(|message| message.contains("source manifest") && message.contains("limit")));
    }

    #[test]
    fn wildcard_matches_over_cap_report_limit_coverage() {
        let root =
            std::env::temp_dir().join(format!("cmtrace-event-wildcard-cap-{}", std::process::id()));
        std::fs::create_dir_all(&root).expect("create wildcard root");
        for index in 0..=MAX_SOURCE_MANIFEST_ENTRIES {
            std::fs::write(root.join(format!("{index:04}.evtx")), b"evtx")
                .expect("write wildcard member");
        }
        let pattern = root.join("*.evtx").to_string_lossy().to_string();
        let manifest = build_source_manifest(&[pattern]).expect("build wildcard manifest");
        assert_eq!(manifest.entries.len(), MAX_SOURCE_MANIFEST_ENTRIES);
        assert!(manifest.coverage.iter().any(|coverage| matches!(
            coverage,
            SourceCoverage {
                kind: SourceCoverageKind::LimitReached,
                ..
            }
        )));
        std::fs::remove_dir_all(root).expect("remove wildcard root");
    }

    #[test]
    fn wildcard_over_cap_keeps_lexically_first_entries() {
        let root = std::env::temp_dir().join(format!(
            "cmtrace-event-wildcard-order-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create wildcard root");
        for index in (0..=MAX_SOURCE_MANIFEST_ENTRIES).rev() {
            std::fs::write(root.join(format!("{index:04}.evtx")), b"evtx")
                .expect("write wildcard member");
        }
        let pattern = root.join("*.evtx").to_string_lossy().to_string();
        let manifest = build_source_manifest(&[pattern]).expect("build wildcard manifest");
        let names: Vec<String> = manifest
            .entries
            .iter()
            .filter_map(|entry| {
                Path::new(&entry.path)
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
            })
            .collect();
        let first_name = format!("{:04}.evtx", 0);
        let last_name = format!("{:04}.evtx", MAX_SOURCE_MANIFEST_ENTRIES - 1);
        let omitted_name = format!("{:04}.evtx", MAX_SOURCE_MANIFEST_ENTRIES);
        assert_eq!(names.first().map(String::as_str), Some(first_name.as_str()));
        assert_eq!(names.last().map(String::as_str), Some(last_name.as_str()));
        assert!(!names.iter().any(|name| name == &omitted_name));
        std::fs::remove_dir_all(root).expect("remove wildcard root");
    }

    #[test]
    fn wildcard_work_limit_fails_closed_without_a_partial_prefix() {
        let temporary = tempfile::tempdir().expect("create wildcard root");
        let root = temporary.path();
        let leaves_per_branch = MAX_SOURCE_MANIFEST_ENTRIES / 2;
        for branch in 0..4 {
            let branch_root = root.join(format!("branch-{branch}"));
            std::fs::create_dir(&branch_root).expect("create wildcard branch");
            for leaf in 0..leaves_per_branch {
                let leaf_root = branch_root.join(format!("leaf-{leaf:04}"));
                std::fs::create_dir(&leaf_root).expect("create wildcard leaf");
                std::fs::write(leaf_root.join("ignored.txt"), b"ignored")
                    .expect("write nonmatching wildcard member");
            }
        }
        let pattern = root.join("**").join("*.evtx").to_string_lossy().to_string();
        let manifest = build_source_manifest(&[pattern]).expect("build wildcard manifest");
        assert!(manifest.entries.is_empty());
        assert!(
            manifest.coverage.iter().any(|coverage| matches!(
                coverage,
                SourceCoverage { kind: SourceCoverageKind::LimitReached, reason, .. }
                    if reason.contains("source expansion work")
            )),
            "coverage={:?}",
            manifest.coverage
        );
    }

    #[test]
    fn invalid_wildcard_reports_only_invalid_pattern_coverage() {
        let manifest = build_source_manifest(&["/logs/[".to_string()]).expect("build manifest");
        assert_eq!(manifest.entries.len(), 0);
        assert_eq!(manifest.coverage.len(), 1);
        assert!(matches!(
            manifest.coverage[0],
            SourceCoverage {
                kind: SourceCoverageKind::InvalidPattern,
                source_is_pattern: true,
                ..
            }
        ));
    }

    #[test]
    fn a_wildcard_root_failure_does_not_name_another_selection_as_incomplete() {
        let root = tempfile::tempdir().expect("create source directory");
        let file = root.path().join("report.evtx");
        std::fs::write(&file, b"fixture").expect("write concrete source");
        let pattern = file.join("*.evtx").to_string_lossy().into_owned();
        let manifest = build_source_manifest(&[file.to_string_lossy().into_owned(), pattern])
            .expect("build manifest");

        assert_eq!(manifest.entries.len(), 1);
        let [gap] = manifest.coverage.as_slice() else {
            panic!(
                "expected one wildcard traversal gap, got {:?}",
                manifest.coverage
            );
        };
        assert_eq!(
            normalize_source_path(Path::new(&gap.path)),
            manifest.entries[0].path
        );
        assert!(gap.source_is_pattern);
    }

    #[test]
    fn unmatched_wildcard_keeps_pattern_scope_in_the_parse_reply() {
        let root = tempfile::tempdir().expect("create source directory");
        let pattern = root.path().join("Sys*.evtx").to_string_lossy().into_owned();
        let manifest =
            build_source_manifest(std::slice::from_ref(&pattern)).expect("build manifest");
        let [coverage] = manifest.coverage.as_slice() else {
            panic!("expected one pattern gap, got {:?}", manifest.coverage);
        };
        assert_eq!(coverage.path, pattern);
        assert_eq!(coverage.kind, SourceCoverageKind::Missing);
        assert!(coverage.source_is_pattern);
        assert_eq!(
            serde_json::to_value(coverage).unwrap()["sourceIsPattern"],
            true
        );
        let manifest = serde_json::from_value(serde_json::to_value(manifest).unwrap()).unwrap();
        let result = parse_evtx_manifest(
            &manifest,
            &RwLock::new(MapRegistry::new()),
            &RwLock::new(ProviderStore::default()),
        )
        .expect("parse manifest");
        let [gap] = result.coverage_gaps.as_slice() else {
            panic!(
                "expected one parsed pattern gap, got {:?}",
                result.coverage_gaps
            );
        };
        assert_eq!(gap.source, pattern);
        assert_eq!(gap.kind, EvtxCoverageGapKind::Missing);
        assert_eq!(serde_json::to_value(gap).unwrap()["sourceIsPattern"], true);
    }

    #[test]
    fn gated_archive_wildcard_keeps_the_underlying_failure_kind() {
        let root = tempfile::tempdir().expect("create source directory");
        let pattern = root
            .path()
            .join("Archive-*.evtx")
            .to_string_lossy()
            .into_owned();
        let manifest = build_source_manifest_for_selections(&[EventLogSourceSelection {
            path: pattern.clone(),
            kind: EventLogSourceKind::Archive,
        }])
        .expect("build manifest");
        let [gap] = manifest.coverage.as_slice() else {
            panic!(
                "expected one archive pattern gap, got {:?}",
                manifest.coverage
            );
        };
        assert_eq!(gap.path, pattern);
        assert!(gap.source_is_pattern);
        #[cfg(not(target_os = "windows"))]
        assert_eq!(gap.kind, SourceCoverageKind::Unsupported);
        #[cfg(target_os = "windows")]
        assert_eq!(
            gap.kind,
            if crate::elevation::current_elevation_state().is_elevated {
                SourceCoverageKind::Missing
            } else {
                SourceCoverageKind::AccessDenied
            }
        );
    }

    #[test]
    fn source_manifest_wildcards_are_case_insensitive_and_deterministic() {
        let root = std::env::temp_dir().join(format!(
            "cmtrace-event-source-wildcard-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create source tree");
        std::fs::write(root.join("Archive-Application.EVTX"), b"archive").expect("write archive");
        std::fs::write(root.join("Application.evtx"), b"application").expect("write app");
        std::fs::write(root.join("readme.txt"), b"ignored").expect("write text");

        let pattern = root.join("*.evtx").to_string_lossy().to_string();
        let manifest = build_source_manifest(&[pattern]).expect("build wildcard manifest");

        #[cfg(target_os = "windows")]
        {
            assert!(manifest
                .entries
                .iter()
                .any(|entry| entry.path.ends_with("Application.evtx")));
            assert!(
                manifest.entries.iter().any(|entry| entry.path.contains("Archive-"))
                    || manifest.coverage.iter().any(|coverage| {
                        matches!(coverage, SourceCoverage { kind: SourceCoverageKind::AccessDenied, path, .. } if path.contains("Archive-"))
                    })
            );
        }
        #[cfg(not(target_os = "windows"))]
        {
            assert_eq!(manifest.entries.len(), 1);
            assert!(manifest
                .entries
                .iter()
                .all(|entry| entry.kind == EventLogSourceKind::Wildcard));
            assert!(manifest.coverage.iter().any(|coverage| matches!(
                coverage,
                SourceCoverage { kind: SourceCoverageKind::Unsupported, path, reason, .. }
                    if path.contains("Archive-") && reason.contains("archived event-log")
            )));
        }

        std::fs::remove_dir_all(root).expect("remove source tree");
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn source_manifest_reports_vss_as_unsupported_on_non_windows() {
        let manifest = build_source_manifest(&[
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Windows\System32\winevt\Logs\Application.evtx"
                .to_string(),
        ])
        .expect("build vss manifest");

        #[cfg(not(target_os = "windows"))]
        {
            assert!(manifest.entries.is_empty());
            assert_eq!(manifest.coverage.len(), 1);
            assert!(matches!(
                manifest.coverage[0],
                SourceCoverage {
                    kind: SourceCoverageKind::Unsupported,
                    ..
                }
            ));
        }
    }
    #[cfg(target_os = "windows")]
    #[test]
    fn elevated_vss_manifest_does_not_walk_device_ancestors() {
        let path = r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Windows\System32\winevt\Logs\Application.evtx";
        let validated = validate_source_manifest(&EventLogSourceManifest {
            entries: vec![EventLogSource {
                source_id: "vss".to_string(),
                path: path.to_string(),
                kind: EventLogSourceKind::Vss,
            }],
            coverage: Vec::new(),
        });

        if crate::elevation::current_elevation_state().is_elevated {
            assert_eq!(validated.coverage, Vec::new());
            assert_eq!(validated.entries.len(), 1);
            assert_eq!(validated.entries[0].kind, EventLogSourceKind::Vss);
        } else {
            assert!(validated.entries.is_empty());
            assert!(matches!(
                validated.coverage.as_slice(),
                [SourceCoverage { kind: SourceCoverageKind::AccessDenied, path: covered, .. }] if covered == path
            ));
        }
    }
    #[cfg(not(target_os = "windows"))]
    #[test]
    fn archive_selection_preserves_vss_platform_coverage() {
        let manifest = build_source_manifest_for_selections(&[EventLogSourceSelection {
            path: r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Windows\System32\winevt\Logs\Application.evtx"
                .to_string(),
            kind: EventLogSourceKind::Archive,
        }])
        .expect("build archive-tagged vss manifest");

        assert!(manifest.entries.is_empty());
        assert!(manifest.coverage.iter().any(|coverage| {
            matches!(coverage, SourceCoverage { kind: SourceCoverageKind::Unsupported, path, .. }
                if path.contains("HarddiskVolumeShadowCopy1"))
        }));
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn vss_archive_named_file_keeps_vss_platform_reason() {
        let path = r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Windows\System32\winevt\Logs\Archive-Application-2026-08-19-21-00-00.evtx";
        let manifest = build_source_manifest(&[path.to_string()]).expect("build vss manifest");

        assert!(manifest.entries.is_empty());
        assert!(manifest.coverage.iter().any(|coverage| matches!(
            coverage,
            SourceCoverage { kind: SourceCoverageKind::Unsupported, path: covered, reason, .. }
                if covered == path
                    && reason.contains("VSS event-log")
                    && !reason.contains("archived event-log")
        )));
    }

    #[test]
    fn named_event_data_becomes_named_fields() {
        let fields = fields_of(
            r#"<Event><EventData>
                 <Data Name="SubjectUserName">SYSTEM</Data>
                 <Data Name="TargetLogonId">0x3e7</Data>
               </EventData></Event>"#,
        );
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].name, "SubjectUserName");
        assert_eq!(fields[0].value, "SYSTEM");
        assert_eq!(fields[1].name, "TargetLogonId");
    }

    #[test]
    fn an_empty_data_element_is_dropped_rather_than_shown_blank() {
        let fields = fields_of(
            r#"<Event><EventData>
                 <Data Name="Present">yes</Data>
                 <Data Name="Absent"></Data>
               </EventData></Event>"#,
        );
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].name, "Present");
    }

    #[test]
    fn unnamed_data_is_numbered_from_one_to_match_insertion_order() {
        // Classic providers emit positional Data. Numbering from one lines the fields up with the
        // %1 style references in the provider's message template.
        let fields = fields_of(
            r#"<Event><EventData>
                 <Data>first</Data>
                 <Data>second</Data>
               </EventData></Event>"#,
        );
        assert_eq!(fields[0].name, "Data1");
        assert_eq!(fields[0].value, "first");
        assert_eq!(fields[1].name, "Data2");
        assert_eq!(fields[1].value, "second");
    }

    #[test]
    fn user_data_fields_are_read_through_the_provider_wrapper() {
        // Skipping UserData would leave every classic and trace-backed event with no fields at all.
        let fields = fields_of(
            r#"<Event><UserData>
                 <RuleAndFileData xmlns="http://example">
                   <PolicyName>Enforce</PolicyName>
                   <FilePath>C:\app.exe</FilePath>
                 </RuleAndFileData>
               </UserData></Event>"#,
        );
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].name, "PolicyName");
        assert_eq!(fields[1].value, "C:\\app.exe");
    }

    #[test]
    fn an_empty_field_still_holds_its_insertion_position() {
        // The provider's template addresses fields by position. Dropping the empty one would make
        // %3 resolve to what %4 said, and the rendered description would state it as fact.
        let xml = r#"<Event><EventData>
                 <Data Name="First">alpha</Data>
                 <Data Name="Second"></Data>
                 <Data Name="Third">gamma</Data>
               </EventData></Event>"#;

        assert_eq!(insertions_of(xml), vec!["alpha", "", "gamma"]);
        // The display list still omits the blank, because a column of blanks is noise.
        assert_eq!(
            fields_of(xml)
                .iter()
                .map(|f| f.name.as_str())
                .collect::<Vec<_>>(),
            vec!["First", "Third"]
        );
    }

    #[test]
    fn a_leading_empty_field_does_not_shift_the_rest() {
        let xml = "<Event><EventData><Data></Data><Data>second</Data></EventData></Event>";
        assert_eq!(insertions_of(xml), vec!["", "second"]);
    }

    #[test]
    fn a_positional_label_matches_the_slot_the_template_addresses() {
        // The label is how an operator matches a field against the provider's template. Skipping
        // the count for a blank slot labelled the survivor Data1 while the template calls it %2.
        let xml = "<Event><EventData><Data></Data><Data>second</Data></EventData></Event>";
        let fields = fields_of(xml);
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].name, "Data2");
        assert_eq!(fields[0].value, "second");
    }

    #[test]
    fn insertions_cover_user_data_too() {
        let xml = r#"<Event><UserData><Wrapper>
                 <A>one</A><B></B><C>three</C>
               </Wrapper></UserData></Event>"#;
        assert_eq!(insertions_of(xml), vec!["one", "", "three"]);
    }

    #[test]
    fn a_binary_only_event_keeps_its_value() {
        // Classic providers emit <Binary> with no <Data> at all. Treating a container without
        // <Data> as a set of wrappers descends into <Binary>, finds no children, and drops the
        // only value the event carried.
        let fields = fields_of("<Event><EventData><Binary>DEADBEEF</Binary></EventData></Event>");
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].name, "Binary");
        assert_eq!(fields[0].value, "DEADBEEF");
    }

    #[test]
    fn data_and_binary_together_both_survive() {
        let fields = fields_of(
            r#"<Event><EventData>
                 <Data Name="Reason">timeout</Data>
                 <Binary>00FF</Binary>
               </EventData></Event>"#,
        );
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].name, "Reason");
        assert_eq!(fields[1].name, "Binary");
    }

    #[test]
    fn a_wrapper_and_a_direct_field_can_coexist() {
        // Decided per child rather than per container, so one shape does not suppress the other.
        let fields = fields_of(
            r#"<Event><UserData>
                 <Direct>here</Direct>
                 <Wrapper><Nested>there</Nested></Wrapper>
               </UserData></Event>"#,
        );
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].name, "Direct");
        assert_eq!(fields[1].name, "Nested");
    }

    #[test]
    fn positional_numbering_continues_across_containers() {
        // The %1 style references in a message template are numbered over the whole event, not
        // restarted per container.
        let fields = fields_of(
            r#"<Event>
                 <EventData><Data>one</Data></EventData>
                 <UserData><Data>two</Data></UserData>
               </Event>"#,
        );
        assert_eq!(fields[0].name, "Data1");
        assert_eq!(fields[1].name, "Data2");
    }

    #[test]
    fn control_characters_in_a_value_are_stripped() {
        let fields = fields_of(
            "<Event><EventData><Data Name=\"Path\">C:\\app.exe\r</Data></EventData></Event>",
        );
        assert_eq!(fields[0].value, "C:\\app.exe");
    }

    #[test]
    fn system_identity_comes_off_the_parsed_tree() {
        // The file path used to re-parse a JSON projection as XML, which always failed, leaving
        // every System-derived column empty on an opened file.
        let system = super::super::event_node::extract_system_fields(&parse(
            r#"<Event><System>
                 <Provider Name="Microsoft-Windows-Kernel-General" />
                 <EventID Qualifiers="49152">12</EventID>
                 <Level>2</Level>
                 <TimeCreated SystemTime="2026-08-09T12:00:00.000Z" />
                 <Channel>System</Channel>
                 <Computer>TESTHOST-01</Computer>
                 <Execution ProcessID="4" ThreadID="8" />
               </System></Event>"#,
        ));
        assert_eq!(
            system.provider.as_deref(),
            Some("Microsoft-Windows-Kernel-General")
        );
        // The qualifier is a separate value; the id is still the element text.
        assert_eq!(system.event_id, Some(12));
        assert_eq!(system.level, Some(2));
        assert_eq!(system.channel.as_deref(), Some("System"));
        assert_eq!(system.computer.as_deref(), Some("TESTHOST-01"));
        assert_eq!(system.process_id, Some(4));
        assert_eq!(
            parse_timestamp_to_epoch_ms(system.time_created.as_deref().unwrap_or_default()),
            1_786_276_800_000
        );
    }
    #[test]
    fn system_and_event_data_identity_merge_prefers_system_values() {
        let root = parse(
            r#"<Event>
                <System>
                    <Correlation ActivityID="{system}" RelatedActivityID="{related-system}" />
                </System>
                <EventData>
                    <Data Name="ActivityId">{payload}</Data>
                    <Data Name="RelatedActivityId">{related-payload}</Data>
                    <Data Name="DeviceId">device-1</Data>
                </EventData>
            </Event>"#,
        );
        let system = super::super::event_node::extract_system_fields(&root);
        let identity =
            super::super::event_node::extract_event_identity(&extract_event_data(&root).fields);

        assert_eq!(system.activity_id.as_deref(), Some("{system}"));
        assert_eq!(
            system.related_activity_id.as_deref(),
            Some("{related-system}")
        );
        assert_eq!(identity.activity_id.as_deref(), Some("{payload}"));
        assert_eq!(
            identity.related_activity_id.as_deref(),
            Some("{related-payload}")
        );
        assert_eq!(
            system.activity_id.clone().or(identity.activity_id),
            Some("{system}".to_string())
        );
        assert_eq!(
            system
                .related_activity_id
                .clone()
                .or(identity.related_activity_id),
            Some("{related-system}".to_string())
        );

        let fallback_root = parse(
            r#"<Event><EventData><Data Name="ActivityId">{payload-only}</Data></EventData></Event>"#,
        );
        let fallback_system = super::super::event_node::extract_system_fields(&fallback_root);
        let fallback_identity = super::super::event_node::extract_event_identity(
            &extract_event_data(&fallback_root).fields,
        );

        assert_eq!(
            fallback_system
                .activity_id
                .clone()
                .or(fallback_identity.activity_id),
            Some("{payload-only}".to_string())
        );
    }
}

#[cfg(test)]
mod description_tests {
    use super::*;

    /// Positional insertions, which is what a description template consumes.
    ///
    /// Names are kept in the call sites for readability but are not what the template addresses;
    /// it refers to fields by position, which is why the insertion list carries empties.
    fn insertions(values: &[(&str, &str)]) -> Vec<String> {
        values
            .iter()
            .map(|(_name, value)| value.to_string())
            .collect()
    }

    /// A store with nothing registered, which is the state until an operator loads a database.
    fn empty_store() -> ProviderStore {
        ProviderStore::default()
    }

    /// A store with the databases beside `CMTRACEOPEN_PROVIDER_DB` registered.
    ///
    /// Built per test. A shared one would let these interfere with each other, since registering a
    /// directory replaces whatever was there.
    fn loaded_store() -> ProviderStore {
        let path = std::env::var("CMTRACEOPEN_PROVIDER_DB").expect("database path");
        let directory = std::path::Path::new(&path)
            .parent()
            .expect("database has a parent directory");
        let mut store = ProviderStore::default();
        store.load_directory(directory).expect("databases load");
        store
    }

    #[test]
    fn with_no_database_loaded_it_falls_back_to_the_field_summary() {
        // The common case until an operator loads metadata. Must not fail or blank the message.
        let data = insertions(&[("HRESULT", "0x80180005")]);
        assert!(describe_event(
            &empty_store(),
            "Nobody-Has-This-Provider",
            "Some-Channel",
            1,
            None,
            &data
        )
        .expect("provider lookup succeeds")
        .is_none());
    }

    #[test]
    fn unresolved_provider_insertions_return_structured_coverage() {
        use super::super::provider_db::{write_provider_database, CapturedProviderMetadata};
        use cmtraceopen_parser::provider::{ProviderEvent, ProviderMetadata};
        let directory = std::env::temp_dir().join("cmtraceopen-parser-provider-coverage");
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("provider directory");
        let database = directory.join("provider.db");
        write_provider_database(
            &database,
            &[CapturedProviderMetadata {
                metadata: ProviderMetadata {
                    provider_name: "Coverage-Provider".to_string(),
                    events: vec![ProviderEvent {
                        id: 7,
                        version: 0,
                        description: Some("value %2".to_string()),
                        ..ProviderEvent::default()
                    }],
                    ..ProviderMetadata::default()
                },
                version_key: "coverage-version".to_string(),
            }],
        )
        .expect("write provider database");

        let mut store = ProviderStore::default();
        store
            .load_directory(&directory)
            .expect("load provider database");
        let outcome = describe_event(
            &store,
            "Coverage-Provider",
            "Some-Channel",
            7,
            Some(0),
            &insertions(&[("value", "one")]),
        )
        .expect("provider lookup succeeds")
        .expect("event description exists");

        assert_eq!(
            outcome,
            DescriptionOutcome::MissingInsertions(vec![2]),
            "missing insertion positions must remain structured coverage"
        );
    }

    #[test]
    fn unavailable_channel_metadata_uses_raw_fields_and_emits_provider_coverage() {
        use super::super::provider_db::{write_provider_database, CapturedProviderMetadata};
        use cmtraceopen_parser::provider::{ProviderEvent, ProviderMetadata};

        let directory = tempfile::tempdir().expect("provider directory");
        write_provider_database(
            &directory.path().join("provider.db"),
            &[CapturedProviderMetadata {
                metadata: ProviderMetadata {
                    provider_name: "Channel-Gap".to_string(),
                    events: vec![ProviderEvent {
                        id: 42,
                        version: 0,
                        description: Some("unsafe description %1".to_string()),
                        ..ProviderEvent::default()
                    }],
                    unavailable_categories: ["channels".to_string()].into_iter().collect(),
                    ..ProviderMetadata::default()
                },
                version_key: "channel-gap".to_string(),
            }],
        )
        .expect("write provider database");
        let mut store = ProviderStore::default();
        store
            .load_directory(directory.path())
            .expect("load provider database");
        let fields = vec![EvtxField {
            name: "Value".to_string(),
            value: "raw evidence".to_string(),
        }];

        let (message, gap) = resolve_event_message(
            describe_event(
                &store,
                "Channel-Gap",
                "Channel-Gap/Operational",
                42,
                Some(0),
                &insertions(&[("Value", "raw evidence")]),
            ),
            "coverage.evtx",
            91,
            "Channel-Gap",
            42,
            None,
            &fields,
        );
        let gap = gap.expect("unavailable channel metadata emits provider coverage");

        assert_eq!(message, "Value: raw evidence");
        assert_eq!(gap.kind, EvtxCoverageGapKind::Provider);
        assert_eq!(gap.event_record_id, Some(91));
        assert_eq!(gap.event_record_id_text.as_deref(), Some("91"));
        assert!(gap.reason.contains("channel metadata is unavailable"));
        assert!(gap.reason.contains("Channel-Gap/Operational"));
    }

    #[test]
    fn exact_channel_metadata_renders_without_an_unavailable_sibling_gap() {
        use super::super::provider_db::{write_provider_database, CapturedProviderMetadata};
        use cmtraceopen_parser::provider::{ProviderEvent, ProviderMetadata};

        let directory = tempfile::tempdir().expect("provider directory");
        let event = |description: &str, log_name: Option<&str>| ProviderEvent {
            id: 42,
            version: 0,
            description: Some(description.to_string()),
            log_name: log_name.map(str::to_string),
            ..ProviderEvent::default()
        };
        write_provider_database(
            &directory.path().join("provider.db"),
            &[
                CapturedProviderMetadata {
                    metadata: ProviderMetadata {
                        provider_name: "Channel-Coverage".to_string(),
                        events: vec![event("unsafe newer %1", None)],
                        unavailable_categories: ["channels".to_string()].into_iter().collect(),
                        source_os_build: Some(26200),
                        ..ProviderMetadata::default()
                    },
                    version_key: "newer-ambiguous".to_string(),
                },
                CapturedProviderMetadata {
                    metadata: ProviderMetadata {
                        provider_name: "Channel-Coverage".to_string(),
                        events: vec![event(
                            "exact description %1",
                            Some("Channel-Coverage/Operational"),
                        )],
                        source_os_build: Some(26100),
                        ..ProviderMetadata::default()
                    },
                    version_key: "older-exact".to_string(),
                },
            ],
        )
        .expect("write provider database");
        let mut store = ProviderStore::default();
        store
            .load_directory(directory.path())
            .expect("load provider database");
        let fields = vec![EvtxField {
            name: "Value".to_string(),
            value: "raw evidence".to_string(),
        }];
        let (message, gap) = resolve_event_message(
            describe_event(
                &store,
                "Channel-Coverage",
                "Channel-Coverage/Operational",
                42,
                Some(0),
                &insertions(&[("Value", "raw evidence")]),
            ),
            "coverage.evtx",
            92,
            "Channel-Coverage",
            42,
            None,
            &fields,
        );

        assert_eq!(message, "exact description raw evidence");
        assert!(gap.is_none(), "exact channel metadata must not emit a gap");
    }

    #[test]
    #[ignore = "requires a real provider database via CMTRACEOPEN_PROVIDER_DB"]
    fn an_unknown_event_id_falls_back_rather_than_inventing_a_description() {
        // Needs a store that actually holds the provider.
        let store = loaded_store();
        let data = insertions(&[("X", "1")]);
        assert!(
            describe_event(
                &store,
                "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider",
                "Admin",
                999_999,
                None,
                &data
            )
            .expect("provider lookup succeeds")
            .is_none(),
            "a provider that is loaded but does not define this id must fall back"
        );
    }
    #[test]
    #[ignore = "requires a real provider database via CMTRACEOPEN_PROVIDER_DB"]
    fn a_loaded_database_renders_a_real_provider_description() {
        // The whole chain: SQLite on disk, gzip payload, provider metadata, insertion rendering.
        let store = loaded_store();

        let provider = "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider";
        let metadata = store
            .provider(provider)
            .expect("provider lookup succeeds")
            .expect("the MDM provider is present in the captured database");
        let channel = metadata
            .events
            .iter()
            .find(|event| event.id == 2)
            .and_then(|event| event.log_name.as_deref())
            .expect("event 2 has a captured channel")
            .to_string();
        let data = insertions(&[("HRESULT", "0x80180005")]);
        let described = describe_event(&store, provider, &channel, 2, None, &data)
            .expect("the MDM provider lookup succeeds")
            .expect("the MDM provider defines event 2");
        let DescriptionOutcome::Rendered(described) = described else {
            panic!("provider description should render completely");
        };

        println!("rendered: {described}");
        assert!(described.contains("0x80180005"), "{described}");
        assert!(!described.contains("%1"), "{described}");
        assert!(
            described.len() > "0x80180005".len(),
            "a description should be a sentence, not just the value: {described}"
        );
    }

    #[test]
    #[ignore = "requires a real provider database via CMTRACEOPEN_PROVIDER_DB"]
    fn an_event_the_database_does_not_cover_still_falls_back() {
        let store = loaded_store();

        // A provider that genuinely is not in a Windows capture.
        assert!(describe_event(
            &store,
            "Definitely-Not-A-Real-Provider",
            "Admin",
            1,
            None,
            &insertions(&[("a", "b")]),
        )
        .expect("provider lookup succeeds")
        .is_none());
    }
}
