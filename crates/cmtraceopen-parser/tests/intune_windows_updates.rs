//! Fixture matrix for `intune::device::windows::updates` (issue #365).
//!
//! Every scenario is a directory holding a `manifest.json` describing which
//! artifacts were captured, an `evidence/` tree, and an `expected.json` stating
//! the contract the reduction must satisfy. The expectations are written out
//! rather than snapshotted so a reviewer can see what each scenario asserts and
//! why.
//!
//! Beyond the per-scenario expectations, three corpus-wide invariants are
//! asserted against every scenario. They are the ones issue #365 exists to
//! protect:
//!
//! 1. **Chain separation.** A finding under `…/update/…` cites only evidence the
//!    Windows Update client produced (or a supplemental line already tied to a
//!    client-backed transaction). A finding under `…/policy/…` cites only policy
//!    evidence. Neither may borrow the other's citations.
//! 2. **Every finding is backed.** Evidence or a coverage gap, never neither.
//! 3. **The default export leaks nothing.** No policy value and no file path
//!    survives redaction, and the projection is byte-stable.
//!
//! The shared harness in `tests/support/` validates everything the corpora of
//! epic #356 have in common: the manifest envelope, byte-count truth,
//! file/manifest closure, the synthetic marker, and the privacy scan.

mod support;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use cmtraceopen_parser::intune::device::windows::updates::{
    analyze_update_bundle, derive_findings, redacted_export_projection, PolicyChainState,
    PolicySignal, SupplementalLogKind, UpdateChainState, UpdateEvidenceBundle, UpdatePhase,
    UpdateSnapshot, UpdateSource, UpdateSupplementalLog, UpdateTransactionState,
    UpdateWorkloadOwner, EVIDENCE_FINDING_PREFIX, POLICY_FINDING_PREFIX, REDACTED,
    UPDATE_FINDING_PREFIX,
};
use cmtraceopen_parser::intune::evidence::IntuneTimestampKind;
use cmtraceopen_parser::intune::evidence::{
    IntuneAccessState, IntuneArtifactCoverage, IntuneArtifactStatus, IntuneErrorCode,
    IntuneEvidenceRef, IntuneFindingConfidence, IntuneNamedValue, IntuneObservationContext,
    IntuneParseState, IntuneProvenance, IntuneSensitivity, IntuneSourceKind,
};
use serde_json::Value;
use support::{corpus_root, load_json, mutated, scenario_names, validate_scenario, Failures};

/// The corpus this leaf owns.
const CORPUS: &str = "device/windows/updates";

/// Every scenario the issue's fixture matrix requires, pinned so a deleted or
/// renamed directory fails loudly instead of silently shrinking the matrix.
const SCENARIOS: [&str; 19] = [
    "co-management-workload-not-owned-by-intune",
    "conflicting-policy-sources",
    "contradictory-order-with-unreadable-artifact",
    "csp-policy-delivery-failure",
    "download-failure",
    "effective-wsus-source-when-wufb-expected",
    "event-only-partial-bundle",
    "install-failure-with-servicing-corroboration",
    "local-success-stale-service-report",
    "maintenance-deadline-deferral",
    "policy-applied-no-applicable-update",
    "policy-applied-update-installed-no-observed-restart",
    "privacy-safe-deterministic-export",
    "reboot-pending",
    "report-only-partial-bundle",
    "rotation-multiline-supplemental-log",
    "same-time-unrelated-kbs-kept-separate",
    "scan-failure",
    "unknown-windows-event-schema",
];

/// Capture states whose bytes are fed to the analyzer.
///
/// `parseFailed` is deliberately excluded: the artifact was collected and could
/// not be interpreted, so feeding it would be claiming a parse the fixture says
/// did not happen. It still contributes a coverage entry.
const FEEDABLE: [&str; 2] = ["captured", "capped"];

fn scenario_root(scenario: &str) -> PathBuf {
    corpus_root(CORPUS).join(scenario)
}

// ── Bundle construction ─────────────────────────────────────────────────────

/// Build the analyzer's input from a scenario's manifest and evidence tree.
///
/// The manifest is the single source of truth for what was captured; nothing is
/// inferred from the file system. Coverage is derived from the declared capture
/// states, which is what makes the harness's capture-state/coverage binding a
/// real check on the analyzer rather than on the fixture alone.
fn build_bundle(scenario: &str, manifest: &Value) -> UpdateEvidenceBundle {
    let root = scenario_root(scenario);
    let mut bundle = UpdateEvidenceBundle {
        generated_at_utc: manifest["generatedAtUtc"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        ..Default::default()
    };

    for artifact in manifest["artifacts"].as_array().expect("artifacts array") {
        let artifact_id = artifact["artifactId"].as_str().expect("artifactId");
        let capture_state = artifact["captureState"].as_str().expect("captureState");

        bundle.coverage.push(IntuneArtifactCoverage {
            artifact_id: artifact_id.to_owned(),
            family: artifact["family"].as_str().unwrap_or_default().to_owned(),
            status: coverage_status(capture_state),
            detail: artifact["detail"].as_str().map(str::to_owned),
            observed_at_utc: artifact["capturedUtc"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            evidence: Vec::new(),
        });

        if !FEEDABLE.contains(&capture_state) {
            continue;
        }
        let Some(relative) = artifact["relativePath"].as_str() else {
            continue;
        };
        let Some(payload_kind) = artifact["payloadKind"].as_str() else {
            continue;
        };
        let path = root.join(relative);

        match payload_kind {
            "supplementalLog" => bundle.supplemental_logs.push(supplemental_log(
                artifact,
                artifact_id,
                &path,
                capture_state,
            )),
            "events" => extend(&mut bundle.events, &path, "events"),
            "settingReports" => extend(&mut bundle.setting_reports, &path, "settingReports"),
            "registryFacts" => extend(&mut bundle.registry_facts, &path, "registryFacts"),
            "serviceReports" => extend(&mut bundle.service_reports, &path, "serviceReports"),
            "deviceFacts" => {
                bundle.device = serde_json::from_value(load_json(&path)["device"].clone())
                    .unwrap_or_else(|error| {
                        panic!(
                            "{}: device facts do not deserialize: {error}",
                            path.display()
                        )
                    });
            }
            other => panic!("{scenario}/{artifact_id}: unknown payloadKind {other:?}"),
        }
    }

    bundle
}

fn extend<T: serde::de::DeserializeOwned>(target: &mut Vec<T>, path: &Path, key: &str) {
    let rows: Vec<T> = serde_json::from_value(load_json(path)[key].clone())
        .unwrap_or_else(|error| panic!("{}: {key} do not deserialize: {error}", path.display()));
    target.extend(rows);
}

/// A supplemental log's observation context is derived from its manifest entry.
///
/// Hand-writing a context per log file would duplicate what the manifest already
/// states, and the two would drift.
fn supplemental_log(
    artifact: &Value,
    artifact_id: &str,
    path: &Path,
    capture_state: &str,
) -> UpdateSupplementalLog {
    let kind: SupplementalLogKind = serde_json::from_value(artifact["supplementalKind"].clone())
        .unwrap_or_else(|error| panic!("{artifact_id}: supplementalKind is required: {error}"));

    UpdateSupplementalLog {
        context: IntuneObservationContext {
            evidence_ref: IntuneEvidenceRef {
                evidence_id: artifact_id.to_owned(),
                source_artifact_id: artifact_id.to_owned(),
            },
            provenance: IntuneProvenance {
                source_kind: IntuneSourceKind::PlainTextLog,
                source_artifact_id: artifact_id.to_owned(),
                file_path: artifact["sanitizedSourcePath"].as_str().map(str::to_owned),
                line_number: None,
                record_number: None,
                registry: None,
                event: None,
            },
            source_timestamp: None,
            observed_at_utc: artifact["capturedUtc"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            sensitivity: IntuneSensitivity::Sensitive,
            parse_state: IntuneParseState::Parsed,
            access_state: if capture_state == "capped" {
                IntuneAccessState::Capped
            } else {
                IntuneAccessState::Available
            },
        },
        kind,
        content: std::fs::read_to_string(path)
            .unwrap_or_else(|error| panic!("{} is readable: {error}", path.display())),
    }
}

fn coverage_status(capture_state: &str) -> IntuneArtifactStatus {
    match capture_state {
        "captured" => IntuneArtifactStatus::Available,
        "capped" => IntuneArtifactStatus::Capped,
        "absent" => IntuneArtifactStatus::Missing,
        "accessDenied" => IntuneArtifactStatus::PermissionDenied,
        "skipped" => IntuneArtifactStatus::Skipped,
        "unsupported" => IntuneArtifactStatus::Unsupported,
        "parseFailed" => IntuneArtifactStatus::ParseFailed,
        other => panic!("unknown captureState {other:?}"),
    }
}

fn analyze(scenario: &str) -> (UpdateSnapshot, Value, Value) {
    let root = scenario_root(scenario);
    let manifest = load_json(&root.join("manifest.json"));
    let expected = load_json(&root.join("expected.json"));
    let snapshot = analyze_update_bundle(&build_bundle(scenario, &manifest));
    (snapshot, manifest, expected)
}

// ── Corpus contract ─────────────────────────────────────────────────────────

#[test]
fn the_corpus_holds_exactly_the_required_fixture_matrix() {
    assert_eq!(
        scenario_names(&corpus_root(CORPUS)),
        SCENARIOS
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>(),
        "the fixture matrix of issue #365 is pinned; add or remove a scenario in both places"
    );
}

#[test]
fn every_scenario_satisfies_the_shared_fixture_contract() {
    let mut failures = Failures::new();
    for scenario in SCENARIOS {
        let root = scenario_root(scenario);
        failures.absorb(validate_scenario(
            scenario,
            &root,
            &load_json(&root.join("manifest.json")),
            &load_json(&root.join("expected.json")),
        ));
    }
    failures.assert_empty("intune windows updates corpus");
}

#[test]
fn a_corrupted_byte_count_is_still_rejected_in_this_corpus() {
    // Proof that the shared validator is actually running against this corpus
    // rather than passing vacuously.
    let scenario = "scan-failure";
    let root = scenario_root(scenario);
    let manifest = load_json(&root.join("manifest.json"));
    let expected = load_json(&root.join("expected.json"));
    let failures = validate_scenario(
        scenario,
        &root,
        &mutated(&manifest, "/artifacts/0/bytesCopied", serde_json::json!(1)),
        &expected,
    );
    assert!(
        failures
            .entries()
            .iter()
            .any(|entry| entry.contains("bytesCopied")),
        "expected a bytesCopied failure, got {:?}",
        failures.entries()
    );
}

// ── Per-scenario expectations ───────────────────────────────────────────────

#[test]
fn every_scenario_reduces_to_its_stated_contract() {
    for scenario in SCENARIOS {
        let (snapshot, _, expected) = analyze(scenario);
        let actual = serde_json::to_value(&snapshot).expect("snapshot serializes");

        assert_policy_chain(scenario, &actual, &expected["policyChain"]);
        assert_update_chain(scenario, &actual, &expected["updateChain"]);

        assert_eq!(
            actual["linkage"]["state"], expected["linkage"]["state"],
            "{scenario}: chain linkage state"
        );
        for field in ["unmappedEventIds", "unknownProviderEvents"] {
            assert_eq!(
                actual["inputCoverage"][field], expected["inputCoverage"][field],
                "{scenario}: inputCoverage.{field}"
            );
        }
        assert_coverage(scenario, &actual, &expected);
        assert_findings(scenario, &actual, &expected);
    }
}

fn assert_policy_chain(scenario: &str, actual: &Value, expected: &Value) {
    let chain = &actual["policyChain"];
    assert_eq!(
        chain["state"], expected["state"],
        "{scenario}: policy state"
    );
    assert_eq!(
        chain["workloadOwner"], expected["workloadOwner"],
        "{scenario}: workload owner"
    );
    assert_eq!(
        chain["conflicts"].as_array().expect("conflicts").len() as u64,
        expected["conflictCount"].as_u64().expect("conflictCount"),
        "{scenario}: conflict count"
    );
    for field in ["expected", "configured", "scanned", "matchesExpectation"] {
        // A `None` on the Rust side is skipped in the serialized form, so an
        // absent key and a JSON null both mean "not known".
        let observed = chain["effectiveSource"].get(field).unwrap_or(&Value::Null);
        let want = expected["effectiveSource"]
            .get(field)
            .unwrap_or(&Value::Null);
        assert_eq!(observed, want, "{scenario}: effectiveSource.{field}");
    }
}

fn assert_update_chain(scenario: &str, actual: &Value, expected: &Value) {
    let chain = &actual["updateChain"];
    assert_eq!(
        chain["state"], expected["state"],
        "{scenario}: update state"
    );
    assert_eq!(
        chain.get("rebootPending").unwrap_or(&Value::Null),
        expected.get("rebootPending").unwrap_or(&Value::Null),
        "{scenario}: rebootPending"
    );
    assert_eq!(
        chain["unkeyedObservations"].as_array().unwrap().len() as u64,
        expected["unkeyedObservationCount"].as_u64().unwrap(),
        "{scenario}: unkeyed observation count"
    );

    let transactions = chain["transactions"].as_array().expect("transactions");
    let want = expected["transactions"].as_array().expect("transactions");
    assert_eq!(
        transactions.len(),
        want.len(),
        "{scenario}: transaction count, got keys {:?}",
        transactions.iter().map(|t| &t["key"]).collect::<Vec<_>>()
    );

    for (index, (transaction, want)) in transactions.iter().zip(want).enumerate() {
        let at = format!("{scenario}[{index}]");
        assert_eq!(
            transaction_label(transaction),
            want["key"].as_str().unwrap_or_default(),
            "{at}: transaction key"
        );
        assert_eq!(transaction["state"], want["state"], "{at}: state");
        assert_eq!(
            transaction["confidence"], want["confidence"],
            "{at}: confidence"
        );
        assert_eq!(
            transaction["orderContradiction"].as_bool().unwrap_or(false),
            want["orderContradiction"].as_bool().unwrap_or(false),
            "{at}: orderContradiction"
        );
        assert_eq!(
            transaction.get("serviceState").unwrap_or(&Value::Null),
            want.get("serviceState").unwrap_or(&Value::Null),
            "{at}: serviceState"
        );
        let corroborated = transaction
            .get("corroboratingEvidence")
            .and_then(Value::as_array)
            .is_some_and(|items| !items.is_empty());
        assert_eq!(
            corroborated,
            want["corroborated"].as_bool().unwrap_or(false),
            "{at}: corroborated"
        );

        // A transaction that reached a terminal state must cite the update
        // client. Only `insufficientEvidence` may have nothing to cite.
        if transaction["state"] != "insufficientEvidence" {
            assert!(
                !transaction["evidence"].as_array().unwrap().is_empty(),
                "{at}: a terminal transaction must cite update-client evidence"
            );
        }
    }
}

/// Rebuild the human label the analyzer uses in finding ids, from the key.
fn transaction_label(transaction: &Value) -> String {
    let key = &transaction["key"];
    let revision = key.get("revision").and_then(Value::as_str);
    let primary = key
        .get("kbArticle")
        .and_then(Value::as_str)
        .or_else(|| key.get("updateId").and_then(Value::as_str));
    match (primary, revision) {
        (Some(id), Some(revision)) => format!("{id}.{revision}"),
        (Some(id), None) => id.to_owned(),
        (None, _) => "unidentified".to_owned(),
    }
}

fn assert_coverage(scenario: &str, actual: &Value, expected: &Value) {
    let observed: Vec<(String, String)> = actual["coverage"]
        .as_array()
        .expect("coverage")
        .iter()
        .map(|entry| {
            (
                entry["artifactId"].as_str().unwrap_or_default().to_owned(),
                entry["status"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    let want: Vec<(String, String)> = expected["coverage"]
        .as_array()
        .expect("coverage")
        .iter()
        .map(|entry| {
            (
                entry["artifactId"].as_str().unwrap_or_default().to_owned(),
                entry["status"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    let mut want_sorted = want;
    want_sorted.sort();
    assert_eq!(observed, want_sorted, "{scenario}: coverage");
}

fn assert_findings(scenario: &str, actual: &Value, expected: &Value) {
    let findings = actual["findings"].as_array().expect("findings");
    let want = expected["findings"].as_array().expect("findings");

    assert_eq!(
        findings
            .iter()
            .map(|finding| finding["findingId"].as_str().unwrap_or_default())
            .collect::<Vec<_>>(),
        want.iter()
            .map(|finding| finding["findingId"].as_str().unwrap_or_default())
            .collect::<Vec<_>>(),
        "{scenario}: finding ids, in derivation order"
    );

    for (finding, want) in findings.iter().zip(want) {
        let id = finding["findingId"].as_str().unwrap_or_default();
        assert_eq!(
            finding["severity"], want["severity"],
            "{scenario}/{id}: severity"
        );
        assert_eq!(
            finding["confidence"], want["confidence"],
            "{scenario}/{id}: confidence"
        );
        assert_eq!(
            finding["evidence"], want["evidence"],
            "{scenario}/{id}: cited evidence"
        );
        assert_eq!(
            finding["coverageGapIds"], want["coverageGapIds"],
            "{scenario}/{id}: cited coverage gaps"
        );
    }
}

// ── Corpus-wide invariants ──────────────────────────────────────────────────

#[test]
fn no_finding_is_an_uncited_assertion() {
    for scenario in SCENARIOS {
        let (snapshot, _, _) = analyze(scenario);
        for finding in &snapshot.findings {
            assert!(
                finding.is_evidence_backed(),
                "{scenario}: finding {} cites neither evidence nor a coverage gap",
                finding.finding_id
            );
        }
    }
}

/// The central correctness constraint of issue #365.
///
/// An execution claim may cite only what the Windows Update client produced, or
/// a supplemental line that is already attached to a client-backed transaction.
/// A policy record can never appear in that citation list, which is what makes
/// "the update failed" structurally unable to become "Intune failed to deliver".
#[test]
fn update_execution_findings_never_cite_policy_evidence() {
    for scenario in SCENARIOS {
        let (snapshot, _, _) = analyze(scenario);

        let policy_ids: BTreeSet<&str> = snapshot
            .policy_chain
            .observations
            .iter()
            .map(|observation| observation.context.evidence_ref.evidence_id.as_str())
            .collect();
        let update_ids: BTreeSet<&str> = snapshot
            .update_chain
            .evidence
            .iter()
            .map(|reference| reference.evidence_id.as_str())
            .chain(
                snapshot
                    .update_chain
                    .transactions
                    .iter()
                    .flat_map(|transaction| {
                        transaction
                            .corroborating_evidence
                            .iter()
                            .chain(transaction.service_evidence.iter())
                    })
                    .map(|reference| reference.evidence_id.as_str()),
            )
            .collect();

        for finding in &snapshot.findings {
            if !finding.finding_id.starts_with(UPDATE_FINDING_PREFIX) {
                continue;
            }
            assert!(
                !finding.evidence.is_empty(),
                "{scenario}: {} makes an execution claim with no citation",
                finding.finding_id
            );
            for reference in &finding.evidence {
                let id = reference.evidence_id.as_str();
                assert!(
                    update_ids.contains(id),
                    "{scenario}: {} cites {id}, which the update chain never produced",
                    finding.finding_id
                );
                assert!(
                    !policy_ids.contains(id),
                    "{scenario}: {} cites policy evidence {id}",
                    finding.finding_id
                );
            }
        }
    }
}

/// The mirror invariant: a policy claim may not rest on update-client records.
///
/// The single sanctioned exception is the effective-source finding, which is a
/// statement about the one identifier both chains genuinely refer to.
#[test]
fn policy_findings_never_rest_on_update_client_evidence() {
    let source_finding = format!("{POLICY_FINDING_PREFIX}/effective-source-mismatch");

    for scenario in SCENARIOS {
        let (snapshot, _, _) = analyze(scenario);

        let mut policy_ids: BTreeSet<&str> = snapshot
            .policy_chain
            .observations
            .iter()
            .map(|observation| observation.context.evidence_ref.evidence_id.as_str())
            .collect();
        if let Some(context) = snapshot.device.context.as_ref() {
            policy_ids.insert(context.evidence_ref.evidence_id.as_str());
        }

        for finding in &snapshot.findings {
            if !finding.finding_id.starts_with(POLICY_FINDING_PREFIX)
                || finding.finding_id == source_finding
            {
                continue;
            }
            for reference in &finding.evidence {
                assert!(
                    policy_ids.contains(reference.evidence_id.as_str()),
                    "{scenario}: {} cites {}, which is not policy evidence",
                    finding.finding_id,
                    reference.evidence_id
                );
            }
        }
    }
}

#[test]
fn a_terminal_update_state_is_never_read_from_supplemental_evidence_alone() {
    for scenario in SCENARIOS {
        let (snapshot, _, _) = analyze(scenario);
        for transaction in &snapshot.update_chain.transactions {
            if transaction.evidence.is_empty() {
                assert_eq!(
                    serde_json::to_value(transaction.state).unwrap(),
                    Value::String("insufficientEvidence".to_owned()),
                    "{scenario}: {} reached a terminal state on supplemental evidence alone",
                    transaction.key.label()
                );
            }
        }
    }
}

#[test]
fn every_finding_id_uses_a_documented_prefix() {
    for scenario in SCENARIOS {
        let (snapshot, _, _) = analyze(scenario);
        for finding in &snapshot.findings {
            assert!(
                finding.finding_id.starts_with(POLICY_FINDING_PREFIX)
                    || finding.finding_id.starts_with(UPDATE_FINDING_PREFIX)
                    || finding.finding_id.starts_with(EVIDENCE_FINDING_PREFIX),
                "{scenario}: finding id {} uses an undocumented prefix",
                finding.finding_id
            );
        }
    }
}

// ── Serialized shape ────────────────────────────────────────────────────────

#[test]
fn the_serialized_snapshot_keeps_its_documented_camel_case_shape() {
    // Pins the wire contract without a whole-document golden that would churn on
    // every fixture edit. New fields must be additive, so this asserts the
    // documented keys are present, not that no others are.
    let (snapshot, _, _) = analyze("policy-applied-update-installed-no-observed-restart");
    let value = serde_json::to_value(&snapshot).expect("snapshot serializes");

    for key in [
        "schemaVersion",
        "generatedAtUtc",
        "device",
        "policyChain",
        "updateChain",
        "linkage",
        "inputCoverage",
        "coverage",
        "findings",
    ] {
        assert!(value.get(key).is_some(), "snapshot is missing key {key:?}");
    }
    for key in [
        "state",
        "workloadOwner",
        "effectiveSource",
        "observations",
        "conflicts",
        "evidence",
        "confidence",
    ] {
        assert!(
            value["policyChain"].get(key).is_some(),
            "policyChain is missing key {key:?}"
        );
    }
    for key in ["state", "transactions", "unkeyedObservations", "evidence"] {
        assert!(
            value["updateChain"].get(key).is_some(),
            "updateChain is missing key {key:?}"
        );
    }
    assert_eq!(value["schemaVersion"], 1);
}

// ── Redacted export ─────────────────────────────────────────────────────────

#[test]
fn the_default_export_carries_no_policy_value_and_no_file_path() {
    for scenario in SCENARIOS {
        let (snapshot, _, _) = analyze(scenario);
        let exported = redacted_export_projection(&snapshot);

        for observation in &exported.policy_chain.observations {
            if let Some(value) = &observation.value {
                assert_eq!(
                    value, REDACTED,
                    "{scenario}: a policy value survived the export"
                );
            }
            assert!(
                observation.context.provenance.file_path.is_none(),
                "{scenario}: a file path survived the export"
            );
        }
        for observation in &exported.update_chain.unkeyed_observations {
            assert!(
                observation.context.provenance.file_path.is_none(),
                "{scenario}: a file path survived the export"
            );
        }
        if let Some(context) = exported.device.context.as_ref() {
            assert!(
                context.provenance.file_path.is_none(),
                "{scenario}: a device-fact file path survived the export"
            );
        }
    }
}

#[test]
fn the_export_removes_the_tenant_shaped_values_the_privacy_scenario_plants() {
    let scenario = "privacy-safe-deterministic-export";
    let (snapshot, _, _) = analyze(scenario);

    let raw = serde_json::to_string(&snapshot).expect("snapshot serializes");
    assert!(
        raw.contains("wsus.example.invalid"),
        "{scenario} must plant a tenant-shaped value for the export to remove"
    );

    let exported =
        serde_json::to_string(&redacted_export_projection(&snapshot)).expect("export serializes");
    assert!(
        !exported.contains("wsus.example.invalid"),
        "{scenario}: the planted value survived the export"
    );
    assert!(
        !exported.contains("Contoso Synthetic"),
        "{scenario}: a tenant display name survived the export"
    );
    // Microsoft-defined identifiers name no one and must survive, or the export
    // stops being diagnosable.
    assert!(
        exported.contains("aaaaaaaa-0000-0000-0000-000000000012"),
        "{scenario}: the update identity must survive the export"
    );
}

#[test]
fn the_export_is_a_pure_function_of_the_snapshot() {
    for scenario in SCENARIOS {
        let (snapshot, _, _) = analyze(scenario);
        let first = serde_json::to_string(&redacted_export_projection(&snapshot)).unwrap();
        let second = serde_json::to_string(&redacted_export_projection(&snapshot)).unwrap();
        assert_eq!(first, second, "{scenario}: export is not deterministic");
    }
}

#[test]
fn re_reducing_the_same_bundle_produces_the_same_snapshot() {
    for scenario in SCENARIOS {
        let root = scenario_root(scenario);
        let manifest = load_json(&root.join("manifest.json"));
        let bundle = build_bundle(scenario, &manifest);
        let first = serde_json::to_string(&analyze_update_bundle(&bundle)).unwrap();
        let second = serde_json::to_string(&analyze_update_bundle(&bundle)).unwrap();
        assert_eq!(first, second, "{scenario}: reduction is not deterministic");
    }
}

/// A record the adapter could not parse, or read without permission, is a
/// coverage state rather than a reading.
///
/// An earlier revision of this leaf classified such records like any other, so a
/// malformed, access-denied install could establish an `Installed` transaction
/// at High confidence. The excluded records stay visible instead of vanishing:
/// the snapshot counts them under its input coverage.
#[test]
fn a_record_that_could_not_be_read_never_establishes_a_state() {
    let scenario = "policy-applied-update-installed-no-observed-restart";
    let root = scenario_root(scenario);
    let manifest = load_json(&root.join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    assert!(
        !bundle.events.is_empty(),
        "{scenario}: this test needs client events to exclude"
    );
    for event in &mut bundle.events {
        event.context.parse_state = IntuneParseState::Malformed;
        event.context.access_state = IntuneAccessState::PermissionDenied;
    }

    let snapshot = analyze_update_bundle(&bundle);
    assert_eq!(
        snapshot.update_chain.state,
        UpdateChainState::NotObserved,
        "{scenario}: unreadable records must not establish an update state"
    );
    assert!(
        snapshot.input_coverage.unusable_records > 0,
        "{scenario}: the excluded records must stay visible as coverage"
    );
    assert!(
        snapshot
            .findings
            .iter()
            .any(|finding| finding.finding_id.ends_with("/unusable-records")),
        "{scenario}: excluding records must produce a finding that says so"
    );
}

/// "No restart is pending" is a claim about the device, and a capture that lost
/// or truncated the client's own records cannot support it: the absence of a
/// pending record there is not evidence that the restart completed.
#[test]
fn a_truncated_client_capture_cannot_claim_no_restart_is_pending() {
    let scenario = "policy-applied-update-installed-no-observed-restart";
    let root = scenario_root(scenario);
    let manifest = load_json(&root.join("manifest.json"));
    let bundle = build_bundle(scenario, &manifest);
    assert_eq!(
        analyze_update_bundle(&bundle).update_chain.reboot_pending,
        Some(false),
        "{scenario}: the complete capture can support the claim"
    );

    let mut capped = bundle.clone();
    for entry in &mut capped.coverage {
        if entry.family == "windowsUpdateClient" {
            entry.status = IntuneArtifactStatus::Capped;
        }
    }
    assert_eq!(
        analyze_update_bundle(&capped).update_chain.reboot_pending,
        None,
        "{scenario}: a truncated client capture must not claim that no restart is pending"
    );
}

/// An unusable artifact that could never have carried policy does not explain a
/// silent policy chain.
///
/// Pooling every unusable artifact into the policy finding made a missing
/// supplemental servicing log read as the reason no policy record was seen.
#[test]
fn an_unusable_servicing_log_does_not_explain_a_missing_policy_record() {
    let servicing_only = UpdateEvidenceBundle {
        coverage: vec![coverage_entry(
            "cbs-log",
            "servicing",
            IntuneArtifactStatus::Missing,
        )],
        ..Default::default()
    };
    assert!(
        !has_policy_not_observed(&analyze_update_bundle(&servicing_only)),
        "a missing servicing log must not be cited as the reason no policy record was seen"
    );

    let with_policy_gap = UpdateEvidenceBundle {
        coverage: vec![
            coverage_entry("cbs-log", "servicing", IntuneArtifactStatus::Missing),
            coverage_entry(
                "mdm-admin-events",
                "mdmDiagnostics",
                IntuneArtifactStatus::Missing,
            ),
        ],
        ..Default::default()
    };
    assert!(
        has_policy_not_observed(&analyze_update_bundle(&with_policy_gap)),
        "a missing policy-bearing artifact does explain it"
    );
}

fn coverage_entry(
    artifact_id: &str,
    family: &str,
    status: IntuneArtifactStatus,
) -> IntuneArtifactCoverage {
    IntuneArtifactCoverage {
        artifact_id: artifact_id.to_owned(),
        family: family.to_owned(),
        status,
        detail: None,
        observed_at_utc: "2026-07-31T03:00:00Z".to_owned(),
        evidence: Vec::new(),
    }
}

fn has_policy_not_observed(snapshot: &UpdateSnapshot) -> bool {
    snapshot
        .findings
        .iter()
        .any(|finding| finding.finding_id == "intune/windows/updates/policy/not-observed")
}

/// "No restart is pending" is withheld when the capture never described the
/// client channel at all, not only when it described it as truncated.
#[test]
fn an_undescribed_client_capture_cannot_claim_no_restart_is_pending() {
    let scenario = "policy-applied-update-installed-no-observed-restart";
    let root = scenario_root(scenario);
    let manifest = load_json(&root.join("manifest.json"));
    let mut undescribed = build_bundle(scenario, &manifest);
    undescribed
        .coverage
        .retain(|entry| entry.family != "windowsUpdateClient");

    assert_eq!(
        analyze_update_bundle(&undescribed)
            .update_chain
            .reboot_pending,
        None,
        "{scenario}: an undescribed client channel is not an empty one"
    );
}

/// A claim that turns on recency is only as good as the readings that make it.
///
/// Deleting the timestamps is the counterexample: with the placeability question
/// asked only of device-level readings, the pending reading has joined a
/// transaction and the question goes unanswered.
#[test]
fn a_pending_restart_no_one_can_place_in_time_is_not_high_confidence() {
    let scenario = "reboot-pending";
    let root = scenario_root(scenario);
    let manifest = load_json(&root.join("manifest.json"));
    let bundle = build_bundle(scenario, &manifest);
    assert_eq!(
        reboot_confidence(&analyze_update_bundle(&bundle)),
        Some(IntuneFindingConfidence::High),
        "{scenario}: a placed capture supports the High-confidence claim"
    );

    let mut unplaced = bundle.clone();
    for event in &mut unplaced.events {
        event.context.source_timestamp = None;
    }
    assert_eq!(
        reboot_confidence(&analyze_update_bundle(&unplaced)),
        Some(IntuneFindingConfidence::Medium),
        "{scenario}: a pending reading nobody can place cannot be High confidence"
    );
}

/// A record nobody could read is not evidence of the workload owner.
#[test]
fn an_unreadable_device_record_is_not_evidence_of_the_workload_owner() {
    let scenario = "co-management-workload-not-owned-by-intune";
    let root = scenario_root(scenario);
    let manifest = load_json(&root.join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let context = bundle
        .device
        .context
        .as_mut()
        .expect("this scenario supplies device facts with a context");
    context.parse_state = IntuneParseState::Malformed;
    context.access_state = IntuneAccessState::PermissionDenied;

    let snapshot = analyze_update_bundle(&bundle);
    assert_ne!(
        snapshot.policy_chain.state,
        PolicyChainState::NotOwnedByIntune,
        "{scenario}: ownership cannot be concluded from a record nobody could read"
    );
    assert_eq!(
        snapshot.input_coverage.unusable_records, 1,
        "{scenario}: the excluded device record stays visible"
    );
}

#[test]
fn scan_source_respects_the_client_template() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        classify_update_client_event, NAMED_SERVICE_GUID,
    };

    let scenario = "effective-wsus-source-when-wufb-expected";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let scan = bundle
        .events
        .iter_mut()
        .find(|event| event.event_id == 26)
        .expect("the WSUS fixture carries the client scan");
    scan.named_data
        .retain(|field| !field.name.eq_ignore_ascii_case(NAMED_SERVICE_GUID));
    scan.named_data.push(IntuneNamedValue {
        name: NAMED_SERVICE_GUID.to_owned(),
        value: "{3DA21691-E39D-4da6-8A4B-B43877BCB1B7}".to_owned(),
    });
    for id in [19, 20, 25, 26, 31, 41, 43, 44, 16, 17, 18, 21, 22] {
        scan.event_id = id;
        for version in [None, Some(0), Some(1)] {
            scan.event_version = version;
            let observation = classify_update_client_event(scan);
            if version == Some(1) && matches!(id, 16 | 17 | 18 | 21 | 22) {
                assert!(observation.is_none(), "event {id}, version 1");
                continue;
            }
            let carries_source = matches!(id, 19 | 20 | 25 | 26) && version != Some(0);
            assert_eq!(
                observation.expect("supported client template").source,
                carries_source.then_some(UpdateSource::Wsus),
                "event {id}, version {version:?}"
            );
        }
    }

    scan.event_id = 9999;
    scan.event_version = None;
    scan.named_data.push(IntuneNamedValue {
        name: "cmtraceUpdatePhase".to_owned(),
        value: "scan".to_owned(),
    });
    scan.named_data.push(IntuneNamedValue {
        name: "cmtraceUpdateOutcome".to_owned(),
        value: "succeeded".to_owned(),
    });
    let observation = classify_update_client_event(scan).expect("adapter supplies the phase");
    assert_eq!(
        observation.source, None,
        "adapter hints cannot establish WSUS"
    );
}

#[test]
fn scan_source_requires_a_well_formed_service_guid() {
    use cmtraceopen_parser::intune::device::windows::updates::source_for_service_id;

    let unknown = "{00000000-0000-0000-0000-000000000009}";
    assert_eq!(
        source_for_service_id(unknown),
        Some(UpdateSource::Unknown(unknown.to_owned()))
    );
    for malformed in [
        "not-a-guid",
        "{3DA21691-E39D-4da6-8A4B-B43877BCB1B7",
        "3DA21691-E39D-4da6-8A4B-B43877BCB1B7}",
        "{{3DA21691-E39D-4da6-8A4B-B43877BCB1B7}}",
        "00000000-0000-0000-0000-00000000000Z",
    ] {
        assert_eq!(source_for_service_id(malformed), None, "{malformed}");
    }
}

#[test]
fn client_template_versions_preserve_supported_install_events() {
    let scenario = "policy-applied-update-installed-no-observed-restart";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle.events.retain(|event| event.event_id == 19);
    assert_eq!(bundle.events.len(), 1);
    for version in [None, Some(0), Some(1)] {
        bundle.events[0].event_version = version;
        let snapshot = analyze_update_bundle(&bundle);
        assert_eq!(snapshot.update_chain.state, UpdateChainState::Installed);
        assert_eq!(snapshot.input_coverage.unmapped_event_ids, 0);
    }
}

#[test]
fn client_template_versions_limit_adapter_hints_to_supported_inputs() {
    let scenario = "policy-applied-update-installed-no-observed-restart";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle.events.retain(|event| event.event_id == 19);
    assert_eq!(bundle.events.len(), 1);
    let event = &mut bundle.events[0];
    let evidence_id = event.context.evidence_ref.evidence_id.clone();
    event.named_data.push(IntuneNamedValue {
        name: "cmtraceUpdatePhase".to_owned(),
        value: "install".to_owned(),
    });
    event.named_data.push(IntuneNamedValue {
        name: "cmtraceUpdateOutcome".to_owned(),
        value: "succeeded".to_owned(),
    });
    event.event_id = 9999;
    assert_eq!(
        analyze_update_bundle(&bundle).update_chain.state,
        UpdateChainState::Installed
    );

    for id in [16, 17, 18, 19, 20, 21, 22, 25, 26, 31, 41, 43, 44] {
        bundle.events[0].event_id = id;
        bundle.events[0].event_version = Some(0);
        assert_eq!(
            analyze_update_bundle(&bundle)
                .input_coverage
                .unmapped_event_ids,
            0
        );
        bundle.events[0].event_version = Some(1);
        let snapshot = analyze_update_bundle(&bundle);
        if matches!(id, 19 | 20 | 25 | 26 | 31 | 41 | 43 | 44) {
            assert_eq!(snapshot.input_coverage.unmapped_event_ids, 0);
        } else {
            assert_eq!(snapshot.update_chain.state, UpdateChainState::NotObserved);
            assert_eq!(
                cited_evidence(&snapshot, "intune/windows/updates/evidence/unknown-schema"),
                vec![evidence_id.clone()]
            );
        }
    }
    for id in [19, 9999] {
        bundle.events[0].event_id = id;
        bundle.events[0].event_version = Some(255);
        let snapshot = analyze_update_bundle(&bundle);
        assert_eq!(snapshot.update_chain.state, UpdateChainState::NotObserved);
        assert_eq!(
            cited_evidence(&snapshot, "intune/windows/updates/evidence/unknown-schema"),
            vec![evidence_id.clone()]
        );
    }
}

#[test]
fn an_unknown_client_event_version_cannot_establish_installation() {
    let scenario = "policy-applied-update-installed-no-observed-restart";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    assert_eq!(
        analyze_update_bundle(&bundle).update_chain.state,
        UpdateChainState::Installed
    );

    let install = bundle
        .events
        .iter_mut()
        .find(|event| event.event_id == 19)
        .expect("the successful install fixture carries event 19");
    let evidence_id = install.context.evidence_ref.evidence_id.clone();
    install.event_version = Some(255);

    let snapshot = analyze_update_bundle(&bundle);
    assert_ne!(snapshot.update_chain.state, UpdateChainState::Installed);
    assert!(snapshot
        .update_chain
        .transactions
        .iter()
        .all(|tx| tx.state != UpdateTransactionState::Installed));
    assert_eq!(
        cited_evidence(&snapshot, "intune/windows/updates/evidence/unknown-schema"),
        vec![evidence_id]
    );
}

/// The two evidence findings cite their own records: one is about records that
/// were read and did not map, the other about records that could not be read.
#[test]
fn unreadable_records_and_unmapped_records_are_not_pooled() {
    let scenario = "scan-failure";
    let root = scenario_root(scenario);
    let manifest = load_json(&root.join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    assert!(
        !bundle.events.is_empty(),
        "{scenario}: needs a template event"
    );

    let mut unreadable = bundle.events[0].clone();
    unreadable.context.evidence_ref = evidence_ref("denied-1", "denied-artifact");
    unreadable.context.parse_state = IntuneParseState::Malformed;
    unreadable.context.access_state = IntuneAccessState::PermissionDenied;

    let mut unmapped = bundle.events[0].clone();
    unmapped.event_id = 9999;
    unmapped.context.evidence_ref = evidence_ref("unmapped-1", "unmapped-artifact");
    unmapped.context.parse_state = IntuneParseState::Parsed;
    unmapped.context.access_state = IntuneAccessState::Available;

    bundle.events = vec![unreadable, unmapped];
    bundle.setting_reports.clear();
    bundle.registry_facts.clear();
    bundle.supplemental_logs.clear();
    bundle.service_reports.clear();

    let snapshot = analyze_update_bundle(&bundle);
    assert_eq!(
        cited_evidence(&snapshot, "intune/windows/updates/evidence/unknown-schema"),
        vec!["unmapped-1".to_owned()],
        "{scenario}: the unmapped finding cites the record that was read"
    );
    assert_eq!(
        cited_evidence(
            &snapshot,
            "intune/windows/updates/evidence/unusable-records"
        ),
        vec!["denied-1".to_owned()],
        "{scenario}: the unusable finding cites the record that was not"
    );
}

#[test]
fn update_identity_bridges_only_unambiguous_partial_readings() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_KB_ARTICLE_IDS, NAMED_UPDATE_GUID, NAMED_UPDATE_REVISION,
    };

    let scenario = "policy-applied-update-installed-no-observed-restart";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let template = bundle
        .events
        .iter()
        .find(|event| event.event_id == 19)
        .expect("the fixture supplies the installed event")
        .clone();
    let first = "{aaaaaaaa-0000-0000-0000-000000000001}";
    let second = "{bbbbbbbb-0000-0000-0000-000000000002}";
    let kb = "KB5000001";
    let reading = |minute: u8, id: &str, guid: Option<&str>, article: Option<&str>| {
        let mut event = template.clone();
        event.context.evidence_ref.evidence_id = id.into();
        event
            .context
            .source_timestamp
            .as_mut()
            .unwrap()
            .normalized_utc = Some(format!("2026-01-01T00:{minute:02}:00Z"));
        event.message = None;
        event.named_data = [
            (NAMED_UPDATE_REVISION, Some("1")),
            (NAMED_UPDATE_GUID, guid),
            (NAMED_KB_ARTICLE_IDS, article),
        ]
        .into_iter()
        .filter_map(|(name, value)| {
            Some(IntuneNamedValue {
                name: name.into(),
                value: value?.into(),
            })
        })
        .collect();
        event
    };
    bundle.events = vec![
        reading(1, "guid", Some(first), None),
        reading(2, "kb", None, Some(kb)),
        reading(3, "both", Some(first), Some(kb)),
    ];
    let snapshot = analyze_update_bundle(&bundle);
    let transactions = &snapshot.update_chain.transactions;
    assert_eq!(
        transactions.len(),
        1,
        "the later pair resolves both readings"
    );
    let tx = &transactions[0];
    assert_eq!(tx.key.update_id.as_deref(), Some(first));
    assert_eq!(tx.key.kb_article.as_deref(), Some(kb));
    assert_eq!(tx.key.revision.as_deref(), Some("1"));
    assert_eq!(
        tx.phases
            .iter()
            .map(|phase| phase.evidence.evidence_id.as_str())
            .collect::<Vec<_>>(),
        ["guid", "kb", "both"]
    );

    // A later second GUID makes the KB-only reading ambiguous, even when the
    // first pair was already available when that partial reading arrived.
    for minute in [2, 5] {
        bundle.events[1] = reading(minute, "kb", None, Some(kb));
        bundle.events.truncate(3);
        bundle
            .events
            .push(reading(4, "other", Some(second), Some(kb)));
        let snapshot = analyze_update_bundle(&bundle);
        let transactions = &snapshot.update_chain.transactions;
        assert_eq!(transactions.len(), 3);
        for (guid, ids) in [
            (Some(first), &["guid", "both"][..]),
            (Some(second), &["other"][..]),
            (None, &["kb"][..]),
        ] {
            let tx = transactions
                .iter()
                .find(|tx| tx.key.update_id.as_deref() == guid)
                .expect("each distinct identity keeps its own evidence");
            assert_eq!(tx.key.kb_article.as_deref(), Some(kb));
            assert_eq!(
                tx.phases
                    .iter()
                    .map(|phase| phase.evidence.evidence_id.as_str())
                    .collect::<Vec<_>>(),
                ids
            );
        }
    }

    let kb = "KB5000003";
    bundle.events = vec![
        reading(1, "first", Some(first), Some(kb)),
        reading(2, "second", Some(second), Some(kb)),
        reading(3, "partial", None, Some(kb)),
    ];
    for event in &mut bundle.events[..2] {
        event.named_data.retain(|f| f.name != NAMED_UPDATE_REVISION);
    }
    let chain = analyze_update_bundle(&bundle).update_chain;
    assert_eq!(chain.transactions.len(), 3);
    let borrowed = chain
        .transactions
        .iter()
        .filter(|tx| tx.key.update_id.is_some() && tx.key.revision.is_some())
        .count();

    // With no revisions, the partial client key exactly matches the raw
    // servicing key. That coincidence must not bypass the ambiguous join.
    bundle.events[2]
        .named_data
        .retain(|f| f.name != NAMED_UPDATE_REVISION);
    let scenario = "install-failure-with-servicing-corroboration";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    bundle.supplemental_logs = build_bundle(scenario, &manifest).supplemental_logs;
    let scenario = "local-success-stale-service-report";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut report = build_bundle(scenario, &manifest).service_reports.remove(0);
    report.key.update_id = Some("{cccccccc-0000-0000-0000-000000000003}".into());
    report.key.kb_article = Some(kb.into());
    report.key.revision = None;
    bundle.service_reports = vec![report];
    let chain = analyze_update_bundle(&bundle).update_chain;
    let clients: Vec<_> = chain
        .transactions
        .iter()
        .filter(|tx| !tx.evidence.is_empty())
        .collect();
    assert_eq!(clients.len(), 3);
    let reported = clients
        .iter()
        .filter(|tx| !tx.service_evidence.is_empty())
        .count();
    let corroborated = clients
        .iter()
        .filter(|tx| !tx.corroborating_evidence.is_empty())
        .count();
    assert_eq!(
        (borrowed, reported, corroborated),
        (0, 0, 0),
        "borrowed revisions, unrelated GUID reports, ambiguous servicing links"
    );
    let retained = chain
        .transactions
        .iter()
        .map(|tx| tx.corroborating_evidence.len())
        .sum::<usize>()
        + chain
            .unkeyed_observations
            .iter()
            .filter(|o| o.supplemental.is_some())
            .count();
    assert_eq!(retained, 2, "retain the CBS and DISM readings separately");

    // The second GUID still names this KB even though its revision is unresolved.
    bundle.service_reports[0].key.update_id = None;
    bundle.events[0] = reading(1, "first", Some(first), Some(kb));
    bundle.events[2] = reading(3, "second-r1", Some(second), None);
    let mut later = reading(4, "second-r2", Some(second), None);
    later
        .named_data
        .iter_mut()
        .find(|field| field.name == NAMED_UPDATE_REVISION)
        .unwrap()
        .value = "2".into();
    bundle.events.push(later);
    for (count, expected) in [(4, (0, 0)), (1, (1, 2))] {
        bundle.events.truncate(count);
        let chain = analyze_update_bundle(&bundle).update_chain;
        let tx = chain
            .transactions
            .iter()
            .find(|tx| tx.key.update_id.as_deref() == Some(first))
            .expect("the first client remains visible");
        assert_eq!(
            (tx.service_evidence.len(), tx.corroborating_evidence.len()),
            expected,
            "KB-only joins with {count} client readings"
        );
    }
}

#[test]
fn conflicting_service_reports_do_not_choose_a_winner_by_input_order() {
    use cmtraceopen_parser::intune::device::windows::updates::ServiceReportedState;

    let scenario = "local-success-stale-service-report";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let mut installed = bundle.service_reports[0].clone();
    installed.context.evidence_ref.evidence_id = "service-installed".into();
    installed.state = ServiceReportedState::Installed;
    bundle.service_reports.push(installed);

    for _ in 0..2 {
        let snapshot = analyze_update_bundle(&bundle);
        let tx = &snapshot.update_chain.transactions[0];
        assert_eq!(tx.state, UpdateTransactionState::Installed);
        assert_eq!(tx.service_evidence.len(), 2);
        assert_eq!(tx.service_state, None);
        assert!(!snapshot
            .findings
            .iter()
            .any(|finding| finding.finding_id.contains("reporting-mismatch")));
        bundle.service_reports.reverse();
    }
}

/// No collection times are compared, so the mismatch must not say which reading
/// is current. This is the guard against the sentence that used to claim the
/// local record was the more recent of the two.
#[test]
fn the_reporting_mismatch_does_not_claim_which_reading_is_current() {
    let (snapshot, _, _) = analyze("local-success-stale-service-report");
    let mismatch = snapshot
        .findings
        .iter()
        .find(|finding| finding.finding_id.contains("reporting-mismatch"))
        .expect("this scenario has a device/service disagreement");
    assert!(
        !mismatch.summary.contains("more recent"),
        "the mismatch summary claims recency without comparing timestamps: {}",
        mismatch.summary
    );
}

/// An unplaceable reading is never the one the verdict rests on.
///
/// Two cases, and the difference between them is the rule: an unreadable time on
/// a record that is not the terminal one leaves the corpus's verdict standing, and
/// an unreadable time on the terminal record must not carry that record's outcome
/// into the state. The corpus supplies the first expectation; the second is the
/// protection `sort_readings` exists for.
#[test]
fn an_unplaceable_reading_never_states_the_verdict() {
    let scenario = "install-failure-with-servicing-corroboration";
    let root = scenario_root(scenario);
    let manifest = load_json(&root.join("manifest.json"));
    let expected = load_json(&root.join("expected.json"));

    let unplaceable = |bundle: &mut UpdateEvidenceBundle, evidence_id: &str| {
        let event = bundle
            .events
            .iter_mut()
            .find(|event| event.context.evidence_ref.evidence_id == evidence_id)
            .unwrap_or_else(|| panic!("the scenario carries {evidence_id}"));
        let timestamp = event
            .context
            .source_timestamp
            .as_mut()
            .expect("the client event carries a timestamp");
        timestamp.kind = IntuneTimestampKind::Invalid;
        timestamp.normalized_utc = None;
    };

    // An earlier client record loses its time: the terminal record still states
    // the outcome, so the corpus's verdict has to hold.
    let mut earliest = build_bundle(scenario, &manifest);
    unplaceable(&mut earliest, "wu-43");
    let snapshot = analyze_update_bundle(&earliest);
    assert!(
        snapshot
            .update_chain
            .transactions
            .iter()
            .any(|transaction| !transaction.readings_are_placed),
        "the unplaceable record is reported as unplaced"
    );
    assert_eq!(
        serde_json::to_value(snapshot.update_chain.state).expect("the state serializes"),
        expected["updateChain"]["state"],
        "the terminal reading is still placed, so the verdict stands"
    );

    // The terminal record loses its time: the state must not keep its outcome,
    // because a reading that cannot be placed cannot be the one the verdict rests
    // on.
    let mut latest = build_bundle(scenario, &manifest);
    unplaceable(&mut latest, "wu-20");
    let snapshot = analyze_update_bundle(&latest);
    let state = serde_json::to_value(snapshot.update_chain.state).expect("the state serializes");
    // The recorded reading, not its absence: wu-43 at 01:10 is the terminal
    // placed record once wu-20 loses its time, and a negative assertion here let
    // every other wrong state pass.
    assert_eq!(
        state, "inProgress",
        "the terminal placed reading states the verdict once the later one is unplaceable"
    );
}

#[test]
fn simultaneous_install_outcomes_cannot_be_ordered_by_evidence_id() {
    let scenario = "install-failure-with-servicing-corroboration";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle
        .events
        .retain(|event| event.context.evidence_ref.evidence_id == "wu-20");
    assert_eq!(bundle.events.len(), 1);
    let mut copy = bundle.events[0].clone();
    copy.context.evidence_ref.evidence_id = "wu-19".into();
    bundle.events.push(copy);
    assert_eq!(
        analyze_update_bundle(&bundle).update_chain.state,
        UpdateChainState::InstallFailed
    );

    let success = &mut bundle.events[1];
    success.event_id = 19;
    success.message = None;
    success
        .named_data
        .retain(|field| !field.name.eq_ignore_ascii_case("errorCode"));
    for id in ["wu-19", "wu-21"] {
        bundle.events[1].context.evidence_ref.evidence_id = id.into();
        for _ in 0..2 {
            let snapshot = analyze_update_bundle(&bundle);
            let [tx] = snapshot.update_chain.transactions.as_slice() else {
                panic!("both outcomes refer to the same update");
            };
            assert_eq!(tx.evidence.len(), 2);
            assert!(tx.readings_are_placed);
            assert_eq!(tx.state, UpdateTransactionState::InsufficientEvidence);
            assert_eq!(tx.confidence, IntuneFindingConfidence::Low);
            assert!(tx.error.is_none());
            assert_eq!(
                snapshot.update_chain.state,
                UpdateChainState::InsufficientEvidence
            );
            assert!(!snapshot
                .findings
                .iter()
                .any(|finding| finding.finding_id.contains("install-failed")));
            bundle.events.reverse();
        }
    }
}

#[test]
fn simultaneous_install_failures_require_agreement_on_the_error() {
    let scenario = "install-failure-with-servicing-corroboration";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle.events.retain(|event| event.event_id == 20);
    assert_eq!(bundle.events.len(), 1);
    let mut copy = bundle.events[0].clone();
    copy.context.evidence_ref.evidence_id = "wu-20-copy".into();
    bundle.events.push(copy);
    let agreed = analyze_update_bundle(&bundle);
    let error = agreed.update_chain.transactions[0].error.as_ref().unwrap();
    let other = if error.hex.as_deref() == Some("0x80240022") {
        "0x82B00003"
    } else {
        "0x80240022"
    };
    bundle.events[1]
        .named_data
        .iter_mut()
        .find(|field| field.name.eq_ignore_ascii_case("errorCode"))
        .unwrap()
        .value = other.into();
    let snapshot = analyze_update_bundle(&bundle);
    let tx = &snapshot.update_chain.transactions[0];
    assert_eq!(tx.state, UpdateTransactionState::InstallFailed);
    assert_eq!(tx.evidence.len(), 2);
    assert!(tx.error.is_none());
}

#[test]
fn simultaneous_install_conflict_requires_a_later_decisive_reading() {
    let scenario = "install-failure-with-servicing-corroboration";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let earlier = bundle
        .events
        .iter()
        .find(|event| event.context.evidence_ref.evidence_id == "wu-43")
        .unwrap()
        .context
        .source_timestamp
        .clone();
    bundle.events.retain(|event| event.event_id == 20);
    assert_eq!(bundle.events.len(), 1);
    let failure = &mut bundle.events[0];
    let later = failure.context.source_timestamp.replace(earlier.unwrap());
    let mut success = failure.clone();
    success.event_id = 19;
    success.message = None;
    success
        .named_data
        .retain(|field| !field.name.eq_ignore_ascii_case("errorCode"));
    for id in ["wu-19", "wu-21"] {
        success.context.evidence_ref.evidence_id = id.into();
        bundle.events.push(success.clone());
    }
    let tied = analyze_update_bundle(&bundle);
    let tx = &tied.update_chain.transactions[0];
    assert_eq!(tx.evidence.len(), 3);
    assert_eq!(tx.state, UpdateTransactionState::InsufficientEvidence);
    assert!(tx.error.is_none());

    success.context.evidence_ref.evidence_id = "wu-18".into();
    success.context.source_timestamp = later;
    bundle.events.push(success);
    let resolved = analyze_update_bundle(&bundle);
    let tx = &resolved.update_chain.transactions[0];
    assert_eq!(tx.evidence.len(), 4);
    assert_eq!(tx.state, UpdateTransactionState::Installed);
    assert!(tx.error.is_none());
}

#[test]
fn simultaneous_install_success_keeps_the_pending_restart_signal() {
    let scenario = "reboot-pending";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle
        .events
        .retain(|event| matches!(event.event_id, 19 | 21));
    let [install, restart] = bundle.events.as_mut_slice() else {
        panic!("the fixture supplies one install and one restart");
    };
    assert_eq!((install.event_id, restart.event_id), (19, 21));
    restart.context.source_timestamp = install.context.source_timestamp.clone();

    for _ in 0..2 {
        let snapshot = analyze_update_bundle(&bundle);
        let tx = &snapshot.update_chain.transactions[0];
        assert_eq!(tx.evidence.len(), 2);
        assert!(tx.readings_are_placed);
        assert_eq!(snapshot.update_chain.reboot_pending, Some(true));
        assert!(reboot_confidence(&snapshot).is_some());
        bundle.events.reverse();
    }
}

#[test]
fn simultaneous_install_conflict_cannot_establish_a_service_mismatch() {
    let scenario = "local-success-stale-service-report";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle.events.retain(|event| event.event_id == 19);
    assert_eq!(bundle.events.len(), 1);
    let mut failure = bundle.events[0].clone();
    failure.event_id = 20;
    failure.message = None;
    failure.context.evidence_ref.evidence_id = "wu-failed".into();
    bundle.events.push(failure);

    let snapshot = analyze_update_bundle(&bundle);
    let tx = &snapshot.update_chain.transactions[0];
    assert_eq!(tx.state, UpdateTransactionState::InsufficientEvidence);
    assert!(tx.service_state.is_some());
    assert_eq!(tx.service_evidence.len(), 1);
    assert!(!snapshot
        .findings
        .iter()
        .any(|finding| finding.finding_id.contains("reporting-mismatch")));
}

#[test]
fn an_install_failure_without_usable_time_does_not_decide_the_update() {
    let scenario = "install-failure-with-servicing-corroboration";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle
        .events
        .retain(|event| event.context.evidence_ref.evidence_id == "wu-20");
    let [event] = bundle.events.as_mut_slice() else {
        panic!("the fixture supplies exactly one install failure");
    };
    event.context.source_timestamp = None;

    let snapshot = analyze_update_bundle(&bundle);
    let transaction = snapshot
        .update_chain
        .transactions
        .iter()
        .find(|transaction| {
            transaction
                .evidence
                .iter()
                .any(|evidence| evidence.evidence_id == "wu-20")
        })
        .expect("the observation remains visible as transaction evidence");
    assert_eq!(
        transaction.state,
        UpdateTransactionState::InsufficientEvidence
    );
    assert_eq!(
        snapshot.update_chain.state,
        UpdateChainState::InsufficientEvidence
    );
    assert_eq!(transaction.confidence, IntuneFindingConfidence::Low);
    assert!(transaction.error.is_none());
    assert!(!snapshot
        .findings
        .iter()
        .any(|finding| finding.finding_id.contains("install-failed")));
}

/// The scan phase reports the same verdict as the applicability phase.
///
/// An adapter can say `cmtraceUpdatePhase=scan` with
/// `cmtraceUpdateOutcome=notApplicable`, which puts the chain in
/// `NoApplicableUpdate` exactly as an applicability check does. The rule has to
/// find evidence for that state whichever phase produced it, or the snapshot
/// reports a state that no finding explains.
#[test]
fn a_scan_based_no_applicable_update_is_reported() {
    let scenario = "policy-applied-no-applicable-update";
    let root = scenario_root(scenario);
    let manifest = load_json(&root.join("manifest.json"));
    // The phase has to be the input's, not a field set after the reduction: an
    // observation mutated here would leave the state computed from the
    // applicability phase and the assertion would not exercise this rule at all.
    let mut bundle = build_bundle(scenario, &manifest);
    let event = bundle
        .events
        .iter_mut()
        .find(|event| event.context.evidence_ref.evidence_id == "wu-26")
        .expect("the scenario carries the scan event");
    // An adapter's phase is read for an event id this build does not map, which
    // is the case the rescue exists for: 26 maps, so the override would be
    // ignored and the test would exercise the mapped path instead.
    event.event_id = 9999;
    event.named_data.push(IntuneNamedValue {
        name: "cmtraceUpdatePhase".to_owned(),
        value: "scan".to_owned(),
    });
    event.named_data.push(IntuneNamedValue {
        name: "cmtraceUpdateOutcome".to_owned(),
        value: "notApplicable".to_owned(),
    });

    let snapshot = analyze_update_bundle(&bundle);
    let scan_observations = snapshot
        .update_chain
        .unkeyed_observations
        .iter()
        .filter(|observation| observation.phase == UpdatePhase::Scan)
        .count();
    assert!(
        scan_observations > 0,
        "the adapter's phase reached the reduction"
    );

    assert_eq!(
        snapshot.update_chain.state,
        UpdateChainState::NoApplicableUpdate
    );
    let ids: Vec<String> = snapshot
        .findings
        .iter()
        .map(|finding| finding.finding_id.clone())
        .collect();
    assert!(
        ids.iter().any(|id| id.ends_with("/no-applicable-update")),
        "the state is reported, so a finding must explain it: {ids:?}"
    );
}

/// Identity planted in the fields the export keeps for diagnosis is scrubbed
/// there too, not only in the fields this leaf classifies as sensitive.
#[test]
fn identity_in_caller_supplied_text_does_not_survive_the_export() {
    let scenario = "policy-applied-update-installed-no-observed-restart";
    let root = scenario_root(scenario);
    let manifest = load_json(&root.join("manifest.json"));
    let mut snapshot = analyze_update_bundle(&build_bundle(scenario, &manifest));
    assert!(
        !snapshot.policy_chain.observations.is_empty()
            && !snapshot.update_chain.transactions.is_empty(),
        "{scenario}: this test needs observations and a transaction"
    );

    let upn = "adam.admin@contoso.example.com";
    let profile = r"C:\Users\adam.admin\AppData\Local\Temp";
    let tenant = "tenant.example.invalid";
    snapshot.policy_chain.observations[0].policy_id = Some(upn.to_owned());
    snapshot.policy_chain.observations[0].source = Some(UpdateSource::Unknown(profile.to_owned()));
    // An error token the reader could not parse as a code is text from the
    // capture, in a policy finding's citation as much as in a transaction's.
    snapshot.policy_chain.observations[0].error = Some(IntuneErrorCode {
        raw: profile.to_owned(),
        decimal: None,
        hex: None,
    });
    snapshot.update_chain.transactions[0].title = Some(format!("Cumulative update for {upn}"));
    snapshot.findings[0].summary = format!("Reported by {upn} from {profile}");
    snapshot.input_coverage.unknown_providers = vec![format!("Provider mentioning {upn}")];
    snapshot.input_coverage.extraction_profile = Some(format!("profile-for-{upn}"));
    // The device record carries the same two vocabulary values the policy chain
    // does, so masking one and not the other published the value anyway.
    snapshot.device.update_workload_owner = Some(UpdateWorkloadOwner::Unknown(upn.to_owned()));
    snapshot.device.expected_update_source = Some(UpdateSource::Unknown(tenant.to_owned()));
    snapshot.policy_chain.effective_source.expected =
        Some(UpdateSource::Unknown(tenant.to_owned()));
    // A reading with no update identity keeps its error token in the same place.
    assert!(
        !snapshot.update_chain.unkeyed_observations.is_empty(),
        "{scenario}: this test needs a device-level reading"
    );
    snapshot.update_chain.unkeyed_observations[0].error = Some(IntuneErrorCode {
        raw: upn.to_owned(),
        decimal: None,
        hex: None,
    });
    // An identity can also ride along a perfectly readable code: the raw text is
    // kept only when it is that code's own rendering.
    snapshot.update_chain.transactions[0].error = Some(IntuneErrorCode {
        raw: upn.to_owned(),
        decimal: Some(0),
        hex: Some("0x00000000".to_owned()),
    });

    let raw = serde_json::to_string(&snapshot).expect("snapshot serializes");
    assert!(
        raw.contains(upn),
        "the planted identity has to be present before the export can be judged"
    );

    let exported =
        serde_json::to_string(&redacted_export_projection(&snapshot)).expect("export serializes");
    assert!(!exported.contains(upn), "a UPN survived the export");
    assert!(
        !exported.contains("adam.admin"),
        "a user profile name survived the export"
    );
    assert!(
        !exported.contains(tenant),
        "a value this leaf did not recognize as a vocabulary term survived the export"
    );
}

/// Prose is scrubbed, not masked, so a finding must not republish a value the
/// export masks in its field: an unreadable token is named as unreadable.
#[test]
fn a_finding_summary_never_echoes_an_unreadable_token() {
    let scenario = "csp-policy-delivery-failure";
    let root = scenario_root(scenario);
    let manifest = load_json(&root.join("manifest.json"));
    let mut snapshot = analyze_update_bundle(&build_bundle(scenario, &manifest));

    let planted = "identity-string.example.invalid";
    let observation = snapshot
        .policy_chain
        .observations
        .iter_mut()
        .find(|observation| observation.signal == PolicySignal::DeliveryFailed)
        .expect("this scenario reports a policy delivery failure");
    observation.error = Some(IntuneErrorCode {
        raw: planted.to_owned(),
        decimal: None,
        hex: None,
    });

    snapshot.findings = derive_findings(&snapshot);
    let prose = snapshot
        .findings
        .iter()
        .map(|finding| finding.summary.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        prose.contains("could not read"),
        "the finding still names the failure: {prose}"
    );
    assert!(
        !prose.contains(planted),
        "a summary echoed a token the export masks: {prose}"
    );
}

fn evidence_ref(evidence_id: &str, artifact_id: &str) -> IntuneEvidenceRef {
    IntuneEvidenceRef {
        evidence_id: evidence_id.to_owned(),
        source_artifact_id: artifact_id.to_owned(),
    }
}

fn cited_evidence(snapshot: &UpdateSnapshot, finding_id: &str) -> Vec<String> {
    snapshot
        .findings
        .iter()
        .find(|finding| finding.finding_id == finding_id)
        .map(|finding| {
            finding
                .evidence
                .iter()
                .map(|evidence| evidence.evidence_id.clone())
                .collect()
        })
        .unwrap_or_default()
}

fn reboot_confidence(snapshot: &UpdateSnapshot) -> Option<IntuneFindingConfidence> {
    snapshot
        .findings
        .iter()
        .find(|finding| finding.finding_id.ends_with("/update/reboot-pending"))
        .map(|finding| finding.confidence.clone())
}

/// The snapshot is a function of the readings, not of the order the caller
/// happened to collect them in.
///
/// `re_reducing_the_same_bundle_produces_the_same_snapshot` pins repeatability
/// over one input order; this pins invariance across orders. The terminal state
/// is the *last* decisive update-client reading, so "last" has to mean last in
/// time -- resolved from the record's own timestamp -- rather than last in the
/// order the artifact happened to be listed. An independent audit of an earlier
/// revision of this leaf reproduced the opposite: reversing the same records
/// moved a transaction from `Installed / contradiction=true` to
/// `InProgress / false` and changed the selected scan source.
#[test]
fn reversal_of_the_same_bundle_produces_the_same_snapshot() {
    for scenario in SCENARIOS {
        let root = scenario_root(scenario);
        let manifest = load_json(&root.join("manifest.json"));
        let forward = build_bundle(scenario, &manifest);
        let mut reversed = forward.clone();
        reversed.events.reverse();
        reversed.setting_reports.reverse();
        reversed.registry_facts.reverse();
        reversed.service_reports.reverse();
        reversed.supplemental_logs.reverse();

        let left = serde_json::to_string(&analyze_update_bundle(&forward)).unwrap();
        let right = serde_json::to_string(&analyze_update_bundle(&reversed)).unwrap();
        assert_eq!(
            left, right,
            "{scenario}: reversing the bundle changed the snapshot"
        );
    }
}

/// A finding must not echo an identifier its own field masks.
///
/// The conflict's policy ids are enrollment identifiers, masked in the conflict
/// the export carries; naming them in the finding's prose republished exactly
/// what masking removed.
#[test]
fn the_conflict_finding_does_not_echo_the_policy_ids_it_masks() {
    let scenario = "conflicting-policy-sources";
    let root = scenario_root(scenario);
    let manifest = load_json(&root.join("manifest.json"));
    let snapshot = analyze_update_bundle(&build_bundle(scenario, &manifest));
    let conflict = snapshot
        .policy_chain
        .conflicts
        .first()
        .expect("this scenario reports a policy conflict");

    let prose = snapshot
        .findings
        .iter()
        .map(|finding| finding.summary.as_str())
        .collect::<Vec<_>>()
        .join(" ");

    for id in &conflict.policy_ids {
        assert!(
            !prose.contains(id.as_str()),
            "a summary echoed a policy id the export masks: {prose}"
        );
    }
    assert!(
        prose.contains(&conflict.node),
        "the node is what an operator acts on and stays: {prose}"
    );
}

/// A finding must not echo an unrecognized vocabulary value either.
///
/// The expected source is caller-supplied, so an expectation this build cannot
/// read reaches the mismatch finding's prose. It is named as unrecognized there
/// rather than echoed, for the same reason the field is masked in the export.
#[test]
fn the_mismatch_finding_does_not_echo_an_unrecognized_expected_source() {
    let scenario = "effective-wsus-source-when-wufb-expected";
    let root = scenario_root(scenario);
    let manifest = load_json(&root.join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let planted = "expectation.example.invalid";
    bundle.device.expected_update_source = Some(UpdateSource::Unknown(planted.to_owned()));

    let snapshot = analyze_update_bundle(&bundle);
    let prose = snapshot
        .findings
        .iter()
        .map(|finding| finding.summary.as_str())
        .collect::<Vec<_>>()
        .join(" ");

    assert!(
        prose.contains("an unrecognized update source"),
        "the mismatch finding names the source: {prose}"
    );
    assert!(
        !prose.contains(planted),
        "a summary echoed an unrecognized vocabulary value: {prose}"
    );
}
