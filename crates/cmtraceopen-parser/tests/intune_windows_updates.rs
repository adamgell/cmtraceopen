//! Fixture matrix for `intune::device::windows::updates` (issue #365).
//!
//! Every scenario is a directory holding a `manifest.json` describing which
//! artifacts were captured, an `evidence/` tree, and an `expected.json` stating
//! the contract the reduction must satisfy. The expectations are written out
//! rather than snapshotted so a reviewer can see what each scenario asserts and
//! why.
//!
//! Two corpus-wide invariants apply to every scenario.
//!
//! 1. **Chain separation.** A finding under `…/update/…` cites only evidence the
//!    Windows Update client produced (or a supplemental line already tied to a
//!    client-backed transaction). A finding under `…/policy/…` cites only policy
//!    evidence. Neither may borrow the other's citations.
//! 2. **Every finding is backed.** Evidence or a coverage gap, never neither.
//!
//! The shared harness in `tests/support/` validates everything the corpora of
//! epic #356 have in common: the manifest envelope, byte-count truth,
//! file/manifest closure, the synthetic marker, and the privacy scan.

mod support;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use cmtraceopen_parser::intune::device::windows::updates::{
    analyze_update_bundle, derive_findings, PolicyChainState, PolicySignal, SupplementalLogKind,
    UpdateChainState, UpdateEvidenceBundle, UpdatePhase, UpdateSnapshot, UpdateSource,
    UpdateSupplementalLog, UpdateTransactionState, UpdateWorkloadOwner, EVIDENCE_FINDING_PREFIX,
    POLICY_FINDING_PREFIX, UPDATES_EXTRACTION_PROFILE, UPDATE_FINDING_PREFIX,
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

fn analyze_fixture(bundle: &UpdateEvidenceBundle) -> UpdateSnapshot {
    analyze_update_bundle(bundle).expect("the fixture has a supported bundle schema")
}

/// Build the analyzer's input from a scenario's manifest and evidence tree.
///
/// The manifest is the single source of truth for what was captured; nothing is
/// inferred from the file system. Coverage is derived from the declared capture
/// states, which is what makes the harness's capture-state/coverage binding a
/// real check on the analyzer rather than on the fixture alone.
fn build_bundle(scenario: &str, manifest: &Value) -> UpdateEvidenceBundle {
    let root = scenario_root(scenario);
    let mut bundle = UpdateEvidenceBundle {
        extraction_profile: manifest["extractionProfile"].as_str().map(str::to_owned),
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
    let snapshot = analyze_fixture(&build_bundle(scenario, &manifest));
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

#[test]
fn update_labels_include_the_guid_exactly_once() {
    use cmtraceopen_parser::intune::device::windows::updates::UpdateKey;

    let id = "{aaaaaaaa-0000-0000-0000-000000000001}";
    let mut key = UpdateKey {
        update_id: Some(id.into()),
        ..UpdateKey::default()
    };
    assert_eq!(key.label(), id);
    key.revision = Some("1".into());
    assert_eq!(key.label(), format!("{id}.1"));
    key.kb_article = Some("KB5000001".into());
    assert_eq!(key.label(), format!("KB5000001.1.{id}"));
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

// ── Analysis evidence and sensitivity ───────────────────────────────────────
#[test]
fn restricted_unknown_providers_keep_evidence_without_naming_the_provider() {
    for provider in ["Orchid Finance Pilot", "Juniper Payroll Fleet"] {
        let mut bundle = single_install_event();
        let event = &mut bundle.events[0];
        event.context.sensitivity = IntuneSensitivity::Restricted;
        event.provider = provider.into();
        if let Some(origin) = event.context.provenance.event.as_mut() {
            origin.provider = provider.into();
        }

        let snapshot = analyze_fixture(&bundle);
        let coverage = &snapshot.input_coverage;
        assert_eq!(coverage.unknown_provider_events, 1);
        assert_eq!(coverage.evidence.len(), 1);
        let id = format!("{EVIDENCE_FINDING_PREFIX}/unknown-schema");
        let finding = snapshot
            .findings
            .iter()
            .find(|finding| finding.finding_id == id)
            .expect("the unknown provider still needs a coverage finding");
        assert_eq!(finding.evidence, coverage.evidence);
        assert_eq!(
            [
                coverage
                    .unknown_providers
                    .iter()
                    .any(|name| name.contains(provider)),
                finding.summary.contains(provider),
            ],
            [false, false],
            "Restricted provider survived in [coverage, finding] order"
        );
    }
}

#[test]
fn analysis_keeps_nested_event_provenance() {
    let scenario = "scan-failure";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let scan = bundle.events.iter_mut().find(|e| e.event_id == 25).unwrap();
    let event = scan.context.provenance.event.as_mut().unwrap();
    let provider = "fixture.owner@example.invalid";
    let channel = "LAB-PC-365";
    event.provider = provider.into();
    event.channel = channel.into();

    let snapshot = analyze_fixture(&bundle);
    let raw = &snapshot.update_chain.unkeyed_observations[0]
        .context
        .provenance;
    let event = raw.event.as_ref().unwrap();
    assert_eq!(event.provider, provider);
    assert_eq!(event.channel, channel);
    assert_eq!(snapshot.update_chain.state, UpdateChainState::ScanFailed);
    assert_eq!((event.event_id, event.record_id), (25, Some(201)));
}

#[test]
fn unknown_vendor_formats_remain_corroborating_evidence() {
    use cmtraceopen_parser::intune::device::windows::updates::read_supplemental;

    let scenario = "install-failure-with-servicing-corroboration";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let private = "fixture.owner@example.invalid";
    let log = bundle
        .supplemental_logs
        .iter_mut()
        .find(|log| log.kind == SupplementalLogKind::Cbs)
        .unwrap();
    log.kind = SupplementalLogKind::Unknown(private.into());
    let reading = read_supplemental(log)
        .observations
        .into_iter()
        .next()
        .unwrap();
    let snapshot = analyze_fixture(&bundle);
    let citation = evidence_ref("cbs-log#2", "cbs-log");
    let tx = &snapshot.update_chain.transactions[0];
    assert!(tx.phases.iter().any(|phase| phase.evidence == citation
        && phase.supplemental == Some(SupplementalLogKind::Unknown(private.into()))));
    assert!(tx
        .phases
        .iter()
        .any(|phase| phase.supplemental == Some(SupplementalLogKind::Dism)));
    assert!(tx.corroborating_evidence.contains(&citation));
    assert!(!tx.evidence.contains(&citation));
    assert!(snapshot
        .findings
        .iter()
        .any(|f| f.evidence.contains(&citation)));
    assert!(!reading.is_update_client_evidence());
}

#[test]
fn public_policy_observation_has_normalized_utc() {
    let (snapshot, _, _) = analyze("policy-applied-update-installed-no-observed-restart");
    let context = &snapshot.policy_chain.observations[0].context;
    assert_eq!(context.sensitivity, IntuneSensitivity::Public);
    assert!(context
        .source_timestamp
        .as_ref()
        .unwrap()
        .normalized_utc
        .is_some());
}

fn analyze_restricted_error(scenario: &str, event_id: u32, code: &str) -> UpdateSnapshot {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_ERROR_CODE;

    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let event = bundle
        .events
        .iter_mut()
        .find(|e| e.event_id == event_id)
        .unwrap();
    event.context.sensitivity = IntuneSensitivity::Restricted;
    event
        .named_data
        .iter_mut()
        .find(|field| field.name.eq_ignore_ascii_case(NAMED_ERROR_CODE))
        .unwrap()
        .value = code.into();
    analyze_fixture(&bundle)
}

#[test]
fn restricted_titles_preserve_keyed_install_evidence() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_UPDATE_GUID, NAMED_UPDATE_REVISION, NAMED_UPDATE_TITLE,
    };

    for title in ["Orchid North Pilot", "Juniper Finance Rollout"] {
        let mut bundle = single_install_event();
        let event = &mut bundle.events[0];
        event.context.sensitivity = IntuneSensitivity::Restricted;
        event.message = None;
        event
            .named_data
            .retain(|field| field.name == NAMED_UPDATE_GUID || field.name == NAMED_UPDATE_REVISION);
        event.named_data.push(IntuneNamedValue {
            name: NAMED_UPDATE_TITLE.into(),
            value: title.into(),
        });

        let snapshot = analyze_fixture(&bundle);
        assert_eq!(snapshot.update_chain.state, UpdateChainState::Installed);
        let tx = &snapshot.update_chain.transactions[0];
        assert_eq!(tx.state, UpdateTransactionState::Installed);
        assert!(tx.key.update_id.is_some() && tx.key.revision.is_some());
        assert!(!tx.evidence.is_empty());
    }
}

#[test]
fn restricted_named_error_codes_preserve_keyed_install_failure() {
    let scenario = "install-failure-with-servicing-corroboration";
    for code in ["0x8024402C", "4294967295"] {
        let snapshot = analyze_restricted_error(scenario, 20, code);
        assert_eq!(snapshot.update_chain.state, UpdateChainState::InstallFailed);
        let transaction = &snapshot.update_chain.transactions[0];
        assert_eq!(transaction.state, UpdateTransactionState::InstallFailed);
    }
}

#[test]
fn restricted_named_error_codes_preserve_scan_failure() {
    use cmtraceopen_parser::intune::device::windows::updates::UpdateOutcome;

    for code in ["0x80070005", "4294967295"] {
        let snapshot = analyze_restricted_error("scan-failure", 25, code);
        assert_eq!(snapshot.update_chain.state, UpdateChainState::ScanFailed);
        let scan = &snapshot.update_chain.unkeyed_observations[0];
        assert_eq!(scan.outcome, UpdateOutcome::Failed);
    }
}

#[test]
fn analysis_distinguishes_known_service_guids() {
    let scenario = "effective-wsus-source-when-wufb-expected";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let wsus = "{3DA21691-E39D-4da6-8A4B-B43877BCB1B7}";
    let windows = "9482f4b4-e343-43b6-b170-9a65bc822c77";
    let private = "{ABCDEFAB-0000-4000-8000-000000000001}";
    for (guid, source) in [
        (wsus, UpdateSource::Wsus),
        (windows, UpdateSource::WindowsUpdate),
        (private, UpdateSource::Unknown(private.into())),
    ] {
        bundle.events[0]
            .named_data
            .iter_mut()
            .find(|field| field.name == "serviceGuid")
            .unwrap()
            .value = guid.into();
        let snapshot = analyze_fixture(&bundle);
        let scan = &snapshot.update_chain.unkeyed_observations[0];
        assert_eq!(scan.source, Some(source));
        assert_eq!(snapshot.policy_chain.effective_source.scanned, scan.source);
        let field = scan
            .named_data
            .iter()
            .find(|field| field.name == "serviceGuid")
            .unwrap();
        assert_eq!(field.value, guid);
    }
}

#[test]
fn analysis_matches_a_raw_wsus_expectation_to_the_named_scan() {
    let scenario = "effective-wsus-source-when-wufb-expected";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    for (guid, agrees) in [
        ("9482f4b4-e343-43b6-b170-9a65bc822c77", false),
        ("{3DA21691-E39D-4DA6-8A4B-B43877BCB1B7}", true),
    ] {
        bundle.device.expected_update_source = Some(UpdateSource::Unknown(guid.into()));
        let snapshot = analyze_fixture(&bundle);
        let source = &snapshot.policy_chain.effective_source;
        assert_eq!(source.expected, bundle.device.expected_update_source);
        assert_eq!(source.scanned, Some(UpdateSource::Wsus));
        assert_eq!(source.matches_expectation, Some(agrees), "{guid}");
        let mismatch = snapshot
            .findings
            .iter()
            .any(|f| f.finding_id.ends_with("/effective-source-mismatch"));
        assert_eq!(mismatch, !agrees, "{guid}");
    }
}

#[test]
fn analysis_preserves_unestablished_workload_ownership() {
    let scenario = "co-management-workload-not-owned-by-intune";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let absent = UpdateWorkloadOwner::UNKNOWN_WIRE_VALUE;
    for raw in ["fixture.owner@example.invalid", absent] {
        bundle.device.update_workload_owner = Some(UpdateWorkloadOwner::Unknown(raw.into()));
        let snapshot = analyze_fixture(&bundle);
        let expected = UpdateWorkloadOwner::Unknown(raw.into());
        assert_eq!(snapshot.policy_chain.workload_owner, expected);
        assert_eq!(snapshot.device.update_workload_owner, Some(expected));
    }
}

#[test]
fn analysis_requires_agreement_between_named_workload_owners() {
    let scenario = "co-management-workload-not-owned-by-intune";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let typed = bundle
        .device
        .update_workload_owner
        .take()
        .expect("typed owner");
    bundle.device.named_data.clear();
    let unknown = analyze_fixture(&bundle).policy_chain.workload_owner;
    bundle.device.named_data = vec![
        IntuneNamedValue {
            name: "coManagementUpdateWorkloadOwner".into(),
            value: "ConfigMgr".into(),
        },
        IntuneNamedValue {
            name: "COMANAGEMENTUPDATEWORKLOADOWNER".into(),
            value: "Intune".into(),
        },
    ];
    let observe = |bundle: &mut UpdateEvidenceBundle| {
        bundle.device.update_workload_owner = Some(typed.clone());
        let control = analyze_fixture(bundle);
        assert_eq!(control.policy_chain.workload_owner, typed);
        assert_eq!(control.device.update_workload_owner, Some(typed.clone()));
        bundle.device.update_workload_owner = None;
        let snapshot = analyze_fixture(bundle);
        let asserted = snapshot
            .findings
            .iter()
            .any(|f| f.finding_id.ends_with("/workload-not-owned-by-intune"));
        (
            snapshot.policy_chain.workload_owner,
            snapshot.policy_chain.state == PolicyChainState::NotOwnedByIntune,
            asserted,
        )
    };
    for (other, expected) in [
        ("SCCM", (typed.clone(), true, true)),
        ("UnrecognizedOwner", (unknown.clone(), false, false)),
        ("Intune", (unknown, false, false)),
    ] {
        bundle.device.named_data[1].value = other.into();
        let forward = observe(&mut bundle);
        bundle.device.named_data.reverse();
        let reverse = observe(&mut bundle);
        bundle.device.named_data.reverse();
        assert_eq!([forward, reverse], [expected.clone(), expected], "{other}");
    }
}

fn check_restricted_workload_owner(typed: bool) {
    let scenario = "co-management-workload-not-owned-by-intune";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let private = "fixture.owner@example.invalid";
    for raw in [UpdateWorkloadOwner::UNKNOWN_WIRE_VALUE, private] {
        let mut bundle = build_bundle(scenario, &manifest);
        bundle.device.context.as_mut().unwrap().sensitivity = IntuneSensitivity::Restricted;
        let owner = UpdateWorkloadOwner::Unknown(raw.into());
        bundle.device.update_workload_owner = typed.then_some(owner.clone());
        if !typed {
            bundle.device.named_data = vec![IntuneNamedValue {
                name: "coManagementUpdateWorkloadOwner".into(),
                value: raw.into(),
            }];
        }
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(snapshot.policy_chain.workload_owner, owner);
    }
}

#[test]
fn restricted_workload_owner_from_typed_facts_is_preserved() {
    check_restricted_workload_owner(true);
}

#[test]
fn restricted_workload_owner_from_named_facts_is_preserved() {
    check_restricted_workload_owner(false);
}

#[test]
fn restricted_scan_title_and_revision_do_not_supply_an_update_identity() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        UpdateOutcome, NAMED_UPDATE_REVISION, NAMED_UPDATE_TITLE,
    };

    let scenario = "scan-failure";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle.events.retain(|event| event.event_id == 25);
    assert_eq!(bundle.events.len(), 1);
    for (title, revision) in [
        ("Orchid North Pilot", "1"),
        ("Juniper Finance Rollout", "1"),
        ("Orchid North Pilot", "4294967295"),
    ] {
        let event = &mut bundle.events[0];
        event.context.sensitivity = IntuneSensitivity::Restricted;
        event.message = None;
        event.named_data = vec![
            IntuneNamedValue {
                name: NAMED_UPDATE_TITLE.into(),
                value: title.into(),
            },
            IntuneNamedValue {
                name: NAMED_UPDATE_REVISION.into(),
                value: revision.into(),
            },
        ];
        let snapshot = analyze_fixture(&bundle);
        let chain = &snapshot.update_chain;
        assert_eq!(chain.state, UpdateChainState::ScanFailed);
        assert_eq!(chain.unkeyed_observations.len(), 1);
        let scan = &chain.unkeyed_observations[0];
        assert_eq!(scan.outcome, UpdateOutcome::Failed);
        assert!(scan.key.update_id.is_none() && scan.key.kb_article.is_none());
        assert!(chain.evidence.contains(&scan.context.evidence_ref));
    }
}

#[test]
fn device_shaped_ids_keep_distinct_coverage_citations() {
    let artifact = "LAB-PC-365";
    let ids = ["ABC123XYZ", "SERIAL0123456789"];
    let mut gap = coverage_entry(artifact, "servicing", IntuneArtifactStatus::Missing);
    gap.evidence = ids.iter().map(|id| evidence_ref(id, artifact)).collect();
    let snapshot = analyze_fixture(&UpdateEvidenceBundle {
        extraction_profile: Some(UPDATES_EXTRACTION_PROFILE.into()),
        coverage: vec![gap],
        ..Default::default()
    });
    let row = &snapshot.coverage[0];
    let finding_id = format!("{EVIDENCE_FINDING_PREFIX}/coverage-gap/{}", row.artifact_id);
    let finding = snapshot
        .findings
        .iter()
        .find(|f| f.finding_id == finding_id)
        .unwrap();
    assert_eq!(
        finding.coverage_gap_ids.as_slice(),
        std::slice::from_ref(&row.artifact_id)
    );
    assert_eq!(row.evidence.len(), 2);
    assert_ne!(row.evidence[0].evidence_id, row.evidence[1].evidence_id);
    assert_eq!(finding.evidence.len(), 2);
    for reference in &row.evidence {
        assert_eq!(reference.source_artifact_id, row.artifact_id);
        assert!(finding.evidence.contains(reference));
    }
}

#[test]
fn analysis_preserves_device_edition_across_sensitivity_levels() {
    let scenario = "co-management-workload-not-owned-by-intune";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    for (sensitivity, edition) in [
        (IntuneSensitivity::Public, "Enterprise"),
        (
            IntuneSensitivity::Sensitive,
            "fixture.owner@example.invalid",
        ),
        (IntuneSensitivity::Public, "ABC123XYZ"),
        (IntuneSensitivity::Restricted, "SERIAL0123456789"),
    ] {
        bundle.device.context.as_mut().unwrap().sensitivity = sensitivity;
        bundle.device.edition = Some(edition.into());
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(snapshot.device.edition.as_deref(), Some(edition));
    }
}

#[test]
fn the_privacy_scenario_keeps_the_original_wsus_value() {
    let scenario = "privacy-safe-deterministic-export";
    let (snapshot, _, _) = analyze(scenario);

    let raw = serde_json::to_string(&snapshot).expect("snapshot serializes");
    assert!(
        raw.contains("wsus.example.invalid"),
        "{scenario} must retain the fixture's WSUS value"
    );
}

#[test]
fn coverage_findings_cite_the_denied_artifact_path() {
    let path = r"\\lab-pc-365.example.invalid\Users\fixture.user\WindowsUpdate.log";
    let bundle = UpdateEvidenceBundle {
        coverage: vec![
            coverage_entry(
                path,
                "windowsUpdateClient",
                IntuneArtifactStatus::PermissionDenied,
            ),
            coverage_entry("cbs-log", "servicing", IntuneArtifactStatus::Available),
        ],
        extraction_profile: Some(UPDATES_EXTRACTION_PROFILE.to_owned()),
        ..Default::default()
    };
    let snapshot = analyze_fixture(&bundle);
    assert!(snapshot
        .findings
        .iter()
        .any(|f| f.finding_id.contains(path)));

    let index = snapshot
        .coverage
        .iter()
        .position(|row| row.artifact_id == "cbs-log")
        .unwrap();
    let servicing = &snapshot.coverage[index];
    assert_eq!(servicing.family, "servicing");
    assert_eq!(servicing.status, IntuneArtifactStatus::Available);
    let gap = snapshot
        .coverage
        .iter()
        .find(|c| c.status == IntuneArtifactStatus::PermissionDenied)
        .expect("denied artifact stays visible");
    assert_eq!(gap.family, "windowsUpdateClient");
    assert!(!gap.artifact_id.is_empty());
    let id = format!("{EVIDENCE_FINDING_PREFIX}/coverage-gap/{}", gap.artifact_id);
    let finding = snapshot
        .findings
        .iter()
        .find(|f| f.finding_id == id)
        .expect("the coverage finding still identifies its artifact");
    assert_eq!(finding.coverage_gap_ids, vec![gap.artifact_id.clone()]);
}

#[test]
fn identical_coverage_rows_reduce_to_one_gap() {
    let gap = coverage_entry("cbs-log", "servicing", IntuneArtifactStatus::Missing);
    let mut bundle = UpdateEvidenceBundle {
        coverage: vec![gap.clone()],
        ..Default::default()
    };
    let single = analyze_fixture(&bundle);
    bundle.coverage.push(gap);
    assert_eq!(analyze_fixture(&bundle), single);
}

#[test]
fn contradictory_coverage_is_rejected_in_either_order_at_both_entry_points() {
    use cmtraceopen_parser::intune::device::windows::updates::parse_update_bundle;

    let mut bundle = UpdateEvidenceBundle {
        coverage: vec![
            coverage_entry("cbs-log", "servicing", IntuneArtifactStatus::Available),
            coverage_entry("cbs-log", "servicing", IntuneArtifactStatus::Missing),
        ],
        ..Default::default()
    };
    let rejection = |bundle: &UpdateEvidenceBundle| {
        let typed = analyze_update_bundle(bundle).unwrap_err();
        let json = serde_json::to_string(bundle).unwrap();
        assert_eq!(parse_update_bundle(&json).unwrap_err(), typed);
        typed
    };
    let expected = rejection(&bundle);
    bundle.coverage.reverse();
    assert_eq!(rejection(&bundle), expected);
}

#[test]
fn coverage_gap_cites_only_its_own_artifact_and_preserves_raw_evidence_on_replay() {
    let mut gap = coverage_entry("cbs-log", "servicing", IntuneArtifactStatus::Missing);
    let matching = evidence_ref("capture-note", "cbs-log");
    gap.evidence = vec![matching.clone(), evidence_ref("other-note", "ghost")];
    let bundle = UpdateEvidenceBundle {
        coverage: vec![gap],
        ..Default::default()
    };
    let snapshot = analyze_fixture(&bundle);
    assert_eq!(snapshot.coverage, bundle.coverage);
    let id = format!("{EVIDENCE_FINDING_PREFIX}/coverage-gap/cbs-log");
    let finding = snapshot
        .findings
        .iter()
        .find(|f| f.finding_id == id)
        .unwrap();
    assert_eq!(finding.coverage_gap_ids, ["cbs-log"]);
    assert_eq!(finding.evidence, [matching]);

    let mut replay: UpdateSnapshot =
        serde_json::from_value(serde_json::to_value(&snapshot).unwrap()).unwrap();
    replay.findings.clear();
    replay.findings = derive_findings(&replay);
    assert_eq!(replay, snapshot);
}

#[test]
fn distinct_coverage_rows_keep_their_own_gap_citations() {
    let bundle = UpdateEvidenceBundle {
        coverage: [
            r"C:\Users\fixture.one\a.log",
            r"D:\Users\fixture.two\a.log",
            "coverage[0]",
        ]
        .into_iter()
        .map(|id| coverage_entry(id, "servicing", IntuneArtifactStatus::Missing))
        .collect(),
        extraction_profile: Some(UPDATES_EXTRACTION_PROFILE.to_owned()),
        ..Default::default()
    };
    let snapshot = analyze_fixture(&bundle);
    let ids: BTreeSet<_> = snapshot
        .coverage
        .iter()
        .map(|row| &row.artifact_id)
        .collect();
    assert_eq!(ids.len(), 3);
    for id in ids {
        let expected = format!("{EVIDENCE_FINDING_PREFIX}/coverage-gap/{id}");
        let finding = snapshot
            .findings
            .iter()
            .find(|f| f.finding_id == expected)
            .unwrap();
        assert_eq!(
            finding.coverage_gap_ids.as_slice(),
            std::slice::from_ref(id)
        );
    }
}

#[test]
fn corroborating_line_and_finding_cite_the_original_artifact() {
    let scenario = "install-failure-with-servicing-corroboration";
    let mut manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let row = manifest["artifacts"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|row| row["artifactId"] == "cbs-log")
        .unwrap();
    let path = r"\\fixture-host\Users\fixture.user\CBS.log";
    row["artifactId"] = Value::from(path);
    let snapshot = analyze_fixture(&build_bundle(scenario, &manifest));
    assert!(snapshot.coverage.iter().any(|row| row.artifact_id == path));
    let raw = evidence_ref(&format!("{path}#2"), path);
    assert!(snapshot.findings.iter().any(|f| f.evidence.contains(&raw)));
    assert!(snapshot
        .update_chain
        .transactions
        .iter()
        .any(|t| t.corroborating_evidence.contains(&raw)));
}

#[test]
fn unknown_coverage_family_keeps_its_gap_and_finding() {
    let private = "private-wufb-host.example.invalid";
    let artifact_id = "policy-report-gap";
    let citation = IntuneEvidenceRef {
        evidence_id: "policy-report-citation".into(),
        source_artifact_id: artifact_id.into(),
    };
    let mut gap = coverage_entry(artifact_id, private, IntuneArtifactStatus::Missing);
    gap.evidence = vec![citation.clone()];
    let snapshot = analyze_fixture(&UpdateEvidenceBundle {
        coverage: vec![
            gap,
            coverage_entry(
                "mdm-admin-events",
                "mdmDiagnostics",
                IntuneArtifactStatus::Available,
            ),
            coverage_entry("cbs-log", "servicing", IntuneArtifactStatus::Available),
        ],
        extraction_profile: Some(UPDATES_EXTRACTION_PROFILE.to_owned()),
        ..Default::default()
    });
    let finding_id = format!("{EVIDENCE_FINDING_PREFIX}/coverage-gap/{artifact_id}");
    assert!(snapshot
        .coverage
        .iter()
        .any(|row| row.artifact_id == artifact_id && row.family == private));
    assert!(snapshot
        .findings
        .iter()
        .any(|finding| finding.finding_id == finding_id && finding.summary.contains(private)));
    let gap = snapshot
        .coverage
        .iter()
        .find(|row| row.artifact_id == artifact_id)
        .unwrap();
    let finding = snapshot
        .findings
        .iter()
        .find(|finding| finding.finding_id == finding_id)
        .unwrap();
    assert_eq!(gap.status, IntuneArtifactStatus::Missing);
    assert_eq!(
        finding.coverage_gap_ids.as_slice(),
        std::slice::from_ref(&gap.artifact_id)
    );
    assert_eq!(gap.evidence, vec![citation]);
    assert_eq!(finding.evidence, gap.evidence);
}

#[test]
fn re_reducing_the_same_bundle_produces_the_same_snapshot() {
    for scenario in SCENARIOS {
        let root = scenario_root(scenario);
        let manifest = load_json(&root.join("manifest.json"));
        let bundle = build_bundle(scenario, &manifest);
        let first = serde_json::to_string(&analyze_fixture(&bundle)).unwrap();
        let second = serde_json::to_string(&analyze_fixture(&bundle)).unwrap();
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

    let snapshot = analyze_fixture(&bundle);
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
        analyze_fixture(&bundle).update_chain.reboot_pending,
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
        analyze_fixture(&capped).update_chain.reboot_pending,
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
        extraction_profile: Some(UPDATES_EXTRACTION_PROFILE.to_owned()),
        ..Default::default()
    };
    assert!(
        !has_policy_not_observed(&analyze_fixture(&servicing_only)),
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
        extraction_profile: Some(UPDATES_EXTRACTION_PROFILE.to_owned()),
        ..Default::default()
    };
    assert!(
        has_policy_not_observed(&analyze_fixture(&with_policy_gap)),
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

#[test]
fn extraction_profile_gates_both_chains_for_typed_and_parsed_evidence() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        parse_update_bundle, ChainLinkState,
    };

    let scenario = "policy-applied-update-installed-no-observed-restart";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    assert_eq!(
        bundle.extraction_profile.as_deref(),
        Some(UPDATES_EXTRACTION_PROFILE)
    );
    let baseline = analyze_fixture(&bundle);
    assert_eq!(baseline.policy_chain.state, PolicyChainState::Applied);
    assert_eq!(baseline.update_chain.state, UpdateChainState::Installed);
    assert_eq!(baseline.update_chain.reboot_pending, Some(false));

    let mut capped = bundle.clone();
    for entry in &mut capped.coverage {
        if entry.family == "windowsUpdateClient" {
            entry.status = IntuneArtifactStatus::Capped;
        }
    }
    let partial = analyze_fixture(&capped);
    assert_eq!(partial.policy_chain.state, PolicyChainState::Applied);
    assert_eq!(partial.update_chain.state, UpdateChainState::Installed);
    assert_eq!(partial.update_chain.reboot_pending, None);

    for profile in [
        None,
        Some(""),
        Some("  "),
        Some("future-profile-v99"),
        Some("intune-windows-updates-1 "),
    ] {
        bundle.extraction_profile = profile.map(str::to_owned);
        let empty = analyze_fixture(&UpdateEvidenceBundle {
            extraction_profile: bundle.extraction_profile.clone(),
            ..Default::default()
        });
        assert_eq!(empty.policy_chain.state, PolicyChainState::NotObserved);
        assert_eq!(empty.update_chain.state, UpdateChainState::NotObserved);
        let parsed = parse_update_bundle(&serde_json::to_string(&bundle).unwrap()).unwrap();
        for input in [&bundle, &parsed] {
            let snapshot = analyze_fixture(input);
            assert_eq!(
                (snapshot.policy_chain.state, snapshot.update_chain.state),
                (
                    PolicyChainState::InsufficientEvidence,
                    UpdateChainState::InsufficientEvidence
                ),
                "profile {profile:?}"
            );
            assert_eq!(
                snapshot.input_coverage.extraction_profile.as_deref(),
                profile
            );
            assert_eq!(
                snapshot.input_coverage.extraction_profile_unsupported,
                profile.is_some()
            );
            assert_eq!(snapshot.generated_at_utc, baseline.generated_at_utc);
            assert_eq!(snapshot.coverage, baseline.coverage);
            assert_eq!(snapshot.update_chain.reboot_pending, None);
            assert_eq!(snapshot.linkage.state, ChainLinkState::NotLinked);
            assert!(snapshot.update_chain.transactions.is_empty());
            assert!(snapshot
                .findings
                .iter()
                .all(|f| !f.finding_id.starts_with(POLICY_FINDING_PREFIX)
                    && !f.finding_id.starts_with(UPDATE_FINDING_PREFIX)));
        }
    }
}

#[test]
fn extraction_profile_gates_only_the_chain_with_supplied_records() {
    use cmtraceopen_parser::intune::device::windows::updates::ChainLinkState;
    let scenario = "policy-applied-update-installed-no-observed-restart";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let fixture = build_bundle(scenario, &manifest);
    for (id, policy, update, admitted_policy, admitted_update) in [
        (
            814,
            PolicyChainState::InsufficientEvidence,
            UpdateChainState::NotObserved,
            PolicyChainState::Applied,
            UpdateChainState::NotObserved,
        ),
        (
            19,
            PolicyChainState::NotObserved,
            UpdateChainState::InsufficientEvidence,
            PolicyChainState::NotObserved,
            UpdateChainState::Installed,
        ),
    ] {
        let event = fixture
            .events
            .iter()
            .find(|event| event.event_id == id)
            .unwrap();
        let mut input = UpdateEvidenceBundle {
            events: vec![event.clone()],
            ..Default::default()
        };
        for profile in [None, Some("future-profile-v99")] {
            input.extraction_profile = profile.map(str::to_owned);
            let withheld = analyze_fixture(&input);
            assert_eq!(withheld.policy_chain.state, policy);
            assert_eq!(withheld.update_chain.state, update);
            assert!(withheld.update_chain.transactions.is_empty());
            assert_eq!(withheld.linkage.state, ChainLinkState::NotLinked);
            assert!(withheld.findings.is_empty());
        }
        input.extraction_profile = fixture.extraction_profile.clone();
        let admitted = analyze_fixture(&input);
        assert_eq!(admitted.policy_chain.state, admitted_policy);
        assert_eq!(admitted.update_chain.state, admitted_update);
    }
}

#[test]
fn extraction_profile_rejects_non_string_values_before_reduction() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        parse_update_bundle, UpdateBundleError,
    };

    let mut input = serde_json::to_value(single_install_event()).unwrap();
    for invalid in [
        serde_json::json!(1),
        serde_json::json!(true),
        serde_json::json!({}),
        serde_json::json!([]),
    ] {
        input["extractionProfile"] = invalid;
        assert!(matches!(
            parse_update_bundle(&input.to_string()),
            Err(UpdateBundleError::InvalidJson(_))
        ));
    }
    input["extractionProfile"] = Value::Null;
    let parsed = parse_update_bundle(&input.to_string()).unwrap();
    assert_eq!(parsed.extraction_profile, None);
    assert_eq!(
        analyze_fixture(&parsed).update_chain.state,
        UpdateChainState::InsufficientEvidence
    );
}

#[test]
fn extraction_profile_is_rechecked_when_deriving_findings_from_a_populated_snapshot() {
    let (mut snapshot, _, _) = analyze("contradictory-order-with-unreadable-artifact");
    let admitted = derive_findings(&snapshot);
    assert!(admitted
        .iter()
        .any(|f| f.finding_id == "intune/windows/updates/policy/applied"));
    assert!(admitted.iter().any(|f| f
        .finding_id
        .starts_with("intune/windows/updates/evidence/contradictory-order/")));
    let gap = admitted
        .iter()
        .find(|f| {
            f.finding_id
                == "intune/windows/updates/evidence/coverage-gap/wu-client-events-malformed"
        })
        .unwrap();
    assert_eq!(gap.coverage_gap_ids, ["wu-client-events-malformed"]);
    for version in [0, 2, u32::MAX] {
        let mut unsupported = snapshot.clone();
        unsupported.schema_version = version;
        assert_eq!(
            derive_findings(&unsupported).as_slice(),
            std::slice::from_ref(gap)
        );
    }
    for (profile, unsupported) in [
        (None, false),
        (Some("future-profile-v99"), true),
        (Some("future-profile-v99"), false),
        (Some(UPDATES_EXTRACTION_PROFILE), true),
    ] {
        snapshot.input_coverage.extraction_profile = profile.map(str::to_owned);
        snapshot.input_coverage.extraction_profile_unsupported = unsupported;
        assert_eq!(
            derive_findings(&snapshot).as_slice(),
            std::slice::from_ref(gap),
            "profile {profile:?}, unsupported {unsupported}"
        );
    }
}

#[test]
fn unsupported_extraction_cannot_establish_a_pending_restart() {
    let scenario = "reboot-pending";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    assert_eq!(
        analyze_fixture(&bundle).update_chain.reboot_pending,
        Some(true)
    );
    bundle.extraction_profile = Some("future-profile-v99".into());
    let snapshot = analyze_fixture(&bundle);
    assert!(snapshot.input_coverage.extraction_profile_unsupported);
    assert_eq!(
        snapshot.update_chain.state,
        UpdateChainState::InsufficientEvidence
    );
    assert_eq!(snapshot.update_chain.reboot_pending, None);
    assert!(reboot_confidence(&snapshot).is_none());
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
        analyze_fixture(&undescribed).update_chain.reboot_pending,
        None,
        "{scenario}: an undescribed client channel is not an empty one"
    );
}

#[test]
fn servicing_logs_alone_cannot_establish_that_no_restart_is_pending() {
    let scenario = "install-failure-with-servicing-corroboration";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    assert_eq!(
        analyze_fixture(&bundle).update_chain.reboot_pending,
        Some(false)
    );

    bundle
        .events
        .retain(|event| event.context.evidence_ref.source_artifact_id != "wu-client-events");
    let logs = std::mem::take(&mut bundle.supplemental_logs);
    assert_eq!(analyze_fixture(&bundle).update_chain.reboot_pending, None);

    bundle.supplemental_logs = logs;
    let chain = analyze_fixture(&bundle).update_chain;
    let [tx] = chain.transactions.as_slice() else {
        panic!("expected one servicing-only transaction");
    };
    assert_eq!(tx.key.kb_article.as_deref(), Some("KB5000003"));
    assert!(tx.evidence.is_empty());
    assert_eq!(
        tx.corroborating_evidence,
        [
            evidence_ref("cbs-log#2", "cbs-log"),
            evidence_ref("dism-log#2", "dism-log"),
        ]
    );
    assert_eq!(chain.reboot_pending, None);
}

#[test]
fn excluded_client_restart_records_prevent_a_negative_restart_claim() {
    let scenario = "reboot-pending";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let bundle = build_bundle(scenario, &manifest);
    assert_eq!(
        analyze_fixture(&bundle).update_chain.reboot_pending,
        Some(true)
    );

    let mut undeclared = bundle.clone();
    undeclared.extraction_profile = None;
    let undeclared = analyze_fixture(&undeclared);
    assert_eq!(undeclared.update_chain.reboot_pending, None);
    assert!(reboot_confidence(&undeclared).is_none());

    let mut control = bundle.clone();
    control.events.retain(|event| event.event_id != 21);
    control
        .events
        .iter_mut()
        .find(|event| event.event_id == 814)
        .unwrap()
        .context
        .parse_state = IntuneParseState::Malformed;
    assert_eq!(
        analyze_fixture(&control).update_chain.reboot_pending,
        Some(false)
    );

    let pending = ["unusable-records", "unknown-schema"].map(|gap| {
        let mut incomplete = bundle.clone();
        let restart = incomplete
            .events
            .iter_mut()
            .find(|event| event.event_id == 21)
            .unwrap();
        if gap == "unusable-records" {
            restart.context.parse_state = IntuneParseState::Malformed;
        } else {
            restart.event_version = Some(1);
        }
        let snapshot = analyze_fixture(&incomplete);
        assert_eq!(snapshot.update_chain.state, UpdateChainState::Installed);
        assert_eq!(
            cited_evidence(&snapshot, &format!("intune/windows/updates/evidence/{gap}")),
            vec!["wu-21"]
        );
        assert!(reboot_confidence(&snapshot).is_none());
        snapshot.update_chain.reboot_pending
    });
    assert_eq!(pending, [None, None]);
}

#[test]
fn an_undated_restart_survives_a_dated_install_and_incomplete_extraction() {
    let scenario = "reboot-pending";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    assert_eq!(
        bundle.extraction_profile.as_deref(),
        Some(UPDATES_EXTRACTION_PROFILE)
    );
    bundle
        .coverage
        .iter_mut()
        .find(|entry| entry.family == "windowsUpdateClient")
        .unwrap()
        .status = IntuneArtifactStatus::Capped;
    let placed = analyze_fixture(&bundle);
    assert!(!placed.input_coverage.extraction_profile_unsupported);
    assert_eq!(placed.update_chain.reboot_pending, Some(true));
    assert!(reboot_confidence(&placed).is_some());

    bundle
        .events
        .iter_mut()
        .find(|event| event.event_id == 21)
        .unwrap()
        .context
        .source_timestamp = None;
    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(snapshot.update_chain.reboot_pending, Some(true));
        assert_eq!(
            reboot_confidence(&snapshot),
            Some(IntuneFindingConfidence::Medium)
        );
        assert!(
            cited_evidence(&snapshot, "intune/windows/updates/update/reboot-pending")
                .iter()
                .any(|id| id == "wu-21")
        );
        let [tx] = snapshot.update_chain.transactions.as_slice() else {
            panic!("the install and pending restart share one update key");
        };
        assert_eq!(tx.state, UpdateTransactionState::InsufficientEvidence);
        assert_eq!(
            snapshot.update_chain.state,
            UpdateChainState::InsufficientEvidence
        );
        assert!(!snapshot.findings.iter().any(|finding| {
            finding
                .finding_id
                .starts_with("intune/windows/updates/update/installed/")
        }));
        bundle.events.reverse();
    }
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
        reboot_confidence(&analyze_fixture(&bundle)),
        Some(IntuneFindingConfidence::High),
        "{scenario}: a placed capture supports the High-confidence claim"
    );

    let mut unplaced = bundle.clone();
    for event in &mut unplaced.events {
        event.context.source_timestamp = None;
    }
    assert_eq!(
        reboot_confidence(&analyze_fixture(&unplaced)),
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

    let snapshot = analyze_fixture(&bundle);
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
fn duplicate_service_guid_fields_must_agree_to_name_the_scanned_source() {
    let scenario = "effective-wsus-source-when-wufb-expected";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    for (first, second, agree) in [
        (
            "{3DA21691-E39D-4da6-8A4B-B43877BCB1B7}",
            "9482f4b4-e343-43b6-b170-9a65bc822c77",
            false,
        ),
        (
            "{ABCDEFAB-0000-4000-8000-000000000001}",
            "abcdefab-0000-4000-8000-000000000001",
            true,
        ),
    ] {
        let mut bundle = build_bundle(scenario, &manifest);
        if agree {
            bundle.device.expected_update_source = Some(UpdateSource::Unknown(second.into()));
        }
        let fields = &mut bundle.events[0].named_data;
        fields
            .iter_mut()
            .find(|field| field.name == "serviceGuid")
            .unwrap()
            .value = first.into();
        fields.push(IntuneNamedValue {
            name: "SERVICEGUID".into(),
            value: second.into(),
        });

        for reversed in [false, true] {
            let snapshot = analyze_fixture(&bundle);
            let source = &snapshot.policy_chain.effective_source;
            assert_eq!(
                source.scanned.is_some(),
                agree,
                "{first}, {second}, reversed={reversed}"
            );
            if agree {
                assert_eq!(source.matches_expectation, Some(true));
                assert_eq!(source.scanned_evidence.len(), 1);
                assert_eq!(source.scanned_evidence[0].evidence_id, "wu-26");
            }
            bundle.events[0].named_data.reverse();
        }
    }
}

#[test]
fn a_source_mismatch_uses_configuration_wording_without_a_usable_scan() {
    let scenario = "effective-wsus-source-when-wufb-expected";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let finding_id = format!("{POLICY_FINDING_PREFIX}/effective-source-mismatch");
    for (version, parse_state, unusable_guid, scanned) in [
        (1, IntuneParseState::Parsed, false, true),
        (1, IntuneParseState::Malformed, false, false),
        (1, IntuneParseState::Parsed, true, false),
        (255, IntuneParseState::Parsed, false, false),
    ] {
        let mut bundle = build_bundle(scenario, &manifest);
        let event = &mut bundle.events[0];
        event.event_version = Some(version);
        event.context.parse_state = parse_state;
        if unusable_guid {
            event
                .named_data
                .iter_mut()
                .find(|field| field.name == "serviceGuid")
                .unwrap()
                .value = "not-a-guid".into();
        }

        let snapshot = analyze_fixture(&bundle);
        assert_eq!(
            snapshot.policy_chain.effective_source.scanned.is_some(),
            scanned
        );
        let finding = snapshot
            .findings
            .iter()
            .find(|finding| finding.finding_id == finding_id)
            .expect("the configured WSUS source differs from the WUfB expectation");
        let mut expected_evidence = vec!["reg-usewuserver", "reg-wuserver"];
        if scanned {
            expected_evidence.push("wu-26");
            assert_eq!(finding.confidence, IntuneFindingConfidence::High);
        } else {
            assert_eq!(finding.confidence, IntuneFindingConfidence::Medium);
            let wording = format!("{} {}", finding.title, finding.summary).to_ascii_lowercase();
            assert!(wording.contains("configured"), "{wording}");
            assert!(!wording.contains("observed '"), "{wording}");
            assert!(!wording.contains("device is not using"), "{wording}");
        }
        assert_eq!(cited_evidence(&snapshot, &finding_id), expected_evidence);
    }
}

#[test]
fn an_undated_wsus_detection_has_at_most_medium_mismatch_confidence() {
    let scenario = "effective-wsus-source-when-wufb-expected";
    let mut fixture = build_bundle(
        scenario,
        &load_json(&scenario_root(scenario).join("manifest.json")),
    );
    let mut event = fixture.events.remove(0);
    event.event_version = Some(1);
    event.context.source_timestamp = None;
    let snapshot = analyze_fixture(&UpdateEvidenceBundle {
        device: fixture.device,
        events: vec![event],
        extraction_profile: fixture.extraction_profile,
        ..Default::default()
    });

    let source = &snapshot.policy_chain.effective_source;
    assert_eq!(
        source.expected,
        Some(UpdateSource::WindowsUpdateForBusiness)
    );
    assert_eq!(source.scanned, Some(UpdateSource::Wsus));
    assert_eq!(source.matches_expectation, Some(false));
    let finding_id = format!("{POLICY_FINDING_PREFIX}/effective-source-mismatch");
    let finding = snapshot
        .findings
        .iter()
        .find(|f| f.finding_id == finding_id)
        .expect("the undated detection still identifies a WSUS mismatch");
    assert_eq!(cited_evidence(&snapshot, &finding_id), ["wu-26"]);
    assert!(matches!(
        finding.confidence,
        IntuneFindingConfidence::Low | IntuneFindingConfidence::Medium
    ));
}

#[test]
fn a_newer_malformed_service_guid_cannot_inherit_a_prior_scan_source() {
    let scenario = "effective-wsus-source-when-wufb-expected";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let mut newer = bundle.events[0].clone();
    newer.context.evidence_ref.evidence_id = "wu-27".into();
    let time = newer.context.source_timestamp.as_mut().unwrap();
    time.raw_text = "2026-07-31T02:00:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    newer
        .named_data
        .iter_mut()
        .find(|field| field.name == "serviceGuid")
        .unwrap()
        .value = "not-a-guid".into();
    bundle.events.push(newer);

    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(snapshot.update_chain.unkeyed_observations.len(), 2);
        assert_eq!(snapshot.input_coverage.unusable_records, 0);
        let source = &snapshot.policy_chain.effective_source;
        assert_eq!(source.scanned, None);
        assert_eq!(source.configured, Some(UpdateSource::Wsus));
        assert!(!snapshot.findings.iter().any(|finding| {
            finding.finding_id.ends_with("/effective-source-mismatch")
                && finding.confidence == IntuneFindingConfidence::High
        }));
        bundle.events.reverse();
    }
}

#[test]
fn a_newer_scan_with_conflicting_service_guids_cannot_inherit_an_older_source() {
    let scenario = "effective-wsus-source-when-wufb-expected";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let mut newer = bundle.events[0].clone();
    assert_eq!(newer.event_id, 26);
    newer.context.evidence_ref.evidence_id = "wu-27".into();
    let time = newer.context.source_timestamp.as_mut().unwrap();
    time.raw_text = "2026-07-31T02:00:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());

    let mut control = bundle.clone();
    let mut without_service = newer.clone();
    without_service
        .named_data
        .retain(|field| !field.name.eq_ignore_ascii_case("serviceGuid"));
    control.events.push(without_service);
    let snapshot = analyze_fixture(&control);
    let source = &snapshot.policy_chain.effective_source;
    assert_eq!(source.scanned, Some(UpdateSource::Wsus));
    assert_eq!(source.scanned_evidence.len(), 1);
    assert_eq!(source.scanned_evidence[0].evidence_id, "wu-26");

    newer.named_data.push(IntuneNamedValue {
        name: "SERVICEGUID".into(),
        value: "9482f4b4-e343-43b6-b170-9a65bc822c77".into(),
    });
    bundle.events.push(newer);
    let snapshot = analyze_fixture(&bundle);
    let source = &snapshot.policy_chain.effective_source;
    assert_eq!(source.scanned, None);
    assert_eq!(source.matches_expectation, None);
    assert_eq!(
        source
            .scanned_evidence
            .iter()
            .map(|reference| reference.evidence_id.as_str())
            .collect::<Vec<_>>(),
        vec!["wu-26", "wu-27"]
    );
    assert!(!snapshot.findings.iter().any(|finding| {
        finding.finding_id.ends_with("/effective-source-mismatch")
            && finding.confidence == IntuneFindingConfidence::High
    }));
}

#[test]
fn service_guid_spelling_does_not_change_the_scanned_source() {
    let scenario = "effective-wsus-source-when-wufb-expected";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let lower = "abcdefab-0000-4000-8000-000000000001";
    let braced = "{ABCDEFAB-0000-4000-8000-000000000001}";
    bundle.device.expected_update_source = Some(UpdateSource::Unknown(lower.into()));
    bundle.events[0]
        .named_data
        .iter_mut()
        .find(|v| v.name == "serviceGuid")
        .unwrap()
        .value = braced.into();
    let snapshot = analyze_fixture(&bundle);
    let s = &snapshot.policy_chain.effective_source;
    assert_eq!(s.scanned, Some(UpdateSource::Unknown(braced.into())));
    assert_eq!(s.matches_expectation, Some(true));
    assert!(!snapshot
        .findings
        .iter()
        .any(|f| f.finding_id.ends_with("/effective-source-mismatch")));

    for (guid, same) in [
        (lower, true),
        ("abcdefab-0000-4000-8000-000000000002", false),
    ] {
        let mut peer = bundle.events[0].clone();
        peer.context.evidence_ref.evidence_id = "wu-27".into();
        peer.named_data
            .iter_mut()
            .find(|v| v.name == "serviceGuid")
            .unwrap()
            .value = guid.into();
        bundle.events.push(peer);
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let s = &snapshot.policy_chain.effective_source;
            assert_eq!(s.scanned.is_some(), same);
            assert_eq!(s.matches_expectation, same.then_some(true));
            assert_eq!(s.scanned_evidence.len(), 2);
            bundle.events.reverse();
        }
        bundle.events.pop();
    }
}

#[test]
fn conflicting_scans_without_a_latest_service_cannot_prove_a_mismatch() {
    use cmtraceopen_parser::intune::device::windows::updates::ChainLinkState;

    let scenario = "effective-wsus-source-when-wufb-expected";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    for timed in [true, false] {
        for id in ["wu-25", "wu-27"] {
            let mut bundle = build_bundle(scenario, &manifest);
            let mut public = bundle.events[0].clone();
            public.context.evidence_ref.evidence_id = id.into();
            public
                .named_data
                .iter_mut()
                .find(|v| v.name == "serviceGuid")
                .unwrap()
                .value = "9482f4b4-e343-43b6-b170-9a65bc822c77".into();
            bundle.events.push(public);
            if !timed {
                for event in &mut bundle.events {
                    event.context.source_timestamp = None;
                }
            }
            let snapshot = analyze_fixture(&bundle);
            let source = &snapshot.policy_chain.effective_source;
            assert_eq!(source.configured, Some(UpdateSource::Wsus));
            assert_eq!(source.scanned_evidence.len(), 2);
            assert_eq!(source.scanned, None, "timed={timed}, id={id}");
            assert_eq!(source.matches_expectation, None);
            assert_eq!(snapshot.linkage.state, ChainLinkState::NotLinked);
            assert!(!snapshot
                .findings
                .iter()
                .any(|f| f.finding_id.ends_with("/effective-source-mismatch")));

            let mut later = bundle.events[1].clone();
            later.context.evidence_ref.evidence_id = "a-later".into();
            later.context.source_timestamp = build_bundle(scenario, &manifest).events[0]
                .context
                .source_timestamp
                .clone();
            let time = later.context.source_timestamp.as_mut().unwrap();
            time.raw_text = "2026-07-31T02:00:00Z".into();
            time.normalized_utc = Some("2026-07-31T02:00:00Z".into());
            bundle.events.insert(0, later);
            let resolved = analyze_fixture(&bundle);
            let source = &resolved.policy_chain.effective_source;
            assert_eq!(source.scanned_evidence.len(), 3);
            assert_eq!(source.scanned, Some(UpdateSource::WindowsUpdate));
            assert_eq!(source.matches_expectation, Some(true));
            assert_eq!(resolved.linkage.state, ChainLinkState::SourceDisagreement);
        }
    }
}

#[test]
fn update_policy_requires_machine_registry_provenance() {
    let scenario = "policy-applied-update-installed-no-observed-restart";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle.events.clear();
    for (hive, kind) in [
        ("HKCU", IntuneSourceKind::Registry),
        ("HKEY_CURRENT_USER", IntuneSourceKind::Registry),
        ("", IntuneSourceKind::Registry),
        ("HKLM_BACKUP", IntuneSourceKind::Registry),
        ("HKEY_LOCAL_MACHINE_OTHER", IntuneSourceKind::Registry),
        ("HKLM", IntuneSourceKind::EventLog),
    ] {
        let provenance = &mut bundle.registry_facts[0].context.provenance;
        provenance.registry.as_mut().unwrap().hive = hive.into();
        provenance.source_kind = kind;
        let policy = analyze_fixture(&bundle).policy_chain;
        assert!(policy.observations.is_empty(), "hive={hive}");
        assert!(policy.conflicts.is_empty());
        assert_eq!(policy.effective_source.configured, None);
    }
}

#[test]
fn opposing_user_policy_cannot_override_or_conflict_with_machine_policy() {
    let scenario = "policy-applied-update-installed-no-observed-restart";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle.events.clear();
    let mut shadow = bundle.registry_facts[0].clone();
    shadow.context.evidence_ref.evidence_id = "user-selector".into();
    shadow.context.provenance.registry.as_mut().unwrap().hive = "HKCU".into();
    shadow.value = Some("1".into());
    bundle.registry_facts.push(shadow);
    for hive in ["hKlM", "Hkey_Local_Machine"] {
        let provenance = &mut bundle.registry_facts[0].context.provenance;
        provenance.registry.as_mut().unwrap().hive = hive.into();
        for _ in 0..2 {
            let policy = analyze_fixture(&bundle).policy_chain;
            assert_eq!(policy.observations.len(), 1);
            assert!(policy.conflicts.is_empty());
            assert_eq!(
                policy.effective_source.configured,
                Some(UpdateSource::WindowsUpdateForBusiness)
            );
            bundle.registry_facts.reverse();
        }
    }
}

#[test]
fn policy_manager_requires_a_recognized_setting_with_a_usable_value() {
    use cmtraceopen_parser::intune::device::windows::updates::POLICY_MANAGER_UPDATE_KEY;

    let scenario = "policy-applied-update-installed-no-observed-restart";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle.events.clear();
    let registry = bundle.registry_facts[0]
        .context
        .provenance
        .registry
        .as_mut()
        .unwrap();
    registry.key = POLICY_MANAGER_UPDATE_KEY.into();
    let selector = registry.value_name.clone().unwrap();
    for (name, value) in [
        (Some("PRIVATE-SRV01"), Some("0")),
        (None, Some("0")),
        (Some(selector.as_str()), None),
        (Some(selector.as_str()), Some("malformed")),
    ] {
        let fact = &mut bundle.registry_facts[0];
        fact.context
            .provenance
            .registry
            .as_mut()
            .unwrap()
            .value_name = name.map(str::to_owned);
        fact.value = value.map(str::to_owned);
        let snapshot = analyze_fixture(&bundle);
        assert!(
            snapshot.policy_chain.observations.is_empty(),
            "{name:?}={value:?}"
        );
        assert_eq!(snapshot.policy_chain.state, PolicyChainState::NotObserved);
        assert!(!serde_json::to_string(&snapshot)
            .unwrap()
            .contains("PRIVATE-SRV01"));
    }
}

#[test]
fn policy_manager_wsus_requires_both_the_selector_and_service_url() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        POLICY_MANAGER_UPDATE_KEY, UPDATE_SERVICE_URL_VALUE,
    };

    let scenario = "policy-applied-update-installed-no-observed-restart";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle.events.clear();
    let mut public = bundle.registry_facts[0].clone();
    let mut assess = |facts| {
        bundle.registry_facts = facts;
        let source = analyze_fixture(&bundle).policy_chain.effective_source;
        (source.configured, source.matches_expectation)
    };
    let public_result = (Some(UpdateSource::WindowsUpdateForBusiness), Some(true));
    assert_eq!(assess(vec![public.clone()]), public_result);
    public.context.provenance.registry.as_mut().unwrap().key = POLICY_MANAGER_UPDATE_KEY.into();
    let mut managed = public.clone();
    managed.value = Some("1".into());
    let mut url = public.clone();
    url.context.evidence_ref.evidence_id = "reg-service-url".into();
    url.context.provenance.registry.as_mut().unwrap().value_name =
        Some(UPDATE_SERVICE_URL_VALUE.into());
    url.value = Some("https://wsus.example.invalid".into());

    assert_eq!(assess(vec![public.clone()]), public_result);
    assert_eq!(
        assess(vec![managed.clone(), url.clone()]),
        (Some(UpdateSource::Wsus), Some(false))
    );
    assert_eq!(assess(vec![public, url.clone()]), public_result);
    assert_eq!(
        [assess(vec![url.clone()]), assess(vec![managed.clone()])],
        [(None, None), (None, None)],
        "neither an endpoint nor a WSUS selector establishes redirection alone"
    );

    url.context.source_timestamp = single_install_event().events[0]
        .context
        .source_timestamp
        .clone();
    let populated = url.value.clone();
    for cleared in [None, Some("  ".to_owned())] {
        bundle.registry_facts = vec![managed.clone()];
        for (id, second, value, active) in [
            ("initial-url", 0, populated.clone(), true),
            ("cleared-url", 1, cleared, false),
            ("tied-url", 1, populated.clone(), false),
            ("restored-url", 2, populated.clone(), true),
        ] {
            url.context.evidence_ref.evidence_id = id.into();
            let time = url.context.source_timestamp.as_mut().unwrap();
            time.raw_text = format!("2026-07-31T01:00:0{second}Z");
            time.normalized_utc = Some(time.raw_text.clone());
            url.value = value;
            bundle.registry_facts.push(url.clone());
            for _ in 0..2 {
                let snapshot = analyze_fixture(&bundle);
                let source = &snapshot.policy_chain.effective_source;
                assert_eq!(source.scanned, None);
                assert_eq!(
                    source.configured,
                    active.then_some(UpdateSource::Wsus),
                    "{id}"
                );
                assert_eq!(source.matches_expectation, active.then_some(false));
                assert_eq!(
                    snapshot
                        .findings
                        .iter()
                        .any(|f| f.finding_id.ends_with("/effective-source-mismatch")),
                    active
                );
                assert!(!source
                    .configured_evidence
                    .iter()
                    .any(|e| e.evidence_id == "cleared-url"));
                if active {
                    assert!(source
                        .configured_evidence
                        .contains(&url.context.evidence_ref));
                }
                bundle.registry_facts.reverse();
            }
        }
    }
}

#[test]
fn a_hostless_policy_manager_service_url_cannot_establish_wsus() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        POLICY_MANAGER_UPDATE_KEY, UPDATE_SERVICE_URL_VALUE,
    };

    let scenario = "policy-applied-update-installed-no-observed-restart";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle.events.clear();
    let mut managed = bundle.registry_facts[0].clone();
    managed.context.provenance.registry.as_mut().unwrap().key = POLICY_MANAGER_UPDATE_KEY.into();
    managed.value = Some("1".into());
    let mut url = managed.clone();
    url.context.evidence_ref.evidence_id = "hostless-url".into();
    url.context.provenance.registry.as_mut().unwrap().value_name =
        Some(UPDATE_SERVICE_URL_VALUE.into());
    url.value = Some("https://".into());
    let invalid = url.context.evidence_ref.clone();
    bundle.registry_facts = vec![managed, url];
    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        let source = &snapshot.policy_chain.effective_source;
        assert_eq!(source.scanned, None);
        assert_eq!(source.configured, None);
        assert_eq!(source.matches_expectation, None);
        assert!(!source.configured_evidence.contains(&invalid));
        assert!(!snapshot
            .findings
            .iter()
            .any(|f| f.finding_id.ends_with("/effective-source-mismatch")));
        bundle.registry_facts.reverse();
    }
}

#[test]
fn a_wsus_url_alone_does_not_establish_active_redirection() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        ChainLinkState, USE_WU_SERVER_VALUE,
    };

    let scenario = "effective-wsus-source-when-wufb-expected";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let scans = std::mem::take(&mut bundle.events);
    let switch = bundle
        .registry_facts
        .iter()
        .position(|fact| {
            fact.context
                .provenance
                .registry
                .as_ref()
                .unwrap()
                .value_name
                .as_deref()
                == Some(USE_WU_SERVER_VALUE)
        })
        .unwrap();
    for (value, expected, agrees) in [
        ("1", UpdateSource::Wsus, false),
        ("0", UpdateSource::WindowsUpdateForBusiness, true),
    ] {
        bundle.registry_facts[switch].value = Some(value.into());
        let source = analyze_fixture(&bundle).policy_chain.effective_source;
        assert_eq!(source.configured, Some(expected));
        assert_eq!(source.matches_expectation, Some(agrees));
    }

    bundle.registry_facts.remove(switch);
    let url_only = analyze_fixture(&bundle);
    assert_eq!(url_only.policy_chain.effective_source.configured, None);
    assert_eq!(
        url_only.policy_chain.effective_source.matches_expectation,
        None
    );
    assert!(!url_only
        .findings
        .iter()
        .any(|f| f.finding_id.ends_with("/effective-source-mismatch")));

    bundle.events = scans;
    let scanned = analyze_fixture(&bundle);
    assert_eq!(
        scanned.policy_chain.effective_source.scanned,
        Some(UpdateSource::Wsus)
    );
    assert_eq!(
        scanned.policy_chain.effective_source.matches_expectation,
        Some(false)
    );
    assert_eq!(scanned.linkage.state, ChainLinkState::NotLinked);
}
fn selector_retry_bundle() -> UpdateEvidenceBundle {
    let mut bundle = policy_delivery_retry_bundle();
    bundle.device.expected_update_source = Some(UpdateSource::Wsus);
    for report in &mut bundle.setting_reports {
        report.setting_uri = Some(
            "./Device/Vendor/MSFT/Policy/Config/Update/SetPolicyDrivenUpdateSourceForQualityUpdates"
                .into(),
        );
        report.setting_id = None;
        report.value = Some("0".into());
    }
    bundle
}

fn assert_retry_selector(mut bundle: UpdateEvidenceBundle, known: bool) {
    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        let source = &snapshot.policy_chain.effective_source;
        assert_eq!(source.scanned, None);
        assert_eq!(
            source.configured,
            known.then_some(UpdateSource::WindowsUpdateForBusiness)
        );
        assert_eq!(source.matches_expectation, known.then_some(false));
        assert_eq!(
            snapshot
                .findings
                .iter()
                .any(|finding| finding.finding_id.ends_with("/effective-source-mismatch")),
            known
        );
        bundle.setting_reports.reverse();
    }
}

#[test]
fn a_source_selector_requires_an_exact_case_insensitive_final_component() {
    let mut bundle = selector_retry_bundle();
    bundle.setting_reports.remove(0);
    let uri = bundle.setting_reports[0].setting_uri.take().unwrap();
    let (parent, selector) = uri.rsplit_once('/').unwrap();
    for (component, known) in [
        (selector.to_ascii_lowercase(), true),
        (format!("{selector}Metadata"), false),
        (format!("Metadata{selector}"), false),
        (format!("{selector}/Metadata"), false),
    ] {
        bundle.setting_reports[0].setting_uri = Some(format!("{parent}/{component}"));
        assert_eq!(
            analyze_fixture(&bundle).policy_chain.state,
            PolicyChainState::Applied,
            "{component}"
        );
        assert_retry_selector(bundle.clone(), known);
    }
}

#[test]
fn opposing_unsupported_value_markers_cannot_decide_an_applied_report() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UNSUPPORTED_VALUE;
    use PolicyChainState::{Applied, InsufficientEvidence, UnsupportedValue};

    let mut bundle = selector_retry_bundle();
    bundle.setting_reports.remove(0);
    for (markers, expected) in [
        (["false", "FALSE"], Applied),
        (["true", "TRUE"], UnsupportedValue),
        (["false", "true"], InsufficientEvidence),
    ] {
        bundle.setting_reports[0].named_data = markers
            .into_iter()
            .map(|value| IntuneNamedValue {
                name: NAMED_UNSUPPORTED_VALUE.into(),
                value: value.into(),
            })
            .collect();
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            assert_eq!(snapshot.policy_chain.state, expected, "{markers:?}");
            assert_eq!(
                snapshot.policy_chain.effective_source.configured,
                (expected == Applied).then_some(UpdateSource::WindowsUpdateForBusiness)
            );
            for (suffix, present) in [
                ("/applied", expected == Applied),
                ("/unsupported-value", expected == UnsupportedValue),
            ] {
                assert_eq!(
                    snapshot
                        .findings
                        .iter()
                        .any(|f| f.finding_id == format!("{POLICY_FINDING_PREFIX}{suffix}")),
                    present,
                    "{markers:?} {suffix}"
                );
            }
            bundle.setting_reports[0].named_data.reverse();
        }
    }
}

#[test]
fn opposing_unsupported_markers_on_an_unreadable_retry_block_a_stale_selector() {
    assert_disputed_selector_retry("unreadable");
}

#[test]
fn opposing_unsupported_markers_on_a_readable_retry_block_a_stale_selector() {
    assert_disputed_selector_retry("0");
}

fn assert_disputed_selector_retry(value: &str) {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UNSUPPORTED_VALUE;
    use cmtraceopen_parser::intune::normalized::NormalizedSettingOutcome;

    for markers in [["true", "false"], ["false", "true"]] {
        let mut bundle = selector_retry_bundle();
        let disputed = &mut bundle.setting_reports[0];
        disputed.outcome = NormalizedSettingOutcome::Applied;
        disputed.error = None;
        disputed.value = Some(value.into());
        disputed.context.evidence_ref.evidence_id = "disputed-retry".into();
        let time = disputed.context.source_timestamp.as_mut().unwrap();
        time.raw_text = "2026-07-31T02:00:00Z".into();
        time.normalized_utc = Some(time.raw_text.clone());
        disputed.named_data = markers
            .into_iter()
            .map(|value| IntuneNamedValue {
                name: NAMED_UNSUPPORTED_VALUE.into(),
                value: value.into(),
            })
            .collect();

        assert_retry_selector(bundle.clone(), false);
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            assert_eq!(
                snapshot.policy_chain.state,
                PolicyChainState::InsufficientEvidence,
                "{markers:?}"
            );
            let retry = snapshot
                .policy_chain
                .observations
                .iter()
                .find(|o| o.context.evidence_ref.evidence_id == "disputed-retry")
                .expect("the disputed report remains in policy history");
            assert_eq!(retry.signal, PolicySignal::Informational);
            assert_eq!(retry.source, None);
            for suffix in ["applied", "unsupported-value"] {
                assert!(!snapshot
                    .findings
                    .iter()
                    .any(|f| f.finding_id == format!("{POLICY_FINDING_PREFIX}/{suffix}")));
            }
            bundle.setting_reports.reverse();
        }

        let mut restored = bundle.setting_reports[1].clone();
        restored.context.evidence_ref.evidence_id = "restored-selector".into();
        let time = restored.context.source_timestamp.as_mut().unwrap();
        time.raw_text = "2026-07-31T02:10:00Z".into();
        time.normalized_utc = Some(time.raw_text.clone());
        bundle.setting_reports.push(restored);
        assert_eq!(
            cited_evidence(
                &analyze_fixture(&bundle),
                &format!("{POLICY_FINDING_PREFIX}/applied")
            ),
            ["restored-selector"]
        );
        assert_retry_selector(bundle, true);
    }
}

#[test]
fn a_later_unsupported_selector_preserves_the_finding_and_blocks_a_stale_choice() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UNSUPPORTED_VALUE;
    use cmtraceopen_parser::intune::normalized::NormalizedSettingOutcome::{Conflict, Failed};

    for outcome in [Failed, Conflict] {
        let mut bundle = selector_retry_bundle();
        let report = &mut bundle.setting_reports[0];
        report.outcome = outcome;
        report.context.evidence_ref.evidence_id = "unsupported-selector".into();
        report.named_data.push(IntuneNamedValue {
            name: NAMED_UNSUPPORTED_VALUE.into(),
            value: "true".into(),
        });
        let time = report.context.source_timestamp.as_mut().unwrap();
        time.raw_text = "2026-07-31T02:00:00Z".into();
        time.normalized_utc = Some(time.raw_text.clone());
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            assert_eq!(
                snapshot.policy_chain.state,
                PolicyChainState::UnsupportedValue
            );
            assert_eq!(
                cited_evidence(
                    &snapshot,
                    &format!("{POLICY_FINDING_PREFIX}/unsupported-value")
                ),
                ["unsupported-selector"]
            );
            bundle.setting_reports.reverse();
        }
        assert_retry_selector(bundle, false);
    }
}

#[test]
fn opposing_unsupported_markers_on_a_later_failure_block_a_stale_selector() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UNSUPPORTED_VALUE;

    for markers in [["true", "false"], ["false", "true"]] {
        let mut bundle = selector_retry_bundle();
        bundle.setting_reports[0].named_data = markers
            .into_iter()
            .map(|value| IntuneNamedValue {
                name: NAMED_UNSUPPORTED_VALUE.into(),
                value: value.into(),
            })
            .collect();
        assert_eq!(
            analyze_fixture(&bundle).policy_chain.state,
            PolicyChainState::Applied
        );
        assert_retry_selector(bundle.clone(), true);

        let failed = &mut bundle.setting_reports[0];
        let time = failed.context.source_timestamp.as_mut().unwrap();
        time.raw_text = "2026-07-31T02:00:00Z".into();
        time.normalized_utc = Some(time.raw_text.clone());
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            assert_ne!(
                snapshot.policy_chain.state,
                PolicyChainState::Applied,
                "{markers:?}"
            );
            assert!(!snapshot
                .findings
                .iter()
                .any(|f| f.finding_id == format!("{POLICY_FINDING_PREFIX}/applied")));
            bundle.setting_reports.reverse();
        }
        assert_retry_selector(bundle, false);
    }
}

#[test]
fn opposing_unsupported_markers_on_a_later_conflict_block_a_stale_selector() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UNSUPPORTED_VALUE;
    use cmtraceopen_parser::intune::normalized::NormalizedSettingOutcome;

    for markers in [["true", "false"], ["false", "true"]] {
        let mut bundle = selector_retry_bundle();
        let conflict = &mut bundle.setting_reports[0];
        conflict.outcome = NormalizedSettingOutcome::Conflict;
        conflict.context.evidence_ref.evidence_id = "conflicting-selector".into();
        let time = conflict.context.source_timestamp.as_mut().unwrap();
        time.raw_text = "2026-07-31T02:00:00Z".into();
        time.normalized_utc = Some(time.raw_text.clone());
        conflict.named_data = markers
            .into_iter()
            .map(|value| IntuneNamedValue {
                name: NAMED_UNSUPPORTED_VALUE.into(),
                value: value.into(),
            })
            .collect();
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let chain = &snapshot.policy_chain;
            assert_eq!(
                chain.state,
                PolicyChainState::InsufficientEvidence,
                "{markers:?}"
            );
            assert!(chain
                .observations
                .iter()
                .any(|o| o.signal == PolicySignal::Conflict));
            assert!(chain.conflicts.is_empty());
            assert!(!snapshot
                .findings
                .iter()
                .any(|f| f.finding_id == format!("{POLICY_FINDING_PREFIX}/applied")));
            bundle.setting_reports.reverse();
        }
        assert_retry_selector(bundle, false);
    }
}

#[test]
fn a_later_informational_selector_preserves_the_applied_choice() {
    use cmtraceopen_parser::intune::normalized::NormalizedSettingOutcome;

    let mut bundle = selector_retry_bundle();
    let report = &mut bundle.setting_reports[0];
    report.outcome = NormalizedSettingOutcome::Unknown;
    report.error = None;
    report.value = Some("1".into());
    let time = report.context.source_timestamp.as_mut().unwrap();
    time.raw_text = "2026-07-31T02:00:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    assert_eq!(
        analyze_fixture(&bundle).policy_chain.state,
        PolicyChainState::Applied
    );
    assert_retry_selector(bundle, true);
}

#[test]
fn a_later_capped_applied_selector_can_only_veto_the_earlier_choice() {
    use cmtraceopen_parser::intune::normalized::NormalizedSettingOutcome;

    assert_later_capped_selector(NormalizedSettingOutcome::Applied, None);
}

#[test]
fn a_later_capped_conflict_selector_can_only_veto_the_earlier_choice() {
    use cmtraceopen_parser::intune::normalized::NormalizedSettingOutcome;

    assert_later_capped_selector(NormalizedSettingOutcome::Conflict, None);
}

#[test]
fn a_csp_selector_with_use_wu_server_id_remains_subject_to_conflict() {
    use cmtraceopen_parser::intune::normalized::NormalizedSettingOutcome;

    assert_later_capped_selector(NormalizedSettingOutcome::Conflict, Some("UseWUServer"));
}

#[test]
fn a_csp_selector_with_wu_server_id_remains_subject_to_conflict() {
    use cmtraceopen_parser::intune::normalized::NormalizedSettingOutcome;

    assert_later_capped_selector(NormalizedSettingOutcome::Conflict, Some("WUServer"));
}

#[test]
fn a_csp_selector_with_service_url_id_remains_subject_to_conflict() {
    use cmtraceopen_parser::intune::normalized::NormalizedSettingOutcome;

    assert_later_capped_selector(NormalizedSettingOutcome::Conflict, Some("UpdateServiceUrl"));
}

fn assert_later_capped_selector(
    outcome: cmtraceopen_parser::intune::normalized::NormalizedSettingOutcome,
    setting_id: Option<&str>,
) {
    let mut bundle = selector_retry_bundle();
    for report in &mut bundle.setting_reports {
        report.setting_id = setting_id.map(str::to_owned);
    }
    let mut control = bundle.clone();
    control.setting_reports.remove(0);
    assert_retry_selector(control, true);

    let report = &mut bundle.setting_reports[0];
    report.outcome = outcome;
    report.error = None;
    report.context.access_state = IntuneAccessState::Capped;
    report.context.evidence_ref.evidence_id = "capped-selector".into();
    let time = report.context.source_timestamp.as_mut().unwrap();
    time.raw_text = "2026-07-31T02:00:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    let capped = report.context.evidence_ref.clone();
    let snapshot = analyze_fixture(&bundle);
    assert!(snapshot.input_coverage.unusable_evidence.contains(&capped));
    assert!(!snapshot.policy_chain.evidence.contains(&capped));
    assert!(!snapshot
        .policy_chain
        .effective_source
        .configured_evidence
        .contains(&capped));
    assert_eq!(
        snapshot.policy_chain.state,
        PolicyChainState::InsufficientEvidence
    );
    assert!(snapshot.policy_chain.conflicts.is_empty());
    assert!(!snapshot.findings.iter().any(|f| {
        f.finding_id.starts_with(POLICY_FINDING_PREFIX)
            && (f.finding_id.ends_with("/applied")
                || f.finding_id.contains("/conflict/")
                || f.evidence.contains(&capped))
    }));
    assert_retry_selector(bundle, false);
}

#[test]
fn a_capped_selector_failure_only_blocks_an_earlier_choice() {
    let mut bundle = selector_retry_bundle();
    bundle.setting_reports[0].context.access_state = IntuneAccessState::Capped;
    assert_retry_selector(bundle.clone(), true);

    let [failed, applied] = bundle.setting_reports.as_mut_slice() else {
        panic!("expected a failure and a retry");
    };
    std::mem::swap(
        &mut failed.context.source_timestamp,
        &mut applied.context.source_timestamp,
    );
    let capped = failed.context.evidence_ref.clone();
    let snapshot = analyze_fixture(&bundle);
    assert!(snapshot.input_coverage.unusable_evidence.contains(&capped));
    assert!(!snapshot.policy_chain.evidence.contains(&capped));
    assert!(!snapshot
        .policy_chain
        .effective_source
        .configured_evidence
        .contains(&capped));
    assert_retry_selector(bundle, false);
}

fn later_excluded_selector_failures() -> [UpdateEvidenceBundle; 5] {
    use IntuneAccessState::{Available, Capped, PermissionDenied};
    use IntuneParseState::{Malformed, Parsed, Raw, Unsupported};

    [
        (Available, Malformed),
        (Available, Raw),
        (Available, Unsupported),
        (PermissionDenied, Parsed),
        (Capped, Malformed),
    ]
    .map(|(access, parse)| {
        let mut bundle = selector_retry_bundle();
        let failed = &mut bundle.setting_reports[0];
        failed.context.access_state = access;
        failed.context.parse_state = parse;
        let time = failed.context.source_timestamp.as_mut().unwrap();
        time.raw_text = "2026-07-31T02:00:00Z".into();
        time.normalized_utc = Some(time.raw_text.clone());
        bundle
    })
}

#[test]
fn a_later_excluded_setting_failure_withholds_delivery_without_proving_failure() {
    for mut bundle in later_excluded_selector_failures() {
        let excluded = bundle.setting_reports[0].context.evidence_ref.clone();
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            assert_eq!(snapshot.input_coverage.unusable_records, 1);
            assert!(snapshot
                .input_coverage
                .unusable_evidence
                .contains(&excluded));
            assert_eq!(snapshot.policy_chain.observations.len(), 1);
            assert!(!snapshot.policy_chain.evidence.contains(&excluded));
            assert_eq!(
                snapshot.policy_chain.state,
                PolicyChainState::InsufficientEvidence
            );
            assert!(!snapshot.findings.iter().any(|f| {
                f.finding_id.starts_with(POLICY_FINDING_PREFIX)
                    && (f.finding_id.ends_with("/applied")
                        || f.finding_id.ends_with("/delivery-failed")
                        || f.evidence.contains(&excluded))
            }));
            bundle.setting_reports.reverse();
        }
    }
}

#[test]
fn a_later_excluded_setting_failure_withholds_the_configured_source() {
    for bundle in later_excluded_selector_failures() {
        let excluded = &bundle.setting_reports[0].context.evidence_ref;
        let source = analyze_fixture(&bundle).policy_chain.effective_source;
        assert!(!source.configured_evidence.contains(excluded));
        assert_retry_selector(bundle, false);
    }
}

#[test]
fn an_earlier_or_unrelated_malformed_failure_preserves_the_applied_selector() {
    let mut earlier = selector_retry_bundle();
    earlier.setting_reports[0].context.parse_state = IntuneParseState::Malformed;
    let mut unrelated = earlier.clone();
    let other = &mut unrelated.setting_reports[0];
    other.setting_uri = Some(
        "./Device/Vendor/MSFT/Policy/Config/Update/SetPolicyDrivenUpdateSourceForFeatureUpdates"
            .into(),
    );
    let time = other.context.source_timestamp.as_mut().unwrap();
    time.raw_text = "2026-07-31T02:00:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    for bundle in [earlier, unrelated] {
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(snapshot.policy_chain.state, PolicyChainState::Applied);
        assert_eq!(
            cited_evidence(&snapshot, &format!("{POLICY_FINDING_PREFIX}/applied")),
            ["applied-retry"]
        );
        assert_retry_selector(bundle, true);
    }
}

#[test]
fn a_tied_delivery_failure_withholds_the_configured_selector() {
    let mut bundle = selector_retry_bundle();
    bundle.setting_reports[0].context.source_timestamp =
        bundle.setting_reports[1].context.source_timestamp.clone();
    assert_retry_selector(bundle, false);
}

#[test]
fn an_undated_delivery_failure_withholds_the_configured_selector() {
    let mut bundle = selector_retry_bundle();
    bundle.setting_reports[0].context.source_timestamp = None;
    assert_retry_selector(bundle, false);
}

#[test]
fn an_undated_unreadable_applied_selector_disputes_a_dated_choice() {
    use cmtraceopen_parser::intune::normalized::NormalizedSettingOutcome;

    let mut bundle = selector_retry_bundle();
    let unreadable = &mut bundle.setting_reports[0];
    unreadable.outcome = NormalizedSettingOutcome::Applied;
    unreadable.error = None;
    unreadable.value = Some("unreadable".into());
    unreadable.context.source_timestamp = None;
    assert_retry_selector(bundle, false);
}

#[test]
fn a_later_success_or_a_failure_on_another_selector_preserves_the_choice() {
    assert_retry_selector(selector_retry_bundle(), true);
    let mut bundle = selector_retry_bundle();
    let other = &mut bundle.setting_reports[0];
    other.context.source_timestamp = None;
    other.setting_uri = Some(
        "./Device/Vendor/MSFT/Policy/Config/Update/SetPolicyDrivenUpdateSourceForFeatureUpdates"
            .into(),
    );
    assert_retry_selector(bundle, true);
}

#[test]
fn an_unreadable_applied_source_selector_blocks_the_old_choice_until_restored() {
    use cmtraceopen_parser::intune::normalized::NormalizedSettingOutcome;

    let mut bundle = privacy_setting_reports();
    bundle.events.clear();
    bundle.registry_facts.clear();
    bundle.device.expected_update_source = Some(UpdateSource::Wsus);
    let mut report = bundle.setting_reports.remove(0);
    bundle.setting_reports.clear();
    report.setting_uri = Some(
        "./Device/Vendor/MSFT/Policy/Config/Update/SetPolicyDrivenUpdateSourceForQualityUpdates"
            .into(),
    );
    report.setting_id = None;
    report.named_data.clear();
    report.outcome = NormalizedSettingOutcome::Applied;
    report.context.source_timestamp = single_install_event().events[0]
        .context
        .source_timestamp
        .clone();
    for (step, value) in ["0", "unreadable", "0"].into_iter().enumerate() {
        report.context.evidence_ref.evidence_id = format!("selector-{step}");
        let time = report.context.source_timestamp.as_mut().unwrap();
        time.raw_text = format!("2026-07-31T00:00:0{step}Z");
        time.normalized_utc = Some(time.raw_text.clone());
        report.value = Some(value.into());
        bundle.setting_reports.push(report.clone());
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let source = &snapshot.policy_chain.effective_source;
            let known = value == "0";
            assert_eq!(
                source.configured,
                known.then_some(UpdateSource::WindowsUpdateForBusiness),
                "step {step}"
            );
            assert_eq!(source.matches_expectation, known.then_some(false));
            assert_eq!(
                snapshot
                    .findings
                    .iter()
                    .any(|finding| finding.finding_id.ends_with("/effective-source-mismatch")),
                known
            );
            bundle.setting_reports.reverse();
        }
    }
}

#[test]
fn unsupported_mdm_template_versions_preserve_coverage_without_policy_verdicts() {
    for (scenario, id, supported) in [
        ("reboot-pending", 814, PolicyChainState::Applied),
        (
            "csp-policy-delivery-failure",
            404,
            PolicyChainState::DeliveryFailed,
        ),
    ] {
        let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
        let mut bundle = build_bundle(scenario, &manifest);
        bundle.events.retain(|event| event.event_id == id);
        bundle.setting_reports.clear();
        bundle.registry_facts.clear();
        assert_eq!(bundle.events.len(), 1);
        assert_eq!(analyze_fixture(&bundle).policy_chain.state, supported);
        for version in [99, 255] {
            bundle.events[0].event_version = Some(version);
            let snapshot = analyze_fixture(&bundle);
            assert!(
                !matches!(
                    snapshot.policy_chain.state,
                    PolicyChainState::Applied | PolicyChainState::DeliveryFailed
                ),
                "event {id} version {version}"
            );
            assert_eq!(snapshot.input_coverage.unmapped_event_ids, 1);
            assert_eq!(snapshot.input_coverage.unmapped_event_id_list, [id]);
            assert_eq!(
                cited_evidence(&snapshot, "intune/windows/updates/evidence/unknown-schema"),
                [bundle.events[0].context.evidence_ref.evidence_id.clone()]
            );
        }
    }
}

#[test]
fn a_setting_display_name_alone_cannot_establish_update_policy_failure() {
    use cmtraceopen_parser::intune::normalized::NormalizedSettingOutcome;

    let mut bundle = privacy_setting_reports();
    bundle.setting_reports.truncate(1);
    let report = &mut bundle.setting_reports[0];
    report.setting_id = None;
    report.policy_id = None;
    report.display_name = Some("WindowsUpdate".into());
    report.named_data.clear();
    report.value = None;
    report.outcome = NormalizedSettingOutcome::Failed;
    assert_eq!(
        analyze_fixture(&bundle).policy_chain.state,
        PolicyChainState::DeliveryFailed
    );
    bundle.setting_reports[0].setting_uri = None;
    let snapshot = analyze_fixture(&bundle);
    assert_ne!(
        snapshot.policy_chain.state,
        PolicyChainState::DeliveryFailed
    );
    assert!(!snapshot
        .findings
        .iter()
        .any(|finding| finding.finding_id.ends_with("/policy/delivery-failed")));
}

#[test]
fn a_later_invalid_registry_selector_withholds_only_its_own_choice() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        POLICY_MANAGER_UPDATE_KEY, USE_WU_SERVER_VALUE, WSUS_AU_POLICY_KEY, WSUS_POLICY_KEY,
    };

    let scenario = "effective-wsus-source-when-wufb-expected";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let mut fact = bundle.registry_facts[0].clone();
    fact.context.source_timestamp = bundle.events[0].context.source_timestamp.clone();
    bundle.events.clear();
    let quality = "SetPolicyDrivenUpdateSourceForQualityUpdates";
    let feature = "SetPolicyDrivenUpdateSourceForFeatureUpdates";
    for (key, name) in [
        (WSUS_AU_POLICY_KEY, USE_WU_SERVER_VALUE),
        (WSUS_POLICY_KEY, quality),
        (POLICY_MANAGER_UPDATE_KEY, feature),
        (
            WSUS_POLICY_KEY,
            "SetPolicyDrivenUpdateSourceForDriverUpdates",
        ),
        (
            POLICY_MANAGER_UPDATE_KEY,
            "SetPolicyDrivenUpdateSourceForOtherUpdates",
        ),
    ] {
        bundle.registry_facts.clear();
        let (valid, configured, expected) = if name == USE_WU_SERVER_VALUE {
            (
                "1",
                UpdateSource::Wsus,
                UpdateSource::WindowsUpdateForBusiness,
            )
        } else {
            (
                "0",
                UpdateSource::WindowsUpdateForBusiness,
                UpdateSource::Wsus,
            )
        };
        bundle.device.expected_update_source = Some(expected);
        let other = if name == quality { feature } else { quality };
        for (step, (path, selector, value, known)) in [
            (key, name, valid, true),
            (WSUS_POLICY_KEY, other, "malformed", true),
            (key, name, "malformed", false),
            (key, name, valid, true),
        ]
        .into_iter()
        .enumerate()
        {
            let registry = fact.context.provenance.registry.as_mut().unwrap();
            registry.key = path.into();
            registry.value_name = Some(selector.into());
            fact.value = Some(value.into());
            fact.context.evidence_ref.evidence_id = format!("reg-selector-{step}");
            let time = fact.context.source_timestamp.as_mut().unwrap();
            time.raw_text = format!("2026-07-31T00:00:0{step}Z");
            time.normalized_utc = Some(time.raw_text.clone());
            bundle.registry_facts.push(fact.clone());
            for _ in 0..2 {
                let snapshot = analyze_fixture(&bundle);
                let source = &snapshot.policy_chain.effective_source;
                assert_eq!(source.scanned, None);
                assert_eq!(
                    source.configured,
                    known.then_some(configured.clone()),
                    "{name} step {step}"
                );
                assert_eq!(source.matches_expectation, known.then_some(false));
                assert_eq!(
                    snapshot
                        .findings
                        .iter()
                        .any(|f| f.finding_id.ends_with("/effective-source-mismatch")),
                    known
                );
                bundle.registry_facts.reverse();
            }
        }
    }
}

#[test]
fn a_newer_malformed_machine_selector_withholds_the_stale_wsus_choice() {
    let scenario = "effective-wsus-source-when-wufb-expected";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let mut time = bundle.events[0].context.source_timestamp.clone().unwrap();
    bundle.events.clear();
    let selector = bundle
        .registry_facts
        .iter_mut()
        .find(|fact| fact.context.evidence_ref.evidence_id == "reg-usewuserver")
        .unwrap();
    time.raw_text = "2026-07-31T01:00:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    selector.context.source_timestamp = Some(time.clone());
    let mut newer = selector.clone();
    let control = analyze_fixture(&bundle);
    assert_eq!(
        control.policy_chain.effective_source.configured,
        Some(UpdateSource::Wsus)
    );
    assert_eq!(
        control.policy_chain.effective_source.matches_expectation,
        Some(false)
    );

    time.raw_text = "2026-07-31T02:00:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    newer.context.source_timestamp = Some(time);
    newer.context.evidence_ref.evidence_id = "malformed-usewuserver".into();
    newer.context.access_state = IntuneAccessState::Available;
    newer.context.parse_state = IntuneParseState::Malformed;
    newer.value = Some("malformed".into());
    let excluded = newer.context.evidence_ref.clone();
    bundle.registry_facts.push(newer);
    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(snapshot.input_coverage.unusable_records, 1);
        assert!(snapshot
            .input_coverage
            .unusable_evidence
            .contains(&excluded));
        assert!(!snapshot.policy_chain.evidence.contains(&excluded));
        let source = &snapshot.policy_chain.effective_source;
        assert!(!source.configured_evidence.contains(&excluded));
        assert_eq!(source.scanned, None);
        assert_eq!(source.configured, None);
        assert_eq!(source.matches_expectation, None);
        assert!(!snapshot
            .findings
            .iter()
            .any(|f| f.finding_id.ends_with("/effective-source-mismatch")));
        bundle.registry_facts.reverse();
    }
}

#[test]
fn simultaneous_opposing_registry_values_cannot_choose_a_configured_service() {
    use cmtraceopen_parser::intune::device::windows::updates::{ChainLinkState, WSUS_POLICY_KEY};

    let scenario = "effective-wsus-source-when-wufb-expected";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    for driven in [false, true] {
        for id in ["a-off", "z-off"] {
            let mut bundle = build_bundle(scenario, &manifest);
            let mut on = bundle.registry_facts[0].clone();
            if driven {
                let key = on.context.provenance.registry.as_mut().unwrap();
                key.key = WSUS_POLICY_KEY.into();
                key.value_name = Some("SetPolicyDrivenUpdateSourceForQualityUpdates".into());
            }
            let mut off = on.clone();
            off.context.evidence_ref.evidence_id = id.into();
            off.value = Some("0".into());
            bundle.registry_facts = vec![on, off];
            let snapshot = analyze_fixture(&bundle);
            let source = &snapshot.policy_chain.effective_source;
            assert_eq!(source.configured_evidence.len(), 2);
            assert_eq!(source.configured, None, "driven={driven}, id={id}");
            assert_eq!(source.scanned, Some(UpdateSource::Wsus));
            assert_eq!(source.matches_expectation, Some(false));
            assert_eq!(snapshot.linkage.state, ChainLinkState::NotLinked);

            bundle.events.clear();
            let policy_only = analyze_fixture(&bundle);
            assert_eq!(
                policy_only
                    .policy_chain
                    .effective_source
                    .matches_expectation,
                None
            );
            assert!(!policy_only
                .findings
                .iter()
                .any(|f| f.finding_id.ends_with("/effective-source-mismatch")));
        }
    }
}
#[test]
fn unnamed_setting_conflict_blocks_an_applied_policy_verdict() {
    use cmtraceopen_parser::intune::normalized::NormalizedSettingOutcome;

    let mut bundle = privacy_setting_reports();
    let conflict = &mut bundle.setting_reports[0];
    conflict.policy_id = None;
    conflict.named_data.clear();
    bundle.setting_reports[1].outcome = NormalizedSettingOutcome::Applied;
    let mut control = bundle.clone();
    control.setting_reports.remove(0);
    assert_eq!(
        analyze_fixture(&control).policy_chain.state,
        PolicyChainState::Applied
    );
    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        assert!(snapshot
            .policy_chain
            .observations
            .iter()
            .any(|o| o.signal == PolicySignal::Conflict));
        assert!(snapshot.policy_chain.conflicts.is_empty());
        assert_ne!(snapshot.policy_chain.state, PolicyChainState::Applied);
        assert!(!snapshot
            .findings
            .iter()
            .any(|f| f.finding_id == "intune/windows/updates/policy/applied"));
        bundle.setting_reports.reverse();
    }
}

#[test]
fn conflicted_source_settings_do_not_establish_effective_configuration() {
    let scenario = "conflicting-policy-sources";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    for (report, value) in bundle.setting_reports.iter_mut().zip(["1", "0"]) {
        report.setting_uri = Some("./Device/Vendor/MSFT/Policy/Config/Update/SetPolicyDrivenUpdateSourceForQualityUpdates".into());
        report.value = Some(value.into());
    }
    let snapshot = analyze_fixture(&bundle);
    assert_eq!(snapshot.policy_chain.state, PolicyChainState::Conflicted);
    assert_eq!(snapshot.policy_chain.effective_source.configured, None);
    assert_eq!(
        snapshot.policy_chain.effective_source.matches_expectation,
        None
    );
    assert!(!snapshot
        .findings
        .iter()
        .any(|f| f.finding_id.ends_with("/effective-source-mismatch")));

    use cmtraceopen_parser::intune::device::windows::updates::ChainLinkState;
    use cmtraceopen_parser::intune::normalized::NormalizedSettingOutcome;

    let scenario = "effective-wsus-source-when-wufb-expected";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    bundle.events = build_bundle(scenario, &manifest).events;
    bundle.registry_facts.clear();
    let scan = &bundle.events[0].context;
    for report in &mut bundle.setting_reports {
        report.context.source_timestamp = scan.source_timestamp.clone();
    }
    let mut applied = bundle.setting_reports[1].clone();
    applied.context.evidence_ref.evidence_id = "applied-public".into();
    applied.outcome = NormalizedSettingOutcome::Applied;
    applied.value = Some("0".into());
    bundle.setting_reports.push(applied);
    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(snapshot.policy_chain.state, PolicyChainState::Conflicted);
        assert_eq!(snapshot.policy_chain.conflicts[0].evidence.len(), 2);
        let source = &snapshot.policy_chain.effective_source;
        assert_eq!(source.scanned, Some(UpdateSource::Wsus));
        assert!(source.scanned_evidence.contains(&scan.evidence_ref));
        assert_eq!(source.configured, None);
        assert_eq!(snapshot.linkage.state, ChainLinkState::NotLinked);
        assert_ne!(snapshot.linkage.confidence, IntuneFindingConfidence::High);
        bundle.setting_reports.reverse();
    }

    let applied = bundle.setting_reports.last_mut().unwrap();
    let uri = applied.setting_uri.as_mut().unwrap();
    *uri = format!(" {uri} ");
    let tied = analyze_fixture(&bundle);
    let applied = bundle.setting_reports.last_mut().unwrap();
    let time = applied.context.source_timestamp.as_mut().unwrap();
    time.raw_text = "2026-08-01T02:00:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    let later = analyze_fixture(&bundle);
    assert_eq!(
        later.policy_chain.effective_source.configured,
        Some(UpdateSource::WindowsUpdateForBusiness)
    );
    assert_eq!(tied.policy_chain.effective_source.configured, None);
    assert_eq!(tied.linkage.state, ChainLinkState::NotLinked);
}

#[test]
fn a_registry_gap_cannot_back_an_uncited_workload_owner_finding() {
    let scenario = "co-management-workload-not-owned-by-intune";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle.device.context = None;
    bundle.coverage.push(coverage_entry(
        "absent-registry",
        "registry",
        IntuneArtifactStatus::Missing,
    ));
    let snapshot = analyze_fixture(&bundle);
    assert!(!snapshot
        .findings
        .iter()
        .any(|f| f.finding_id.ends_with("/workload-not-owned-by-intune")));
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

fn single_install_event() -> UpdateEvidenceBundle {
    let scenario = "policy-applied-update-installed-no-observed-restart";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle.events.retain(|event| event.event_id == 19);
    assert_eq!(bundle.events.len(), 1);
    bundle
        .coverage
        .retain(|c| c.family == "windowsUpdateClient");
    assert_eq!(bundle.coverage.len(), 1);
    UpdateEvidenceBundle {
        events: bundle.events,
        coverage: bundle.coverage,
        extraction_profile: bundle.extraction_profile,
        ..Default::default()
    }
}

#[test]
fn absent_or_zero_schema_is_not_an_alias_for_the_current_wire_format() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        parse_update_bundle, UpdateBundleError,
    };
    for json in [r#"{}"#, r#"{"schemaVersion":null}"#] {
        assert!(matches!(
            parse_update_bundle(json),
            Err(UpdateBundleError::InvalidJson(_))
        ));
        assert!(serde_json::from_str::<UpdateEvidenceBundle>(json).is_err());
    }
    assert!(matches!(
        parse_update_bundle(r#"{"schemaVersion":0}"#),
        Err(UpdateBundleError::UnsupportedSchema { found: 0, .. })
    ));
}

#[test]
fn unsupported_typed_schema_cannot_establish_installation() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        parse_update_bundle, UpdateBundleError, INTUNE_WINDOWS_UPDATES_SCHEMA_VERSION,
    };
    let mut bundle = single_install_event();
    assert_eq!(bundle.schema_version, INTUNE_WINDOWS_UPDATES_SCHEMA_VERSION);
    let baseline = analyze_fixture(&bundle);
    assert_eq!(baseline.update_chain.state, UpdateChainState::Installed);
    assert!(baseline.findings.iter().any(|f| f
        .finding_id
        .starts_with("intune/windows/updates/update/installed/")));
    for found in [0, 2, u32::MAX] {
        bundle.schema_version = found;
        let expected = UpdateBundleError::UnsupportedSchema {
            found,
            supported: INTUNE_WINDOWS_UPDATES_SCHEMA_VERSION,
        };
        assert_eq!(
            parse_update_bundle(&serde_json::to_string(&bundle).unwrap()).unwrap_err(),
            expected
        );
        assert_eq!(analyze_update_bundle(&bundle).unwrap_err(), expected);
        let mut stale = baseline.clone();
        stale.schema_version = found;
        assert!(!derive_findings(&stale)
            .iter()
            .any(|f| f.finding_id.starts_with(UPDATE_FINDING_PREFIX)));
    }
}

#[test]
fn duplicate_update_guids_must_agree_before_attributing_installation() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_GUID;

    for (second, agrees) in [
        ("AAAAAAAA-0000-0000-0000-000000000001", true),
        ("{cccccccc-0000-0000-0000-000000000003}", false),
        ("not-a-guid", false),
        ("", false),
    ] {
        let mut bundle = single_install_event();
        let event = &mut bundle.events[0];
        event.message = None;
        event
            .named_data
            .retain(|field| field.name == NAMED_UPDATE_GUID);
        assert_eq!(event.named_data.len(), 1);
        event.named_data.push(IntuneNamedValue {
            name: "UPDATEGUID".into(),
            value: second.into(),
        });
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let chain = &snapshot.update_chain;
            if agrees {
                assert_eq!(chain.state, UpdateChainState::Installed);
                assert_eq!(chain.transactions.len(), 1);
                assert_eq!(
                    chain.transactions[0].key.update_id.as_deref(),
                    Some("{aaaaaaaa-0000-0000-0000-000000000001}")
                );
            } else {
                assert!(chain.transactions.is_empty(), "{:?}", chain.transactions);
                assert_eq!(chain.unkeyed_observations.len(), 1);
                assert_ne!(chain.state, UpdateChainState::Installed);
                assert!(!snapshot
                    .findings
                    .iter()
                    .any(|f| f.finding_id.contains("/installed/")));
            }
            bundle.events[0].named_data.reverse();
        }
    }
}

#[test]
fn rotated_reporting_events_corroborate_install_failure_without_servicing_stack_evidence() {
    let scenario = "rotation-multiline-supplemental-log";
    let mut manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    manifest["artifacts"].as_array_mut().unwrap().retain(|row| {
        row["payloadKind"] != "supplementalLog" || row["supplementalKind"] == "reportingEvents"
    });
    let snapshot = analyze_fixture(&build_bundle(scenario, &manifest));
    assert_eq!(snapshot.update_chain.state, UpdateChainState::InstallFailed);
    let finding = snapshot
        .findings
        .iter()
        .find(|f| f.finding_id.contains("/install-failed/"))
        .expect("the client installation failure remains actionable");
    assert_eq!(
        cited_evidence(&snapshot, &finding.finding_id),
        [
            "reporting-events-archive#2",
            "reporting-events-current#2",
            "wu-20",
            "wu-43",
        ]
    );
    assert!(!finding.summary.to_ascii_lowercase().contains("servicing"));
}

#[test]
fn servicing_lines_must_agree_on_one_article_before_corroborating_an_install() {
    let scenario = "install-failure-with-servicing-corroboration";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let base = build_bundle(scenario, &manifest);
    for (articles, expected) in [
        ("5000003", 2),
        ("5000003 kb5000003", 2),
        ("5000003 Package_for_KB5000003", 2),
        ("5000003 Package_for_KB5000002", 0),
        ("5000003 KB5000002", 0),
        ("5000002 KB5000003", 0),
    ] {
        let mut bundle = base.clone();
        for log in &mut bundle.supplemental_logs {
            log.content = log.content.replace("5000003", articles);
        }
        let chain = analyze_fixture(&bundle).update_chain;
        let [tx] = chain.transactions.as_slice() else {
            panic!("{articles}: only the client installation should remain");
        };
        assert_eq!(tx.key.kb_article.as_deref(), Some("KB5000003"));
        assert_eq!(tx.state, UpdateTransactionState::InstallFailed);
        assert_eq!(tx.corroborating_evidence.len(), expected, "{articles}");
        for kind in [SupplementalLogKind::Cbs, SupplementalLogKind::Dism] {
            assert_eq!(
                tx.phases
                    .iter()
                    .any(|phase| phase.supplemental.as_ref() == Some(&kind)),
                expected > 0,
                "{articles}: {kind:?}"
            );
        }
    }
}

#[test]
fn one_article_list_cannot_establish_two_different_installations() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_KB_ARTICLE_IDS;

    let mut bundle = single_install_event();
    bundle.events[0].named_data.push(IntuneNamedValue {
        name: NAMED_KB_ARTICLE_IDS.into(),
        value: "KB5000001; KB5000002".into(),
    });
    let chain = analyze_fixture(&bundle).update_chain;
    assert!(chain.transactions.is_empty());
    assert_eq!(chain.unkeyed_observations.len(), 1);
    assert_ne!(chain.state, UpdateChainState::Installed);
}

#[test]
fn identical_malformed_revisions_preserve_a_guid_only_install() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_UPDATE_GUID, NAMED_UPDATE_REVISION,
    };

    for second in ["beta", "1", "alpha"] {
        let mut bundle = single_install_event();
        let event = &mut bundle.events[0];
        event.message = None;
        event.named_data.retain(|v| v.name == NAMED_UPDATE_GUID);
        assert_eq!(event.named_data.len(), 1);
        for value in ["alpha", second] {
            event.named_data.push(IntuneNamedValue {
                name: NAMED_UPDATE_REVISION.into(),
                value: value.into(),
            });
        }
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let chain = &snapshot.update_chain;
            if second == "alpha" {
                assert_eq!(chain.state, UpdateChainState::Installed);
                assert_eq!(chain.transactions.len(), 1);
                let tx = &chain.transactions[0];
                assert_eq!(tx.state, UpdateTransactionState::Installed);
                assert_eq!(
                    tx.key.update_id.as_deref(),
                    Some("{aaaaaaaa-0000-0000-0000-000000000001}")
                );
                assert!(tx.key.revision.is_none());
                assert!(tx.key.kb_article.is_none());
            } else {
                assert!(chain.transactions.is_empty(), "second={second}");
                assert_eq!(chain.unkeyed_observations.len(), 1);
                assert_ne!(chain.state, UpdateChainState::Installed);
            }
            bundle.events[0].named_data.reverse();
        }
    }
}

#[test]
fn duplicate_update_keys_cannot_be_rescued_by_the_title_or_message() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_KB_ARTICLE_IDS, NAMED_UPDATE_GUID, NAMED_UPDATE_REVISION,
    };

    for (name, other, agrees) in [
        (
            NAMED_UPDATE_GUID,
            "{cccccccc-0000-0000-0000-000000000003}",
            false,
        ),
        (NAMED_UPDATE_REVISION, "001", true),
        (NAMED_UPDATE_REVISION, "2", false),
        (NAMED_UPDATE_REVISION, "?", false),
        (NAMED_KB_ARTICLE_IDS, "kb5000001", true),
        (NAMED_KB_ARTICLE_IDS, "KB5000002", false),
        (NAMED_KB_ARTICLE_IDS, "KB5000001, KB5000002", false),
        (NAMED_KB_ARTICLE_IDS, "KB5000001; kb5000001", true),
        (NAMED_KB_ARTICLE_IDS, "", false),
    ] {
        let mut bundle = single_install_event();
        let fields = &mut bundle.events[0].named_data;
        if name == NAMED_KB_ARTICLE_IDS {
            fields.push(IntuneNamedValue {
                name: name.into(),
                value: "KB5000001".into(),
            });
        }
        assert_eq!(fields.iter().filter(|field| field.name == name).count(), 1);
        fields.push(IntuneNamedValue {
            name: name.to_ascii_uppercase(),
            value: other.into(),
        });
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let chain = &snapshot.update_chain;
            if agrees {
                assert_eq!(chain.state, UpdateChainState::Installed);
                assert_eq!(chain.transactions.len(), 1);
                let key = &chain.transactions[0].key;
                assert_eq!(key.revision.as_deref(), Some("1"));
                assert_eq!(key.kb_article.as_deref(), Some("KB5000001"));
            } else {
                assert!(chain.transactions.is_empty(), "{name} = {other}");
                assert_eq!(chain.unkeyed_observations.len(), 1);
                assert_ne!(chain.state, UpdateChainState::Installed);
            }
            bundle.events[0].named_data.reverse();
        }
    }
}

#[test]
fn single_install_event_does_not_install_an_activity_guid() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_GUID;

    let mut bundle = single_install_event();
    let activity = "{bbbbbbbb-0000-0000-0000-000000000002}";
    let event = &mut bundle.events[0];
    event.activity_id = Some(activity.into());
    event.message = Some(activity.into());
    event.named_data.retain(|v| v.name == NAMED_UPDATE_GUID);
    let control = analyze_fixture(&bundle);
    let tx = &control.update_chain.transactions[0];
    assert_eq!(
        tx.key.update_id.as_deref(),
        Some("{aaaaaaaa-0000-0000-0000-000000000001}")
    );
    assert_eq!(tx.state, UpdateTransactionState::Installed);
    assert_eq!(tx.confidence, IntuneFindingConfidence::High);

    bundle.events[0].named_data.clear();
    let snapshot = analyze_fixture(&bundle);
    assert!(
        snapshot.update_chain.transactions.is_empty(),
        "{:?}",
        snapshot.update_chain.transactions
    );
    assert_eq!(snapshot.update_chain.unkeyed_observations.len(), 1);
    assert!(!snapshot
        .findings
        .iter()
        .any(|f| f.finding_id.contains("/installed/")));
}

#[test]
fn single_install_event_cannot_establish_installation_when_the_record_is_capped() {
    let mut bundle = single_install_event();
    bundle.coverage[0].status = IntuneArtifactStatus::Capped;
    let control = analyze_fixture(&bundle);
    assert_eq!(control.update_chain.state, UpdateChainState::Installed);
    assert_eq!(control.update_chain.reboot_pending, None);

    bundle.events[0].context.access_state = IntuneAccessState::Capped;
    let snapshot = analyze_fixture(&bundle);
    assert_eq!(snapshot.update_chain.state, UpdateChainState::NotObserved);
    assert!(snapshot.update_chain.transactions.is_empty());
    assert_eq!(snapshot.input_coverage.unusable_records, 1);
    assert!(!snapshot
        .findings
        .iter()
        .any(|f| f.finding_id.contains("/installed/")));
}

fn install_with_later_capped_failure() -> UpdateEvidenceBundle {
    let mut bundle = single_install_event();
    bundle.events[0].activity_id = Some("{bbbbbbbb-0000-0000-0000-000000000002}".into());
    let mut failure = bundle.events[0].clone();
    failure.event_id = 20;
    failure.context.evidence_ref.evidence_id = "wu-20".into();
    failure.context.access_state = IntuneAccessState::Capped;
    let time = failure.context.source_timestamp.as_mut().unwrap();
    time.raw_text = "2026-07-31T01:16:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    bundle.events.push(failure);
    bundle
}

fn install_pair_with_adapter(adapter: Option<usize>) -> UpdateEvidenceBundle {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_ADAPTER_OUTCOME, NAMED_ADAPTER_PHASE,
    };
    let mut bundle = install_with_later_capped_failure();
    if let Some(index) = adapter {
        let event = &mut bundle.events[index];
        let outcome = match event.event_id {
            19 => "succeeded",
            20 => "failed",
            _ => unreachable!(),
        };
        event.event_id = 9999;
        event.event_version = None;
        for (name, value) in [
            (NAMED_ADAPTER_PHASE, "install"),
            (NAMED_ADAPTER_OUTCOME, outcome),
        ] {
            event.named_data.push(IntuneNamedValue {
                name: name.into(),
                value: value.into(),
            });
        }
    }
    bundle
}

#[test]
fn a_conflicting_article_does_not_erase_a_matching_install_failure() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_KB_ARTICLE_IDS, NAMED_UPDATE_REVISION,
    };

    for (access, adapter) in [
        (IntuneAccessState::Available, None),
        (IntuneAccessState::Capped, None),
        (IntuneAccessState::Available, Some(1)),
    ] {
        for other in ["", "KB5000002"] {
            let mut bundle = install_pair_with_adapter(adapter);
            let failure = &mut bundle.events[1];
            failure.context.access_state = access.clone();
            for value in ["KB5000001", other] {
                failure.named_data.push(IntuneNamedValue {
                    name: NAMED_KB_ARTICLE_IDS.into(),
                    value: value.into(),
                });
            }
            let mut unrelated = bundle.clone();
            unrelated.events[1]
                .named_data
                .iter_mut()
                .find(|field| field.name == NAMED_UPDATE_REVISION)
                .unwrap()
                .value = "2".into();
            for _ in 0..2 {
                let snapshot = analyze_fixture(&bundle);
                let chain = &snapshot.update_chain;
                assert_eq!(chain.transactions.len(), 1);
                assert_eq!(
                    chain.transactions[0].state,
                    UpdateTransactionState::InsufficientEvidence
                );
                assert_eq!(chain.state, UpdateChainState::InsufficientEvidence);
                assert!(!snapshot.findings.iter().any(|finding| {
                    finding.finding_id.contains("/installed/")
                        || finding.finding_id.contains("/install-failed/")
                }));
                assert_eq!(
                    analyze_fixture(&unrelated).update_chain.state,
                    UpdateChainState::Installed
                );
                bundle.events.reverse();
                unrelated.events.reverse();
            }
        }
    }
}

#[test]
fn unplaced_conflicting_install_outcomes_cannot_confirm_a_terminal_state() {
    use UpdateTransactionState::{InstallFailed, Installed, InsufficientEvidence};

    for (unplaced, same_result, adapter, expected) in [
        (1, false, None, InsufficientEvidence),
        (0, false, None, InsufficientEvidence),
        (1, true, None, Installed),
        (0, true, None, InstallFailed),
        (1, false, Some(1), InsufficientEvidence),
        (0, false, Some(0), InsufficientEvidence),
        (1, false, Some(0), InsufficientEvidence),
        (0, false, Some(1), InsufficientEvidence),
    ] {
        let mut bundle = install_pair_with_adapter(adapter);
        bundle.events[1].context.access_state = IntuneAccessState::Available;
        bundle.events[1].activity_id = Some("{aaaaaaaa-0000-0000-0000-000000000001}".into());
        bundle.events[unplaced].context.source_timestamp = None;
        if same_result {
            bundle.events[unplaced].event_id = bundle.events[1 - unplaced].event_id;
        }
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            assert_eq!(snapshot.update_chain.transactions.len(), 1);
            let tx = &snapshot.update_chain.transactions[0];
            assert_eq!(tx.evidence.len(), 2);
            assert_eq!(
                tx.state, expected,
                "unplaced={unplaced}, same_result={same_result}, adapter={adapter:?}"
            );
            if !same_result {
                assert!(tx.error.is_none());
                assert!(!snapshot.findings.iter().any(|f| {
                    f.finding_id.contains("/installed/")
                        || f.finding_id.contains("/install-failed/")
                }));
            }
            bundle.events.reverse();
        }
    }
}

#[test]
fn later_install_success_must_link_to_every_earlier_failure() {
    let same = "BBBBBBBB-0000-0000-0000-000000000002";
    let other = "{aaaaaaaa-0000-0000-0000-000000000001}";
    for (readable, adapter) in [
        (false, None),
        (true, None),
        (true, Some(0)),
        (true, Some(1)),
    ] {
        for (activity, add_linked_failure, cleared) in [
            (Some(same), false, true),
            (Some(other), false, false),
            (None, false, false),
            (Some("malformed"), false, false),
            (Some("{00000000-0000-0000-0000-000000000000}"), false, false),
            (Some(other), true, false),
            (Some(same), true, true),
        ] {
            let mut bundle = install_pair_with_adapter(adapter);
            let failure = &mut bundle.events[1];
            let time = failure.context.source_timestamp.as_mut().unwrap();
            time.raw_text = "2026-07-31T01:14:00Z".into();
            time.normalized_utc = Some(time.raw_text.clone());
            failure.activity_id = activity.map(str::to_owned);
            if readable {
                failure.context.access_state = IntuneAccessState::Available;
            }
            if add_linked_failure {
                let mut peer = failure.clone();
                peer.context.evidence_ref.evidence_id = "wu-20-peer".into();
                peer.activity_id = Some(same.into());
                bundle.events.push(peer);
            }
            for _ in 0..2 {
                let snapshot = analyze_fixture(&bundle);
                let tx = &snapshot.update_chain.transactions[0];
                let expected = if cleared {
                    UpdateTransactionState::Installed
                } else {
                    UpdateTransactionState::InsufficientEvidence
                };
                assert_eq!(
                    tx.state, expected,
                    "readable={readable}, activity={activity:?}, add_linked_failure={add_linked_failure}"
                );
                assert!(tx.error.is_none());
                if readable {
                    assert_eq!(tx.evidence.len(), bundle.events.len());
                }
                if !cleared {
                    assert!(!snapshot
                        .findings
                        .iter()
                        .any(|f| f.finding_id.contains("/installed/")));
                }
                bundle.events.reverse();
            }
        }
    }
}

#[test]
fn pending_restart_cannot_clear_a_later_capped_install_failure() {
    let mut bundle = install_with_later_capped_failure();
    let failure = bundle.events.pop().unwrap();
    let mut restart = bundle.events[0].clone();
    restart.event_id = 21;
    restart.event_version = None;
    restart.context.evidence_ref.evidence_id = "wu-21".into();
    bundle.events.push(restart);
    assert_eq!(
        analyze_fixture(&bundle).update_chain.transactions[0].state,
        UpdateTransactionState::RebootPending
    );
    bundle.events.push(failure);
    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        let chain = &snapshot.update_chain;
        assert_eq!(chain.reboot_pending, Some(true));
        assert_eq!(snapshot.input_coverage.unusable_records, 1);
        assert_eq!(
            chain.transactions[0].state,
            UpdateTransactionState::InsufficientEvidence
        );
        assert_eq!(chain.state, UpdateChainState::InsufficientEvidence);
        assert_eq!(
            cited_evidence(
                &snapshot,
                &format!("{UPDATE_FINDING_PREFIX}/reboot-pending")
            ),
            ["wu-21"]
        );
        bundle.events.reverse();
    }
}

#[test]
fn an_install_start_requires_a_nonblank_deferral_reason() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_DEFERRAL_REASON;
    use UpdateTransactionState::{Deferred, InProgress};

    for (reasons, expected) in [
        (&["", "ActiveHoursHold"][..], Deferred),
        (&[""], InProgress),
        (&["   "], InProgress),
    ] {
        let mut bundle = single_install_event();
        let event = &mut bundle.events[0];
        event.event_id = 43;
        event.context.evidence_ref.evidence_id = "wu-43".into();
        for &value in reasons {
            event.named_data.push(IntuneNamedValue {
                name: NAMED_DEFERRAL_REASON.into(),
                value: value.into(),
            });
        }
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let tx = &snapshot.update_chain.transactions[0];
            assert_eq!(tx.state, expected, "{reasons:?}");
            let id = format!("{UPDATE_FINDING_PREFIX}/deferred/{}", tx.key.label());
            assert_eq!(
                snapshot.findings.iter().any(|f| f.finding_id == id),
                expected == Deferred
            );
            bundle.events[0].named_data.reverse();
        }
    }
}

#[test]
fn a_deferred_update_agrees_with_a_pending_service_report() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        ServiceReportedState, NAMED_DEFERRAL_REASON,
    };
    let scenario = "local-success-stale-service-report";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle.events.retain(|event| event.event_id == 19);
    let event = &mut bundle.events[0];
    event.event_id = 43;
    event.context.evidence_ref.evidence_id = "wu-43".into();
    event.named_data.push(IntuneNamedValue {
        name: NAMED_DEFERRAL_REASON.into(),
        value: "ActiveHoursHold".into(),
    });
    bundle.service_reports[0].state = ServiceReportedState::Pending;
    let snapshot = analyze_fixture(&bundle);
    let tx = &snapshot.update_chain.transactions[0];
    assert_eq!(tx.state, UpdateTransactionState::Deferred);
    assert_eq!(tx.service_state, Some(ServiceReportedState::Pending));
    assert_eq!(tx.service_evidence.len(), 1);
    assert!(!snapshot
        .findings
        .iter()
        .any(|f| f.finding_id.contains("/reporting-mismatch/")));
}

#[test]
fn keyed_adapter_applicability_cannot_establish_an_empty_device_scan() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_ADAPTER_OUTCOME, NAMED_ADAPTER_PHASE, NAMED_UPDATE_GUID,
    };
    let mut bundle = failed_and_empty_scans();
    bundle.events.retain(|event| event.event_id == 26);
    let finding = format!("{UPDATE_FINDING_PREFIX}/no-applicable-update");
    let empty = analyze_fixture(&bundle);
    assert_eq!(
        empty.update_chain.state,
        UpdateChainState::NoApplicableUpdate
    );
    assert_eq!(cited_evidence(&empty, &finding), ["wu-26"]);

    let event = &mut bundle.events[0];
    event.event_id = 9999;
    event.event_version = None;
    event.message = None;
    event.context.evidence_ref.evidence_id = "adapter-one-update".into();
    event.named_data = [
        (NAMED_UPDATE_GUID, "{aaaaaaaa-0000-0000-0000-000000000001}"),
        (NAMED_ADAPTER_PHASE, "applicability"),
        (NAMED_ADAPTER_OUTCOME, "notApplicable"),
    ]
    .into_iter()
    .map(|(name, value)| IntuneNamedValue {
        name: name.into(),
        value: value.into(),
    })
    .collect();
    let snapshot = analyze_fixture(&bundle);
    let chain = &snapshot.update_chain;
    assert_eq!(
        chain.transactions[0].state,
        UpdateTransactionState::NoApplicableUpdate
    );
    assert_eq!(chain.state, UpdateChainState::InsufficientEvidence);
    assert!(!snapshot.findings.iter().any(|f| f.finding_id == finding));

    bundle.events[0].named_data.push(IntuneNamedValue {
        name: "updateCount".into(),
        value: "0".into(),
    });
    for (second, agrees) in [
        ("AAAAAAAA-0000-0000-0000-000000000001", true),
        ("{bbbbbbbb-0000-0000-0000-000000000002}", false),
    ] {
        let mut input = bundle.clone();
        input.events[0].named_data.push(IntuneNamedValue {
            name: "UPDATEGUID".into(),
            value: second.into(),
        });
        for _ in 0..2 {
            let snapshot = analyze_fixture(&input);
            let chain = &snapshot.update_chain;
            assert_eq!(chain.evidence.len(), 1);
            assert_eq!(chain.transactions.len(), usize::from(agrees));
            assert_eq!(chain.state, UpdateChainState::InsufficientEvidence);
            assert!(chain.active_unkeyed_scan.is_none());
            assert!(!snapshot.findings.iter().any(|f| f.finding_id == finding));
            input.events[0].named_data.reverse();
        }
    }
}

fn install_with_readable_download_failure() -> UpdateEvidenceBundle {
    let mut bundle = install_with_later_capped_failure();
    let failure = &mut bundle.events[1];
    failure.event_id = 31;
    failure.context.evidence_ref.evidence_id = "wu-31".into();
    failure.context.access_state = IntuneAccessState::Available;
    bundle
}

fn assert_indeterminate_download(mut bundle: UpdateEvidenceBundle) {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_REVISION;

    let mut unrelated = bundle.clone();
    unrelated.events[1]
        .named_data
        .iter_mut()
        .find(|field| field.name == NAMED_UPDATE_REVISION)
        .unwrap()
        .value = "2".into();
    for _ in 0..2 {
        assert_eq!(
            analyze_fixture(&unrelated).update_chain.state,
            UpdateChainState::Installed
        );
        let snapshot = analyze_fixture(&bundle);
        let chain = &snapshot.update_chain;
        assert_eq!(chain.transactions.len(), 1);
        assert_eq!(chain.state, UpdateChainState::InsufficientEvidence);
        assert_eq!(
            chain.transactions[0].state,
            UpdateTransactionState::InsufficientEvidence
        );
        assert!(chain.transactions[0].error.is_none());
        assert!(!snapshot.findings.iter().any(|finding| {
            finding.finding_id.contains("/installed/")
                || finding.finding_id.contains("/download-failed/")
        }));
        bundle.events.reverse();
        unrelated.events.reverse();
    }
}

#[test]
fn conflicting_download_articles_block_a_matching_install_until_a_later_retry() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_KB_ARTICLE_IDS;

    let mut bundle = install_with_readable_download_failure();
    for value in ["KB5000001", "KB5000002"] {
        bundle.events[1].named_data.push(IntuneNamedValue {
            name: NAMED_KB_ARTICLE_IDS.into(),
            value: value.into(),
        });
    }
    let mut recovered = bundle.clone();
    let mut retry = recovered.events[0].clone();
    retry.context.evidence_ref.evidence_id = "wu-19-retry".into();
    let time = retry.context.source_timestamp.as_mut().unwrap();
    time.raw_text = "2026-07-31T01:17:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    recovered.events.push(retry);
    for _ in 0..2 {
        let chain = analyze_fixture(&recovered).update_chain;
        assert_eq!(chain.state, UpdateChainState::Installed);
        assert_eq!(
            chain.transactions[0].state,
            UpdateTransactionState::Installed
        );
        recovered.events.reverse();
    }
    assert_indeterminate_download(bundle);
}

#[test]
fn an_undated_download_failure_cannot_confirm_or_clear_a_matching_install() {
    let mut bundle = install_with_readable_download_failure();
    bundle.events[1].context.source_timestamp = None;
    assert_indeterminate_download(bundle);
}

#[test]
fn a_later_capped_download_failure_blocks_only_the_matching_install() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_GUID;

    let mut bundle = install_with_later_capped_failure();
    bundle.events[1].event_id = 31;
    bundle.events[1].context.evidence_ref.evidence_id = "wu-31".into();
    let excluded = bundle.events[1].context.evidence_ref.clone();
    let mut admitted = bundle.clone();
    admitted.events[1].context.access_state = IntuneAccessState::Available;
    let mut unrelated = bundle.clone();
    unrelated.events[1]
        .named_data
        .iter_mut()
        .find(|field| field.name == NAMED_UPDATE_GUID)
        .unwrap()
        .value = "{cccccccc-0000-0000-0000-000000000003}".into();

    for _ in 0..2 {
        let control = analyze_fixture(&admitted);
        assert_eq!(control.update_chain.state, UpdateChainState::DownloadFailed);
        assert_eq!(
            control.update_chain.transactions[0].state,
            UpdateTransactionState::DownloadFailed
        );
        assert_eq!(
            analyze_fixture(&unrelated).update_chain.state,
            UpdateChainState::Installed
        );

        let snapshot = analyze_fixture(&bundle);
        let chain = &snapshot.update_chain;
        assert!(snapshot
            .input_coverage
            .unusable_evidence
            .contains(&excluded));
        assert!(!chain.evidence.contains(&excluded));
        assert_eq!(chain.transactions.len(), 1);
        assert!(!chain.transactions[0].evidence.contains(&excluded));
        assert_eq!(chain.state, UpdateChainState::InsufficientEvidence);
        assert_eq!(
            chain.transactions[0].state,
            UpdateTransactionState::InsufficientEvidence
        );
        assert!(!snapshot.findings.iter().any(|finding| {
            finding.finding_id.contains("/installed/")
                || finding.finding_id.contains("/download-failed/")
        }));
        admitted.events.reverse();
        unrelated.events.reverse();
        bundle.events.reverse();
    }
}

#[test]
fn a_later_capped_install_failure_blocks_only_the_matching_success() {
    check_capped_install_failure(install_pair_with_adapter(None));
}

#[test]
fn a_later_capped_adapter_install_failure_blocks_only_the_matching_success() {
    check_capped_install_failure(install_pair_with_adapter(Some(1)));
}

fn check_capped_install_failure(bundle: UpdateEvidenceBundle) {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_UPDATE_GUID, NAMED_UPDATE_REVISION,
    };

    let capped = bundle.events[1].context.evidence_ref.clone();

    let mut unrelated = bundle.clone();
    unrelated.events[1]
        .named_data
        .iter_mut()
        .find(|field| field.name == NAMED_UPDATE_GUID)
        .unwrap()
        .value = "{cccccccc-0000-0000-0000-000000000003}".into();

    let mut retry = bundle.clone();
    let time = retry.events[1].context.source_timestamp.as_mut().unwrap();
    time.raw_text = "2026-07-31T01:14:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    let mut revised = bundle.clone();
    revised.events[1]
        .named_data
        .iter_mut()
        .find(|field| field.name == NAMED_UPDATE_REVISION)
        .unwrap()
        .value = "2".into();
    let mut unsupported = bundle.clone();
    unsupported.events[1].event_version = Some(255);
    for mut control in [unrelated, retry, revised, unsupported] {
        for _ in 0..2 {
            assert_eq!(
                analyze_fixture(&control).update_chain.state,
                UpdateChainState::Installed
            );
            control.events.reverse();
        }
    }

    let mut tied = bundle.clone();
    tied.events[1].context.source_timestamp = bundle.events[0].context.source_timestamp.clone();
    let mut undated = bundle.clone();
    undated.events[1].context.source_timestamp = None;
    let mut blocked = [bundle, tied, undated];
    for _ in 0..2 {
        let snapshots = blocked.each_ref().map(analyze_fixture);
        assert_eq!(
            snapshots.each_ref().map(|s| s.update_chain.state),
            [UpdateChainState::InsufficientEvidence; 3],
            "later, tied and undated failures"
        );
        for snapshot in snapshots {
            assert!(snapshot.input_coverage.unusable_evidence.contains(&capped));
            assert!(!snapshot.update_chain.evidence.contains(&capped));
            assert!(!snapshot.update_chain.transactions[0]
                .evidence
                .contains(&capped));
            assert_eq!(
                snapshot.update_chain.transactions[0].state,
                UpdateTransactionState::InsufficientEvidence
            );
            assert!(!snapshot.findings.iter().any(|finding| {
                finding.finding_id.contains("/installed/")
                    || finding.finding_id.contains("/install-failed/")
            }));
        }
        for input in &mut blocked {
            input.events.reverse();
        }
    }
}

fn check_capped_article_failure(mut bundle: UpdateEvidenceBundle) {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_REVISION;

    let success = bundle.events[0].context.evidence_ref.clone();
    let capped = bundle.events[1].context.evidence_ref.clone();
    let mut distinct = bundle.clone();
    distinct.events[1]
        .named_data
        .iter_mut()
        .find(|field| field.name == NAMED_UPDATE_REVISION)
        .unwrap()
        .value = "2".into();
    for _ in 0..2 {
        let control = analyze_fixture(&distinct);
        let snapshot = analyze_fixture(&bundle);
        for (reading, expected) in [
            (&control, UpdateTransactionState::Installed),
            (&snapshot, UpdateTransactionState::InsufficientEvidence),
        ] {
            let transactions = &reading.update_chain.transactions;
            assert_eq!(transactions.len(), bundle.events.len() - 1);
            let tx = transactions
                .iter()
                .find(|tx| tx.evidence.contains(&success))
                .unwrap();
            assert_eq!(tx.state, expected);
            assert!(reading.input_coverage.unusable_evidence.contains(&capped));
            if transactions.len() == 3 {
                for article in ["KB5000001", "KB5000002"] {
                    let start = transactions
                        .iter()
                        .find(|tx| tx.key.kb_article.as_deref() == Some(article))
                        .unwrap();
                    assert_eq!(start.state, UpdateTransactionState::InProgress);
                }
            }
        }
        assert_ne!(snapshot.update_chain.state, UpdateChainState::Installed);
        assert!(!snapshot.findings.iter().any(|finding| {
            finding.finding_id.contains("/installed/")
                || finding.finding_id.contains("/install-failed/")
        }));
        bundle.events.reverse();
        distinct.events.reverse();
    }
}

#[test]
fn ambiguous_message_articles_preserve_the_install_guid_and_revision() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_UPDATE_GUID, NAMED_UPDATE_REVISION,
    };

    let mut bundle = single_install_event();
    bundle.events[0]
        .named_data
        .retain(|v| v.name == NAMED_UPDATE_GUID || v.name == NAMED_UPDATE_REVISION);
    let evidence = bundle.events[0].context.evidence_ref.clone();
    let guid = "{aaaaaaaa-0000-0000-0000-000000000001}";
    let finding = format!("{UPDATE_FINDING_PREFIX}/installed/{guid}.1");
    for articles in ["KB5000001, KB5000002", "KB5000002, KB5000001"] {
        bundle.events[0].message = Some(format!("Cumulative update ({articles})"));
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(snapshot.update_chain.state, UpdateChainState::Installed);
        let [tx] = snapshot.update_chain.transactions.as_slice() else {
            panic!("expected one named installation for {articles}");
        };
        assert_eq!(tx.state, UpdateTransactionState::Installed);
        assert_eq!(tx.key.update_id.as_deref(), Some(guid));
        assert_eq!(tx.key.revision.as_deref(), Some("1"));
        assert_eq!(tx.key.kb_article, None, "{articles}");
        assert_eq!(tx.evidence.as_slice(), std::slice::from_ref(&evidence));
        assert_eq!(
            cited_evidence(&snapshot, &finding),
            vec![evidence.evidence_id.clone()]
        );
    }
}

#[test]
fn duplicate_titles_without_articles_preserve_the_install_guid_and_revision() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_UPDATE_GUID, NAMED_UPDATE_REVISION, NAMED_UPDATE_TITLE,
    };

    let mut bundle = single_install_event();
    bundle.events[0].message = None;
    bundle.events[0]
        .named_data
        .retain(|v| v.name == NAMED_UPDATE_GUID || v.name == NAMED_UPDATE_REVISION);
    let baseline = analyze_fixture(&bundle).update_chain;
    let key = &baseline.transactions[0].key;
    assert!(key.update_id.is_some() && key.revision.is_some() && key.kb_article.is_none());
    for _ in 0..2 {
        bundle.events[0].named_data.push(IntuneNamedValue {
            name: NAMED_UPDATE_TITLE.into(),
            value: "Cumulative Update".into(),
        });
    }
    let chain = analyze_fixture(&bundle).update_chain;
    assert_eq!(chain.state, UpdateChainState::Installed);
    assert_eq!(chain.transactions.len(), 1);
    assert_eq!(&chain.transactions[0].key, key);
}

#[test]
fn capped_article_failure_with_conflicting_titles_preserves_the_guid_revision_blocker() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_UPDATE_GUID, NAMED_UPDATE_REVISION, NAMED_UPDATE_TITLE,
    };

    for titles in [
        ["KB5000001", "KB5000002"],
        ["KB5000002", "KB5000001"],
        ["KB5000002", "KB5000002; KB5000001"],
        ["KB5000002; KB5000001", "KB5000002"],
    ] {
        let mut bundle = install_with_later_capped_failure();
        let failure = &mut bundle.events[1];
        failure.message = None;
        failure
            .named_data
            .retain(|v| v.name == NAMED_UPDATE_GUID || v.name == NAMED_UPDATE_REVISION);
        for title in titles {
            failure.named_data.push(IntuneNamedValue {
                name: NAMED_UPDATE_TITLE.into(),
                value: title.into(),
            });
        }
        check_capped_article_failure(bundle);
    }
}

#[test]
fn capped_article_failure_without_an_article_matches_the_articleless_success() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_KB_ARTICLE_IDS, NAMED_UPDATE_GUID, NAMED_UPDATE_REVISION,
    };

    let mut bundle = install_with_later_capped_failure();
    for event in &mut bundle.events {
        event.message = None;
        event
            .named_data
            .retain(|v| v.name == NAMED_UPDATE_GUID || v.name == NAMED_UPDATE_REVISION);
    }
    for article in ["KB5000001", "KB5000002"] {
        let mut start = bundle.events[0].clone();
        start.event_id = 43;
        start.context.evidence_ref.evidence_id = format!("wu-43-{article}");
        let time = start.context.source_timestamp.as_mut().unwrap();
        time.raw_text = "2026-07-31T01:14:00Z".into();
        time.normalized_utc = Some(time.raw_text.clone());
        start.named_data.push(IntuneNamedValue {
            name: NAMED_KB_ARTICLE_IDS.into(),
            value: article.into(),
        });
        bundle.events.push(start);
    }
    check_capped_article_failure(bundle);
}

#[test]
fn capped_article_failure_needs_a_unique_explicit_match_without_a_guid() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_KB_ARTICLE_IDS, NAMED_UPDATE_GUID, NAMED_UPDATE_REVISION, NAMED_UPDATE_TITLE,
    };

    let mut bundle = install_with_later_capped_failure();
    let failure = &mut bundle.events[1];
    failure.message = None;
    failure
        .named_data
        .retain(|field| field.name == NAMED_UPDATE_REVISION);
    let mut title = bundle.clone();
    title.events[1].named_data.push(IntuneNamedValue {
        name: NAMED_UPDATE_TITLE.into(),
        value: "KB5000001".into(),
    });
    let mut message = bundle.clone();
    message.events[1].message = Some("KB5000001".into());

    let mut ambiguous = bundle.clone();
    ambiguous.events[1].named_data.push(IntuneNamedValue {
        name: NAMED_KB_ARTICLE_IDS.into(),
        value: "KB5000001".into(),
    });
    let mut conflicting = ambiguous.clone();
    conflicting.events[1].named_data.push(IntuneNamedValue {
        name: NAMED_KB_ARTICLE_IDS.into(),
        value: "KB5000002".into(),
    });
    let mut other = ambiguous.events[0].clone();
    other.context.evidence_ref.evidence_id = "wu-19-other".into();
    other
        .named_data
        .iter_mut()
        .find(|field| field.name == NAMED_UPDATE_GUID)
        .unwrap()
        .value = "{cccccccc-0000-0000-0000-000000000003}".into();
    ambiguous.events.push(other);

    for mut control in [bundle, title, message, conflicting, ambiguous] {
        for _ in 0..2 {
            let snapshot = analyze_fixture(&control);
            let txs = &snapshot.update_chain.transactions;
            assert_eq!(txs.len(), control.events.len() - 1);
            assert!(txs
                .iter()
                .all(|tx| tx.state == UpdateTransactionState::Installed));
            control.events.reverse();
        }
    }
}

#[test]
fn a_nil_guid_preserves_the_explicit_article_and_revision_failure_veto() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_KB_ARTICLE_IDS, NAMED_UPDATE_GUID, NAMED_UPDATE_REVISION,
    };

    for nil in [
        "00000000-0000-0000-0000-000000000000",
        "{00000000-0000-0000-0000-000000000000}",
    ] {
        let mut bundle = install_with_later_capped_failure();
        for event in &mut bundle.events {
            event.message = None;
            event.named_data = [
                (NAMED_KB_ARTICLE_IDS, "KB5000001"),
                (NAMED_UPDATE_REVISION, "1"),
                (NAMED_UPDATE_GUID, nil),
            ]
            .map(|(name, value)| IntuneNamedValue {
                name: name.into(),
                value: value.into(),
            })
            .into();
        }
        let mut malformed = bundle.clone();
        malformed.events[1].named_data[2].value = "not-a-guid".into();
        let mut conflicting = bundle.clone();
        conflicting.events[1].named_data.push(IntuneNamedValue {
            name: NAMED_UPDATE_GUID.into(),
            value: "{cccccccc-0000-0000-0000-000000000003}".into(),
        });
        for mut control in [malformed, conflicting] {
            for _ in 0..2 {
                assert_eq!(
                    analyze_fixture(&control).update_chain.state,
                    UpdateChainState::Installed
                );
                control.events.reverse();
            }
        }
        check_capped_article_failure(bundle);
    }
}

#[test]
fn capped_article_failure_with_only_article_and_revision_matches_the_sole_success() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_KB_ARTICLE_IDS, NAMED_UPDATE_REVISION,
    };

    let mut bundle = install_with_later_capped_failure();
    let failure = &mut bundle.events[1];
    failure.message = None;
    failure
        .named_data
        .retain(|v| v.name == NAMED_UPDATE_REVISION);
    failure.named_data.push(IntuneNamedValue {
        name: NAMED_KB_ARTICLE_IDS.into(),
        value: "KB5000001".into(),
    });
    check_capped_article_failure(bundle);
}

#[test]
fn an_articleless_start_cannot_hide_a_capped_failure_for_an_explicit_article() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_KB_ARTICLE_IDS, NAMED_UPDATE_GUID, NAMED_UPDATE_REVISION,
    };
    use UpdateTransactionState::{InProgress, InsufficientEvidence};

    let mut bundle = install_with_later_capped_failure();
    let install_id = bundle.events[0].context.evidence_ref.evidence_id.clone();
    let mut partial = bundle.events[0].clone();
    partial.event_id = 43;
    partial.context.evidence_ref.evidence_id = "wu-43-no-kb".into();
    let time = partial.context.source_timestamp.as_mut().unwrap();
    time.raw_text = "2026-07-31T01:14:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    partial.message = None;
    partial
        .named_data
        .retain(|v| v.name == NAMED_UPDATE_GUID || v.name == NAMED_UPDATE_REVISION);
    let mut other = partial.clone();
    other.context.evidence_ref.evidence_id = "wu-43-other".into();
    other.named_data.push(IntuneNamedValue {
        name: NAMED_KB_ARTICLE_IDS.into(),
        value: "KB5000002".into(),
    });
    bundle.events.extend([other, partial]);

    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        let transactions = &snapshot.update_chain.transactions;
        assert_eq!(transactions.len(), 3);
        for (article, expected, id) in [
            (Some("KB5000001"), InsufficientEvidence, install_id.as_str()),
            (Some("KB5000002"), InProgress, "wu-43-other"),
            (None, InProgress, "wu-43-no-kb"),
        ] {
            let tx = transactions
                .iter()
                .find(|tx| tx.key.kb_article.as_deref() == article)
                .expect("each article and the partial reading stay distinct");
            assert_eq!(tx.state, expected, "article {article:?}");
            assert_eq!(tx.evidence.len(), 1);
            assert_eq!(tx.evidence[0].evidence_id, id);
        }
        assert!(!snapshot.findings.iter().any(|finding| {
            finding.finding_id.contains("/installed/")
                || finding.finding_id.contains("/install-failed/")
        }));
        bundle.events.reverse();
    }
}

#[test]
fn a_revisionless_install_cannot_hide_a_capped_failure_for_an_explicit_revision() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_UPDATE_GUID, NAMED_UPDATE_REVISION,
    };

    let mut bundle = install_with_later_capped_failure();
    let mut second = bundle.events[0].clone();
    second.context.evidence_ref.evidence_id = "wu-19-rev2".into();
    second
        .named_data
        .iter_mut()
        .find(|field| field.name == NAMED_UPDATE_REVISION)
        .unwrap()
        .value = "2".into();
    let mut partial = bundle.events[0].clone();
    partial.context.evidence_ref.evidence_id = "wu-19-no-revision".into();
    partial
        .named_data
        .retain(|v| v.name != NAMED_UPDATE_REVISION);
    bundle.events.extend([second, partial]);

    let mut without_kb = bundle.clone();
    let first = &mut without_kb.events[0];
    first.message = None;
    first
        .named_data
        .retain(|v| v.name == NAMED_UPDATE_GUID || v.name == NAMED_UPDATE_REVISION);

    for mut bundle in [bundle, without_kb] {
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            for (revision, expected) in [
                ("1", UpdateTransactionState::InsufficientEvidence),
                ("2", UpdateTransactionState::Installed),
            ] {
                let tx = snapshot
                    .update_chain
                    .transactions
                    .iter()
                    .find(|tx| tx.key.revision.as_deref() == Some(revision))
                    .expect("each explicit revision keeps its own transaction");
                assert_eq!(tx.state, expected, "revision {revision}");
                let id = format!("{UPDATE_FINDING_PREFIX}/installed/{}", tx.key.label());
                assert_eq!(
                    snapshot
                        .findings
                        .iter()
                        .any(|finding| finding.finding_id == id),
                    expected == UpdateTransactionState::Installed,
                    "revision {revision}"
                );
            }
            bundle.events.reverse();
        }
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
        let snapshot = analyze_fixture(&bundle);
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
        analyze_fixture(&bundle).update_chain.state,
        UpdateChainState::Installed
    );

    for id in [16, 17, 18, 19, 20, 21, 22, 25, 26, 31, 41, 43, 44] {
        bundle.events[0].event_id = id;
        bundle.events[0].event_version = Some(0);
        assert_eq!(
            analyze_fixture(&bundle).input_coverage.unmapped_event_ids,
            0
        );
        bundle.events[0].event_version = Some(1);
        let snapshot = analyze_fixture(&bundle);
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
        let snapshot = analyze_fixture(&bundle);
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
        analyze_fixture(&bundle).update_chain.state,
        UpdateChainState::Installed
    );

    let install = bundle
        .events
        .iter_mut()
        .find(|event| event.event_id == 19)
        .expect("the successful install fixture carries event 19");
    let evidence_id = install.context.evidence_ref.evidence_id.clone();
    install.event_version = Some(255);

    let snapshot = analyze_fixture(&bundle);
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

    let snapshot = analyze_fixture(&bundle);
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
    let snapshot = analyze_fixture(&bundle);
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
        let snapshot = analyze_fixture(&bundle);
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
    let chain = analyze_fixture(&bundle).update_chain;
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
    let chain = analyze_fixture(&bundle).update_chain;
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
        let chain = analyze_fixture(&bundle).update_chain;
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
fn a_complete_service_report_selects_only_its_exact_client_revision() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        ServiceReportedState, NAMED_KB_ARTICLE_IDS, NAMED_UPDATE_GUID, NAMED_UPDATE_REVISION,
    };

    let mut bundle = single_install_event();
    let template = bundle.events.remove(0);
    let guid = "{aaaaaaaa-0000-0000-0000-000000000001}";
    let kb = "KB5000001";
    let clients = [
        (Some("1"), "install-1"),
        (Some("2"), "install-2"),
        (None, "install-unknown"),
    ];
    for (revision, id) in clients {
        let mut event = template.clone();
        event.context.evidence_ref.evidence_id = id.into();
        event.message = None;
        event.named_data = [
            (NAMED_UPDATE_GUID, Some(guid)),
            (NAMED_KB_ARTICLE_IDS, Some(kb)),
            (NAMED_UPDATE_REVISION, revision),
        ]
        .into_iter()
        .filter_map(|(name, value)| {
            Some(IntuneNamedValue {
                name: name.into(),
                value: value?.into(),
            })
        })
        .collect();
        bundle.events.push(event);
    }

    let scenario = "local-success-stale-service-report";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut report = build_bundle(scenario, &manifest).service_reports.remove(0);
    report.context.evidence_ref.evidence_id = "service-r1".into();
    report.key.update_id = Some(guid.into());
    report.key.kb_article = Some(kb.into());
    report.key.revision = Some("1".into());
    report.state = ServiceReportedState::Failed;
    let mut partial = report.clone();
    partial.context.evidence_ref.evidence_id = "service-unknown".into();
    partial.key.revision = None;
    bundle.service_reports = vec![report, partial];

    for report_guid in ["AAAAAAAA-0000-0000-0000-000000000001", guid] {
        bundle.service_reports[0].key.update_id = Some(report_guid.into());
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let transactions = &snapshot.update_chain.transactions;
            assert_eq!(transactions.len(), 3);
            for (revision, id) in clients {
                let tx = transactions
                    .iter()
                    .find(|tx| tx.key.revision.as_deref() == revision)
                    .expect("each client revision stays distinct");
                assert_eq!(tx.key.update_id.as_deref(), Some(guid));
                assert_eq!(tx.key.kb_article.as_deref(), Some(kb));
                assert_eq!(tx.state, UpdateTransactionState::Installed);
                assert_eq!(tx.evidence.len(), 1);
                assert_eq!(tx.evidence[0].evidence_id, id);
                let finding_id = format!(
                    "{UPDATE_FINDING_PREFIX}/reporting-mismatch/{}",
                    tx.key.label()
                );
                let mut citations = cited_evidence(&snapshot, &finding_id);
                if revision == Some("1") {
                    assert_eq!(tx.service_evidence.len(), 1);
                    assert_eq!(tx.service_evidence[0].evidence_id, "service-r1");
                    assert_eq!(tx.service_state, Some(ServiceReportedState::Failed));
                    citations.sort();
                    assert_eq!(citations, ["install-1", "service-r1"]);
                } else {
                    assert!(tx.service_evidence.is_empty());
                    assert_eq!(tx.service_state, None);
                    assert!(citations.is_empty());
                }
            }
            bundle.events.reverse();
            bundle.service_reports.reverse();
        }
    }

    // A and B share KB/1. The GUID-less client and report cannot choose either.
    let other = "{bbbbbbbb-0000-0000-0000-000000000002}";
    bundle.events.truncate(2);
    let mut second = bundle.events[0].clone();
    second.context.evidence_ref.evidence_id = "install-b".into();
    second
        .named_data
        .iter_mut()
        .find(|field| field.name == NAMED_UPDATE_GUID)
        .unwrap()
        .value = other.into();
    let mut ambiguous = second.clone();
    ambiguous.context.evidence_ref.evidence_id = "install-kb".into();
    ambiguous
        .named_data
        .retain(|field| field.name != NAMED_UPDATE_GUID);
    bundle.events.extend([second, ambiguous]);
    bundle.service_reports[1].key.update_id = None;
    bundle.service_reports[1].key.revision = Some("1".into());

    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        let transactions = &snapshot.update_chain.transactions;
        assert_eq!(transactions.len(), 4);
        for (update_id, revision, id) in [
            (Some(guid), "1", "install-1"),
            (Some(guid), "2", "install-2"),
            (Some(other), "1", "install-b"),
            (None, "1", "install-kb"),
        ] {
            let tx = transactions
                .iter()
                .find(|tx| {
                    tx.key.update_id.as_deref() == update_id
                        && tx.key.kb_article.as_deref() == Some(kb)
                        && tx.key.revision.as_deref() == Some(revision)
                })
                .expect("each client keeps its own identity");
            assert_eq!(tx.evidence.len(), 1);
            assert_eq!(tx.evidence[0].evidence_id, id);
            if id == "install-1" {
                assert_eq!(tx.state, UpdateTransactionState::Installed);
                assert_eq!(tx.service_evidence.len(), 1);
                assert_eq!(tx.service_evidence[0].evidence_id, "service-r1");
                assert_eq!(tx.service_state, Some(ServiceReportedState::Failed));
                let finding_id = format!(
                    "{UPDATE_FINDING_PREFIX}/reporting-mismatch/{}",
                    tx.key.label()
                );
                let mut citations = cited_evidence(&snapshot, &finding_id);
                citations.sort();
                assert_eq!(citations, ["install-1", "service-r1"]);
            } else {
                assert!(tx.service_evidence.is_empty());
                assert_eq!(tx.service_state, None);
            }
        }
        bundle.events.reverse();
        bundle.service_reports.reverse();
    }
}

fn assert_stale_report_join(
    guid: Option<&str>,
    kb: Option<&str>,
    revision: Option<&str>,
    joined: bool,
) {
    use cmtraceopen_parser::intune::device::windows::updates::ServiceReportedState;

    let scenario = "local-success-stale-service-report";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let report = &mut bundle.service_reports[0];
    report.key.update_id = guid.map(str::to_owned);
    report.key.kb_article = kb.map(str::to_owned);
    report.key.revision = revision.map(str::to_owned);
    let evidence = report.context.evidence_ref.clone();
    let snapshot = analyze_fixture(&bundle);
    let [tx] = snapshot.update_chain.transactions.as_slice() else {
        panic!("expected one local update");
    };
    assert_eq!(tx.state, UpdateTransactionState::Installed);
    assert_eq!(tx.key.kb_article.as_deref(), Some("KB5000006"));
    assert_eq!(tx.key.revision.as_deref(), Some("1"));
    assert_eq!(
        tx.service_state,
        joined.then_some(ServiceReportedState::Pending)
    );
    assert_eq!(tx.service_evidence.contains(&evidence), joined);
    let id = format!(
        "{UPDATE_FINDING_PREFIX}/reporting-mismatch/{}",
        tx.key.label()
    );
    assert_eq!(snapshot.findings.iter().any(|f| f.finding_id == id), joined);
    if !joined {
        assert!(snapshot.update_chain.evidence.contains(&evidence));
    }
}

#[test]
fn an_unclosed_service_report_guid_cannot_identify_an_update() {
    for (guid, joined) in [
        ("AAAAAAAA-0000-0000-0000-000000000006", true),
        ("{aaaaaaaa-0000-0000-0000-000000000006}", true),
        ("{aaaaaaaa-0000-0000-0000-000000000006", false),
    ] {
        assert_stale_report_join(Some(guid), None, None, joined);
    }
}

#[test]
fn a_kb_service_report_matches_the_numeric_client_revision() {
    for (revision, joined) in [("1", true), ("2", false), ("001", true)] {
        assert_stale_report_join(None, Some("KB5000006"), Some(revision), joined);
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
        let snapshot = analyze_fixture(&bundle);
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
    let snapshot = analyze_fixture(&earliest);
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
    let snapshot = analyze_fixture(&latest);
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
        analyze_fixture(&bundle).update_chain.state,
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
            let snapshot = analyze_fixture(&bundle);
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
    let agreed = analyze_fixture(&bundle);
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
    let snapshot = analyze_fixture(&bundle);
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
    let tied = analyze_fixture(&bundle);
    let tx = &tied.update_chain.transactions[0];
    assert_eq!(tx.evidence.len(), 3);
    assert_eq!(tx.state, UpdateTransactionState::InsufficientEvidence);
    assert!(tx.error.is_none());

    success.context.evidence_ref.evidence_id = "wu-18".into();
    success.context.source_timestamp = later;
    bundle.events.push(success);
    let unlinked = analyze_fixture(&bundle);
    let tx = &unlinked.update_chain.transactions[0];
    assert_eq!(tx.evidence.len(), 4);
    assert_eq!(tx.state, UpdateTransactionState::InsufficientEvidence);
    assert!(tx.error.is_none());
    assert!(!unlinked
        .findings
        .iter()
        .any(|f| f.finding_id.contains("/installed/")));

    for event in &mut bundle.events {
        event.activity_id = Some("{bbbbbbbb-0000-0000-0000-000000000002}".into());
    }
    let resolved = analyze_fixture(&bundle);
    let tx = &resolved.update_chain.transactions[0];
    assert_eq!(tx.evidence.len(), 4);
    assert_eq!(tx.state, UpdateTransactionState::Installed);
    assert!(tx.error.is_none());
}

#[test]
fn distinct_activity_order_preserves_other_contradictions() {
    let scenario = "reboot-pending";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    for invalid_time in [false, true] {
        let mut bundle = build_bundle(scenario, &manifest);
        bundle
            .events
            .retain(|event| matches!(event.event_id, 19 | 21));
        let [install, restart] = bundle.events.as_mut_slice() else {
            panic!("the fixture supplies one install and one restart");
        };
        assert_eq!((install.event_id, restart.event_id), (19, 21));
        std::mem::swap(
            &mut install.context.source_timestamp,
            &mut restart.context.source_timestamp,
        );
        install.activity_id = Some("{aaaaaaaa-0000-0000-0000-000000000001}".to_owned());
        restart.activity_id = Some("{bbbbbbbb-0000-0000-0000-000000000002}".to_owned());
        if invalid_time {
            let timestamp = bundle.events[0].context.source_timestamp.as_mut().unwrap();
            timestamp.kind = IntuneTimestampKind::Invalid;
            timestamp.normalized_utc = None;
        } else {
            let mut peer = restart.clone();
            peer.context.evidence_ref.evidence_id = "wu-21-peer".to_owned();
            peer.activity_id = install.activity_id.clone();
            bundle.events.push(peer);
        }
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            assert_eq!(snapshot.update_chain.transactions.len(), 1);
            let tx = &snapshot.update_chain.transactions[0];
            assert!(tx.order_contradiction, "invalid_time={invalid_time}");
            assert_eq!(tx.confidence, IntuneFindingConfidence::Low);
            assert!(snapshot
                .findings
                .iter()
                .any(|f| f.finding_id.contains("/contradictory-order/")));
            bundle.events.reverse();
        }
    }
}

#[test]
fn distinct_activity_order() {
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
    std::mem::swap(
        &mut install.context.source_timestamp,
        &mut restart.context.source_timestamp,
    );
    install.activity_id = Some("{aaaaaaaa-0000-0000-0000-000000000001}".to_owned());

    for (activity_id, contradictory) in [
        (Some("AAAAAAAA-0000-0000-0000-000000000001"), true),
        (Some("malformed"), true),
        (Some("{00000000-0000-0000-0000-000000000000}"), true),
        (None, true),
        (Some("{bbbbbbbb-0000-0000-0000-000000000002}"), false),
    ] {
        bundle.events[1].activity_id = activity_id.map(str::to_owned);
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            assert_eq!(snapshot.update_chain.transactions.len(), 1);
            let tx = &snapshot.update_chain.transactions[0];
            assert_eq!(tx.order_contradiction, contradictory, "{activity_id:?}");
            assert_eq!(
                snapshot
                    .findings
                    .iter()
                    .any(|f| f.finding_id.contains("/contradictory-order/")),
                contradictory,
                "{activity_id:?}"
            );
            assert_eq!(tx.confidence, IntuneFindingConfidence::Low);
            assert_eq!(snapshot.update_chain.reboot_pending, Some(true));
            assert_eq!(
                reboot_confidence(&snapshot),
                Some(IntuneFindingConfidence::Medium)
            );
            bundle.events.reverse();
        }
    }
}

#[test]
fn a_later_install_does_not_confirm_an_earlier_pending_restart_completed() {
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
    std::mem::swap(
        &mut install.context.source_timestamp,
        &mut restart.context.source_timestamp,
    );
    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        assert!(snapshot.update_chain.transactions[0].order_contradiction);
        assert_eq!(snapshot.update_chain.reboot_pending, Some(true));
        let mut overridden = snapshot.clone();
        overridden.update_chain.transactions[0].confidence = IntuneFindingConfidence::High;
        overridden.findings = derive_findings(&overridden);
        assert_eq!(
            reboot_confidence(&overridden),
            Some(IntuneFindingConfidence::Medium)
        );
        assert_eq!(
            reboot_confidence(&snapshot),
            Some(IntuneFindingConfidence::Medium)
        );
        assert!(
            cited_evidence(&snapshot, "intune/windows/updates/update/reboot-pending")
                .iter()
                .any(|id| id == "wu-21")
        );
        bundle.events.reverse();
    }
}
#[test]
fn a_later_failure_or_deferral_does_not_complete_a_pending_restart() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_DEFERRAL_REASON;

    let scenario = "reboot-pending";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    for (id, state, signal) in [
        (20, UpdateTransactionState::InstallFailed, "install-failed"),
        (43, UpdateTransactionState::Deferred, "deferred"),
    ] {
        let mut bundle = build_bundle(scenario, &manifest);
        bundle
            .events
            .retain(|event| matches!(event.event_id, 19 | 21));
        let [install, restart] = bundle.events.as_mut_slice() else {
            panic!("the fixture supplies one install and one restart");
        };
        assert_eq!((install.event_id, restart.event_id), (19, 21));
        std::mem::swap(
            &mut install.context.source_timestamp,
            &mut restart.context.source_timestamp,
        );
        install.event_id = id;
        let evidence = format!("wu-{id}");
        install.context.evidence_ref.evidence_id = evidence.clone();
        if id == 43 {
            install.named_data.push(IntuneNamedValue {
                name: NAMED_DEFERRAL_REASON.into(),
                value: "ActiveHoursHold".into(),
            });
        }

        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let [tx] = snapshot.update_chain.transactions.as_slice() else {
                panic!("both events identify the same update");
            };
            assert_eq!(tx.state, state);
            let finding = format!("{UPDATE_FINDING_PREFIX}/{signal}/{}", tx.key.label());
            assert!(cited_evidence(&snapshot, &finding).contains(&evidence));
            assert_eq!(snapshot.update_chain.reboot_pending, Some(true), "{signal}");
            assert!(
                cited_evidence(&snapshot, "intune/windows/updates/update/reboot-pending")
                    .iter()
                    .any(|id| id == "wu-21")
            );
            bundle.events.reverse();
        }
    }
}

fn pending_then_completed_restart() -> UpdateEvidenceBundle {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_ADAPTER_OUTCOME, NAMED_ADAPTER_PHASE,
    };

    let scenario = "reboot-pending";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle
        .events
        .retain(|event| matches!(event.event_id, 19 | 21));
    bundle.events.reverse();
    let [pending, completed] = bundle.events.as_mut_slice() else {
        panic!("the fixture supplies one restart and one install");
    };
    assert_eq!((pending.event_id, completed.event_id), (21, 19));
    std::mem::swap(
        &mut pending.context.source_timestamp,
        &mut completed.context.source_timestamp,
    );
    // The versionless adapter can explicitly report a completed restart.
    completed.event_id = 9999;
    completed.event_version = None;
    completed.context.evidence_ref.evidence_id = "wu-9999".into();
    for (name, value) in [
        (NAMED_ADAPTER_PHASE, "reboot"),
        (NAMED_ADAPTER_OUTCOME, "succeeded"),
    ] {
        completed.named_data.push(IntuneNamedValue {
            name: name.into(),
            value: value.into(),
        });
    }
    bundle
}

fn unkeyed_restart_history() -> UpdateEvidenceBundle {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_ADAPTER_OUTCOME, NAMED_ADAPTER_PHASE,
    };

    let mut bundle = pending_then_completed_restart();
    for event in &mut bundle.events {
        event.message = None;
        event.named_data.retain(|field| {
            field.name == NAMED_ADAPTER_PHASE || field.name == NAMED_ADAPTER_OUTCOME
        });
    }
    bundle
}

fn check_unplaced_restart(mut bundle: UpdateEvidenceBundle, keyed: bool) {
    bundle.events.retain(|event| event.event_id == 21);
    assert_eq!(bundle.events.len(), 1);
    bundle.events[0].context.source_timestamp = None;
    let snapshot = analyze_fixture(&bundle);
    let chain = &snapshot.update_chain;
    assert_eq!(chain.reboot_pending, Some(true));
    assert_eq!(
        reboot_confidence(&snapshot),
        Some(IntuneFindingConfidence::Medium)
    );
    assert_eq!(
        cited_evidence(&snapshot, "intune/windows/updates/update/reboot-pending"),
        ["wu-21"]
    );
    if keyed {
        assert_eq!(chain.transactions.len(), 1);
        assert_eq!(
            chain.transactions[0].state,
            UpdateTransactionState::InsufficientEvidence
        );
    } else {
        assert!(chain.transactions.is_empty());
        assert_eq!(chain.unkeyed_observations.len(), 1);
    }
    assert_eq!(chain.state, UpdateChainState::InsufficientEvidence);
}

#[test]
fn keyed_pending_restart_without_a_timestamp_is_not_terminal() {
    check_unplaced_restart(pending_then_completed_restart(), true);
}

#[test]
fn unkeyed_pending_restart_without_a_timestamp_is_not_terminal() {
    check_unplaced_restart(unkeyed_restart_history(), false);
}

#[test]
fn placed_keyed_pending_restart_outranks_in_progress_without_changing_execution() {
    use cmtraceopen_parser::intune::device::windows::updates::UpdateOutcome;

    let scenario = "reboot-pending";
    let mut bundle = build_bundle(
        scenario,
        &load_json(&scenario_root(scenario).join("manifest.json")),
    );
    bundle
        .events
        .retain(|event| matches!(event.event_id, 19 | 21));
    assert_eq!(
        (bundle.events[0].event_id, bundle.events[1].event_id),
        (19, 21)
    );
    bundle.events[0].event_id = 43;
    bundle.events[0].context.evidence_ref.evidence_id = "wu-43".into();

    let mut failed = bundle.clone();
    failed.events[0].event_id = 20;
    failed.events[0].context.evidence_ref.evidence_id = "wu-20".into();
    let chain = analyze_fixture(&failed).update_chain;
    assert_eq!(chain.reboot_pending, Some(true));
    assert_eq!(chain.state, UpdateChainState::InstallFailed);

    let mut undated = bundle.clone();
    undated.events[1].context.source_timestamp = None;
    let chain = analyze_fixture(&undated).update_chain;
    assert_eq!(chain.reboot_pending, Some(true));
    assert_eq!(chain.state, UpdateChainState::InProgress);

    let mut closed = bundle.clone();
    let mut completion = pending_then_completed_restart().events.pop().unwrap();
    completion.context.source_timestamp = bundle.events[1].context.source_timestamp.clone();
    closed.events.push(completion);
    let tied = analyze_fixture(&closed).update_chain;
    assert_eq!(tied.reboot_pending, None);
    assert_eq!(tied.state, UpdateChainState::InProgress);
    closed.events[1].context.source_timestamp = bundle.events[0].context.source_timestamp.clone();
    let resolved = analyze_fixture(&closed).update_chain;
    assert_eq!(resolved.reboot_pending, Some(false));
    assert_eq!(resolved.state, UpdateChainState::InProgress);

    let mut empty_detection = bundle.clone();
    let detection = &mut empty_detection.events[0];
    detection.event_id = 26;
    detection.context.evidence_ref.evidence_id = "wu-26".into();
    detection.named_data.push(IntuneNamedValue {
        name: cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_COUNT.into(),
        value: "0".into(),
    });
    for (mut input, expected) in [
        (bundle, UpdateTransactionState::InProgress),
        (empty_detection, UpdateTransactionState::NoApplicableUpdate),
    ] {
        for _ in 0..2 {
            let snapshot = analyze_fixture(&input);
            let chain = &snapshot.update_chain;
            let [tx] = chain.transactions.as_slice() else {
                panic!("one keyed update")
            };
            assert_eq!(tx.state, expected);
            assert_eq!(tx.restart_outcome, Some(UpdateOutcome::Pending));
            assert_eq!(chain.reboot_pending, Some(true));
            assert_eq!(
                cited_evidence(
                    &snapshot,
                    &format!("{UPDATE_FINDING_PREFIX}/reboot-pending")
                ),
                ["wu-21"]
            );
            assert_eq!(chain.state, UpdateChainState::RebootPending, "{expected:?}");
            assert!(!snapshot
                .findings
                .iter()
                .any(|f| f.finding_id.ends_with("/no-applicable-update")));
            input.events.reverse();
        }
    }
}

#[test]
fn placed_unkeyed_pending_restart_outranks_a_keyed_install() {
    let scenario = "reboot-pending";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle
        .events
        .retain(|event| matches!(event.event_id, 19 | 21));
    let restart = bundle
        .events
        .iter_mut()
        .find(|event| event.event_id == 21)
        .unwrap();
    restart.message = None;
    restart.named_data.clear();
    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        let chain = &snapshot.update_chain;
        assert_eq!(chain.transactions.len(), 1);
        assert_eq!(
            chain.transactions[0].state,
            UpdateTransactionState::Installed
        );
        assert_eq!(chain.unkeyed_observations.len(), 1);
        assert_eq!(chain.reboot_pending, Some(true));
        assert_eq!(
            cited_evidence(&snapshot, "intune/windows/updates/update/reboot-pending"),
            ["wu-21"]
        );
        assert_eq!(chain.state, UpdateChainState::RebootPending);
        bundle.events.reverse();
    }
}

#[test]
fn active_hours_cannot_turn_a_pending_restart_into_an_install_deferral() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_DEFERRAL_REASON;
    let observed = [43, 21, 22].map(|id| {
        let mut bundle = pending_then_completed_restart();
        bundle.events.retain(|event| event.event_id == 21);
        let event = &mut bundle.events[0];
        event.event_id = id;
        event.context.evidence_ref.evidence_id = format!("wu-{id}");
        event.named_data.push(IntuneNamedValue {
            name: NAMED_DEFERRAL_REASON.into(),
            value: "ActiveHoursHold".into(),
        });
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(snapshot.update_chain.transactions.len(), 1);
        (
            snapshot.update_chain.transactions[0].state,
            snapshot.update_chain.state,
            snapshot.update_chain.reboot_pending,
            cited_evidence(&snapshot, "intune/windows/updates/update/reboot-pending"),
        )
    });
    assert_eq!(
        observed,
        [
            (
                UpdateTransactionState::Deferred,
                UpdateChainState::Deferred,
                Some(false),
                vec![]
            ),
            (
                UpdateTransactionState::RebootPending,
                UpdateChainState::RebootPending,
                Some(true),
                vec!["wu-21".to_owned()]
            ),
            (
                UpdateTransactionState::RebootPending,
                UpdateChainState::RebootPending,
                Some(true),
                vec!["wu-22".to_owned()]
            ),
        ]
    );
}

#[test]
fn unkeyed_restart_requires_a_strictly_later_completion_and_complete_coverage() {
    let mut bundle = unkeyed_restart_history();
    let earlier = bundle.events[0].context.source_timestamp.clone();
    let later = bundle.events[1].context.source_timestamp.clone();
    for (pending, completed, expected) in [
        (earlier.clone(), later.clone(), Some(false)),
        (later.clone(), later.clone(), None),
        (None, later.clone(), None),
        (earlier, None, None),
    ] {
        bundle.events[0].context.source_timestamp = pending;
        bundle.events[1].context.source_timestamp = completed;
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            assert!(snapshot.update_chain.transactions.is_empty());
            assert_eq!(snapshot.update_chain.unkeyed_observations.len(), 2);
            assert_eq!(snapshot.update_chain.reboot_pending, expected);
            assert_ne!(snapshot.update_chain.state, UpdateChainState::RebootPending);
            assert!(reboot_confidence(&snapshot).is_none());
            bundle.events.reverse();
        }
    }

    let mut capped = unkeyed_restart_history();
    for entry in &mut capped.coverage {
        if entry.family == "windowsUpdateClient" {
            entry.status = IntuneArtifactStatus::Capped;
        }
    }
    for _ in 0..2 {
        let snapshot = analyze_fixture(&capped);
        assert_eq!(snapshot.update_chain.reboot_pending, None);
        assert!(reboot_confidence(&snapshot).is_none());
        capped.events.reverse();
    }
}

#[test]
fn unkeyed_completion_preserves_only_the_keyed_pending_restart_citation() {
    use cmtraceopen_parser::intune::device::windows::updates::UpdateOutcome;

    let mut bundle = unkeyed_restart_history();
    let mut keyed = pending_then_completed_restart().events[0].clone();
    keyed.context.evidence_ref.evidence_id = "keyed-pending".into();
    bundle.events.push(keyed);
    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        let [tx] = snapshot.update_chain.transactions.as_slice() else {
            panic!("only the keyed requirement identifies an update");
        };
        assert_eq!(tx.restart_outcome, Some(UpdateOutcome::Pending));
        assert_eq!(snapshot.update_chain.reboot_pending, Some(true));
        assert_eq!(
            cited_evidence(&snapshot, "intune/windows/updates/update/reboot-pending"),
            ["keyed-pending"]
        );
        bundle.events.reverse();
    }
}

#[test]
fn completed_restart_requires_independent_install_evidence() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        parse_update_bundle, UpdateOutcome,
    };

    let mut installed = pending_then_completed_restart();
    installed.events[0].event_id = 19;
    installed.events[0].context.evidence_ref.evidence_id = "wu-19".into();
    let control = analyze_fixture(&installed);
    assert_eq!(control.update_chain.state, UpdateChainState::Installed);
    assert!(control
        .findings
        .iter()
        .any(|f| f.finding_id.contains("/installed/")
            && f.evidence.iter().any(|e| e.evidence_id == "wu-19")));

    for had_pending in [false, true] {
        let mut bundle = pending_then_completed_restart();
        if !had_pending {
            bundle.events.retain(|event| event.event_id == 9999);
        }
        let parsed = parse_update_bundle(&serde_json::to_string(&bundle).unwrap()).unwrap();
        for input in [&bundle, &parsed] {
            let snapshot = analyze_fixture(input);
            let chain = &snapshot.update_chain;
            let [tx] = chain.transactions.as_slice() else {
                panic!("one keyed restart history")
            };
            assert_eq!(tx.restart_outcome, Some(UpdateOutcome::Succeeded));
            assert!(tx.phases.iter().all(|p| p.phase == UpdatePhase::Reboot));
            assert_eq!(chain.reboot_pending, Some(false));
            assert_eq!(tx.state, UpdateTransactionState::InsufficientEvidence);
            assert_eq!(chain.state, UpdateChainState::InsufficientEvidence);
            assert!(!snapshot
                .findings
                .iter()
                .any(|f| f.finding_id.contains("/installed/")));
        }
    }
}

#[test]
fn completed_restart_for_b_cannot_borrow_an_install_from_pending_a() {
    use cmtraceopen_parser::intune::device::windows::updates::{UpdateOutcome, NAMED_UPDATE_GUID};

    let mut bundle = unkeyed_restart_history();
    for (event, guid) in bundle.events.iter_mut().zip([
        "{aaaaaaaa-0000-0000-0000-000000000001}",
        "{bbbbbbbb-0000-0000-0000-000000000002}",
    ]) {
        event.named_data.push(IntuneNamedValue {
            name: NAMED_UPDATE_GUID.into(),
            value: guid.into(),
        });
    }
    let mut install_a = bundle.events[0].clone();
    install_a.event_id = 19;
    install_a.context.evidence_ref.evidence_id = "wu-19-a".into();
    bundle.events.push(install_a);
    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        let chain = &snapshot.update_chain;
        assert_eq!(chain.transactions.len(), 2);
        assert_eq!(chain.state, UpdateChainState::RebootPending);
        assert_eq!(chain.reboot_pending, Some(true));
        let pending = cited_evidence(
            &snapshot,
            &format!("{UPDATE_FINDING_PREFIX}/reboot-pending"),
        );
        assert!(pending.iter().any(|id| id == "wu-21"));
        assert!(!pending.iter().any(|id| id == "wu-9999"));
        let b = chain
            .transactions
            .iter()
            .find(|tx| tx.evidence.iter().any(|e| e.evidence_id == "wu-9999"))
            .unwrap();
        assert_eq!(b.restart_outcome, Some(UpdateOutcome::Succeeded));
        assert_eq!(b.state, UpdateTransactionState::InsufficientEvidence);
        assert!(!snapshot
            .findings
            .iter()
            .any(|f| f.finding_id.contains("/installed/")));
        bundle.events.reverse();
    }
}

#[test]
fn restart_history_requires_a_strictly_later_completion() {
    use cmtraceopen_parser::intune::device::windows::updates::UpdateOutcome;

    let mut bundle = pending_then_completed_restart();
    let earlier = bundle.events[0].context.source_timestamp.take();
    let tied = bundle.events[1].context.source_timestamp.clone();
    for (at, outcome, flag) in [
        (earlier, UpdateOutcome::Succeeded, Some(false)),
        (tied, UpdateOutcome::Unknown, None),
        (None, UpdateOutcome::Unknown, None),
    ] {
        bundle.events[0].context.source_timestamp = at;
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let [tx] = snapshot.update_chain.transactions.as_slice() else {
                panic!("both readings identify the same update");
            };
            assert_eq!(tx.restart_outcome, Some(outcome));
            assert_eq!(snapshot.update_chain.reboot_pending, flag);
            assert!(reboot_confidence(&snapshot).is_none());
            bundle.events.reverse();
        }
    }
}

#[test]
fn restart_history_cites_only_the_reopened_requirement_after_a_failure() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_TITLE;

    let mut bundle = pending_then_completed_restart();
    let reopened = bundle.events[0].clone();
    let mut failure = bundle.events[1].clone();
    failure.event_id = 20;
    failure.named_data.retain(|v| v.name == NAMED_UPDATE_TITLE);
    for (mut event, id, at) in [
        (reopened, "wu-21-b", "2026-07-31T01:17:00Z"),
        (failure, "wu-20", "2026-07-31T01:18:00Z"),
    ] {
        event.context.evidence_ref.evidence_id = id.into();
        let time = event.context.source_timestamp.as_mut().unwrap();
        time.raw_text = at.into();
        time.normalized_utc = Some(at.into());
        bundle.events.push(event);
    }
    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(snapshot.update_chain.state, UpdateChainState::InstallFailed);
        assert_eq!(snapshot.update_chain.reboot_pending, Some(true));
        assert_eq!(
            cited_evidence(&snapshot, "intune/windows/updates/update/reboot-pending"),
            vec!["wu-21-b"]
        );
        bundle.events.reverse();
    }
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
        let snapshot = analyze_fixture(&bundle);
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

    let snapshot = analyze_fixture(&bundle);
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
fn conflicting_error_fields_on_one_download_failure_cannot_choose_a_code() {
    let scenario = "download-failure";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle.events.retain(|event| event.event_id == 31);
    assert_eq!(bundle.events.len(), 1);
    bundle.events[0].named_data.push(IntuneNamedValue {
        name: "ERRORCODE".into(),
        value: "0x80070005".into(),
    });
    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(
            snapshot.update_chain.state,
            UpdateChainState::DownloadFailed
        );
        let tx = &snapshot.update_chain.transactions[0];
        assert_eq!(tx.state, UpdateTransactionState::DownloadFailed);
        assert!(tx.error.is_none());
        let id = format!("{UPDATE_FINDING_PREFIX}/download-failed/{}", tx.key.label());
        assert_eq!(cited_evidence(&snapshot, &id), ["wu-31"]);
        let finding = snapshot
            .findings
            .iter()
            .find(|f| f.finding_id == id)
            .unwrap();
        for code in ["0x80D02002", "0x80070005"] {
            assert!(!finding.summary.contains(code));
            assert!(!finding
                .recommended_checks
                .iter()
                .any(|check| check.contains(code)));
        }
        bundle.events[0].named_data.reverse();
    }
}

fn add_positive_scan_tied_with_zero(bundle: &mut UpdateEvidenceBundle) {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_COUNT;
    let mut positive = bundle.events.last().unwrap().clone();
    assert_eq!(positive.event_id, 26);
    positive.context.evidence_ref.evidence_id = "tied-positive".into();
    positive
        .named_data
        .iter_mut()
        .find(|v| v.name == NAMED_UPDATE_COUNT)
        .unwrap()
        .value = "1".into();
    positive.named_data.push(IntuneNamedValue {
        name: "UPDATECOUNT".into(),
        value: "2".into(),
    });
    bundle.events.push(positive);
}

#[test]
fn a_later_wsus_zero_cannot_resolve_a_download_failure() {
    check_download_failure_after_wsus_zero(false);
}

#[test]
fn tied_scan_counts_cannot_resolve_a_download_failure() {
    check_download_failure_after_wsus_zero(true);
}

fn check_download_failure_after_wsus_zero(tied: bool) {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_ERROR_CODE, NAMED_UPDATE_GUID,
    };
    let read =
        |name: &str| build_bundle(name, &load_json(&scenario_root(name).join("manifest.json")));
    let base = read("download-failure");
    let failure = base.events.iter().find(|e| e.event_id == 31).unwrap();
    let mut zero = keyed_zero_with_scan_peer(2).events.remove(1);
    zero.context.evidence_ref.evidence_id = "later-wsus-zero".into();
    zero.named_data.retain(|v| v.name != NAMED_UPDATE_GUID);
    zero.named_data.push(
        failure
            .named_data
            .iter()
            .find(|v| v.name == NAMED_UPDATE_GUID)
            .unwrap()
            .clone(),
    );
    let mut retry = read("maintenance-deadline-deferral")
        .events
        .into_iter()
        .find(|e| e.event_id == 41)
        .unwrap();
    retry.named_data.clone_from(&failure.named_data);
    retry.named_data.retain(|v| v.name != NAMED_ERROR_CODE);
    let time = retry.context.source_timestamp.as_mut().unwrap();
    time.raw_text = "2026-07-31T02:10:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    for isolated in [false, true] {
        let mut bundle = base.clone();
        if isolated {
            bundle.events.retain(|e| e.event_id == 31);
        }
        bundle.events.push(zero.clone());
        if tied {
            add_positive_scan_tied_with_zero(&mut bundle);
        }
        let mut recovered = bundle.clone();
        recovered.events.push(retry.clone());
        for (mut input, resolved) in [(recovered, true), (bundle, false)] {
            for _ in 0..2 {
                let snapshot = analyze_fixture(&input);
                let chain = &snapshot.update_chain;
                let [tx] = chain.transactions.as_slice() else {
                    panic!("expected one update")
                };
                let id = format!("{UPDATE_FINDING_PREFIX}/download-failed/{}", tx.key.label());
                if resolved {
                    assert_eq!(tx.state, UpdateTransactionState::InProgress);
                    assert_eq!(chain.state, UpdateChainState::InProgress);
                    assert!(tx.error.is_none());
                    assert!(!snapshot.findings.iter().any(|f| f.finding_id == id));
                } else {
                    assert_eq!(
                        tx.state,
                        UpdateTransactionState::DownloadFailed,
                        "isolated={isolated}"
                    );
                    assert_eq!(chain.state, UpdateChainState::DownloadFailed);
                    assert_eq!(
                        tx.error.as_ref().and_then(|e| e.hex.as_deref()),
                        Some("0x80D02002")
                    );
                    assert!(cited_evidence(&snapshot, &id)
                        .iter()
                        .any(|id| id == "wu-31"));
                }
                assert!(tx.active_empty_detection.is_none());
                assert!(!snapshot
                    .findings
                    .iter()
                    .any(|f| f.finding_id.ends_with("/no-applicable-update")));
                input.events.reverse();
            }
        }
    }
}

#[test]
fn a_later_wsus_zero_cannot_resolve_a_windows_update_install_failure() {
    check_install_failure_after_wsus_zero(false);
}

#[test]
fn tied_scan_counts_cannot_resolve_an_install_failure() {
    check_install_failure_after_wsus_zero(true);
}

fn check_install_failure_after_wsus_zero(tied: bool) {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_SERVICE_GUID, NAMED_UPDATE_GUID,
    };
    let scenario = "install-failure-with-servicing-corroboration";
    let mut bundle = build_bundle(
        scenario,
        &load_json(&scenario_root(scenario).join("manifest.json")),
    );
    bundle
        .events
        .retain(|e| e.context.evidence_ref.evidence_id == "wu-20");
    let failure = &mut bundle.events[0];
    failure.event_version = Some(1);
    failure
        .named_data
        .retain(|v| !v.name.eq_ignore_ascii_case(NAMED_SERVICE_GUID));
    failure.named_data.push(IntuneNamedValue {
        name: NAMED_SERVICE_GUID.into(),
        value: "9482f4b4-e343-43b6-b170-9a65bc822c77".into(),
    });
    let mut zero = keyed_zero_with_scan_peer(2).events.remove(1);
    zero.named_data.retain(|v| v.name != NAMED_UPDATE_GUID);
    zero.named_data.push(
        failure
            .named_data
            .iter()
            .find(|v| v.name == NAMED_UPDATE_GUID)
            .unwrap()
            .clone(),
    );
    let original = analyze_fixture(&bundle);
    let error = original.update_chain.transactions[0]
        .error
        .as_ref()
        .unwrap();
    bundle.events.push(zero);
    if tied {
        add_positive_scan_tied_with_zero(&mut bundle);
    }
    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        let chain = &snapshot.update_chain;
        let [tx] = chain.transactions.as_slice() else {
            panic!("expected one update")
        };
        assert_eq!(tx.evidence.len(), if tied { 3 } else { 2 });
        assert_eq!(tx.state, UpdateTransactionState::InstallFailed);
        assert_eq!(chain.state, UpdateChainState::InstallFailed);
        assert_eq!(tx.error.as_ref(), Some(error));
        assert!(tx.active_empty_detection.is_none());
        let id = format!("{UPDATE_FINDING_PREFIX}/install-failed/{}", tx.key.label());
        assert!(cited_evidence(&snapshot, &id)
            .iter()
            .any(|id| id == "wu-20"));
        assert!(!snapshot
            .findings
            .iter()
            .any(|f| f.finding_id.ends_with("/no-applicable-update")
                || f.finding_id.contains("/installed/")));
        bundle.events.reverse();
    }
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

    let snapshot = analyze_fixture(&bundle);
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

#[test]
fn duplicate_update_counts_must_agree_before_reporting_no_applicable_update() {
    let scenario = "policy-applied-no-applicable-update";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let finding = format!("{UPDATE_FINDING_PREFIX}/no-applicable-update");
    for (second, empty) in [
        ("0", true),
        (" 00 ", true),
        ("1", false),
        (" ", false),
        ("invalid", false),
    ] {
        let mut bundle = build_bundle(scenario, &manifest);
        let index = bundle.events.iter().position(|e| e.event_id == 26).unwrap();
        bundle.events[index].named_data.push(IntuneNamedValue {
            name: "UPDATECOUNT".into(),
            value: second.into(),
        });
        for reversed in [false, true] {
            let snapshot = analyze_fixture(&bundle);
            assert_eq!(
                snapshot.update_chain.state == UpdateChainState::NoApplicableUpdate,
                empty,
                "second={second}, reversed={reversed}"
            );
            assert_eq!(
                snapshot.findings.iter().any(|f| f.finding_id == finding),
                empty
            );
            if empty {
                assert_eq!(cited_evidence(&snapshot, &finding), ["wu-26"]);
            } else {
                let readings = &snapshot.update_chain.unkeyed_observations;
                assert_eq!(readings.len(), 1);
                assert_eq!(readings[0].phase, UpdatePhase::Scan);
            }
            bundle.events[index].named_data.reverse();
        }
    }
}

fn failed_and_empty_scans() -> UpdateEvidenceBundle {
    let read =
        |name: &str| build_bundle(name, &load_json(&scenario_root(name).join("manifest.json")));
    let mut bundle = read("scan-failure");
    bundle.events.retain(|event| event.event_id == 25);
    assert_eq!(bundle.events.len(), 1);
    let empty = read("policy-applied-no-applicable-update")
        .events
        .into_iter()
        .find(|event| event.event_id == 26)
        .unwrap();
    bundle.events.push(empty);
    bundle
}

#[test]
fn only_supported_capped_scan_failures_can_withhold_an_earlier_empty_scan() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_ADAPTER_OUTCOME, NAMED_ADAPTER_PHASE, NAMED_SERVICE_GUID,
    };
    let empty = format!("{UPDATE_FINDING_PREFIX}/no-applicable-update");
    for (id, version, supported) in [
        (16, Some(1), false),
        (16, Some(0), true),
        (9999, Some(0), false),
        (9999, None, true),
    ] {
        let mut bundle = failed_and_empty_scans();
        let zero = bundle.events[1].context.source_timestamp.as_mut().unwrap();
        zero.raw_text = "2026-07-31T01:00:00Z".into();
        zero.normalized_utc = Some(zero.raw_text.clone());
        let failure = &mut bundle.events[0];
        failure.event_id = id;
        failure.event_version = version;
        failure.message = None;
        if id == 9999 {
            failure.named_data = [
                (NAMED_ADAPTER_PHASE, "scan"),
                (NAMED_ADAPTER_OUTCOME, "failed"),
            ]
            .into_iter()
            .map(|(name, value)| IntuneNamedValue {
                name: name.into(),
                value: value.into(),
            })
            .collect();
        } else {
            failure
                .named_data
                .retain(|v| !v.name.eq_ignore_ascii_case(NAMED_SERVICE_GUID));
        }
        failure.context.access_state = IntuneAccessState::Capped;
        failure.context.evidence_ref.evidence_id = format!("wu-{id}");
        let capped = failure.context.evidence_ref.clone();
        let time = failure.context.source_timestamp.as_mut().unwrap();
        time.raw_text = "2026-07-31T02:00:00Z".into();
        time.normalized_utc = Some(time.raw_text.clone());
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let chain = &snapshot.update_chain;
            assert!(snapshot.input_coverage.unusable_evidence.contains(&capped));
            assert!(!chain.evidence.contains(&capped));
            assert_eq!(chain.unkeyed_observations.len(), 1);
            assert!(!snapshot
                .findings
                .iter()
                .any(|f| f.finding_id.ends_with("/scan-failed")));
            if supported {
                assert_eq!(
                    chain.state,
                    UpdateChainState::InsufficientEvidence,
                    "id={id}, version={version:?}"
                );
                assert!(chain.active_unkeyed_scan.is_none());
                assert!(!snapshot.findings.iter().any(|f| f.finding_id == empty));
            } else {
                assert_eq!(chain.state, UpdateChainState::NoApplicableUpdate);
                assert_eq!(cited_evidence(&snapshot, &empty), ["wu-26"]);
            }
            bundle.events.reverse();
        }
    }
}

#[test]
fn a_capped_scan_failure_can_withhold_but_cannot_establish_a_scan_verdict() {
    let empty = format!("{UPDATE_FINDING_PREFIX}/no-applicable-update");
    for (hour, resolved) in [
        (Some(0), true),
        (Some(2), false),
        (Some(1), false),
        (None, false),
    ] {
        let mut bundle = failed_and_empty_scans();
        let zero = bundle.events[1].context.source_timestamp.as_mut().unwrap();
        zero.raw_text = "2026-07-31T01:00:00Z".into();
        zero.normalized_utc = Some(zero.raw_text.clone());
        let failure = &mut bundle.events[0].context;
        failure.access_state = IntuneAccessState::Capped;
        let capped = failure.evidence_ref.clone();
        if let Some(hour) = hour {
            let time = failure.source_timestamp.as_mut().unwrap();
            time.raw_text = format!("2026-07-31T{hour:02}:00:00Z");
            time.normalized_utc = Some(time.raw_text.clone());
        } else {
            failure.source_timestamp = None;
        }
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let chain = &snapshot.update_chain;
            assert!(snapshot.input_coverage.unusable_evidence.contains(&capped));
            assert!(!chain.evidence.contains(&capped));
            assert!(!snapshot
                .findings
                .iter()
                .any(|f| f.finding_id.ends_with("/scan-failed")));
            if resolved {
                assert_eq!(chain.state, UpdateChainState::NoApplicableUpdate);
                assert_eq!(cited_evidence(&snapshot, &empty), ["wu-26"]);
            } else {
                assert_eq!(
                    chain.state,
                    UpdateChainState::InsufficientEvidence,
                    "hour={hour:?}"
                );
                assert!(chain.active_unkeyed_scan.is_none());
                assert!(!snapshot.findings.iter().any(|f| f.finding_id == empty));
            }
            bundle.events.reverse();
        }
    }
}

#[test]
fn a_device_wide_empty_scan_must_survive_detections_across_update_keys() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_UPDATE_COUNT, NAMED_UPDATE_GUID,
    };
    use UpdateChainState::{InsufficientEvidence, NoApplicableUpdate, ScanFailed};

    let a = Some("{aaaaaaaa-0000-0000-0000-000000000001}");
    let b = Some("{bbbbbbbb-0000-0000-0000-000000000002}");
    let empty_id = format!("{UPDATE_FINDING_PREFIX}/no-applicable-update");
    let failure_id = format!("{UPDATE_FINDING_PREFIX}/scan-failed");
    for (zero_key, peer_key) in [(a, None), (None, b), (a, b)] {
        for (zero_hour, failed, expected) in [
            (3, false, NoApplicableUpdate),
            (1, false, InsufficientEvidence),
            (2, false, InsufficientEvidence),
            (1, true, ScanFailed),
        ] {
            let mut bundle = failed_and_empty_scans();
            if !failed {
                bundle.events[0] = bundle.events[1].clone();
                let positive = &mut bundle.events[0];
                positive.context.evidence_ref.evidence_id = "positive-count".into();
                positive
                    .named_data
                    .iter_mut()
                    .find(|field| field.name == NAMED_UPDATE_COUNT)
                    .unwrap()
                    .value = "1".into();
            }
            let scans = [(peer_key, 2), (zero_key, zero_hour)];
            for (event, (key, hour)) in bundle.events.iter_mut().zip(scans) {
                if let Some(guid) = key {
                    event.named_data.push(IntuneNamedValue {
                        name: NAMED_UPDATE_GUID.into(),
                        value: guid.into(),
                    });
                }
                let time = event.context.source_timestamp.as_mut().unwrap();
                time.raw_text = format!("2026-07-31T{hour:02}:00:00Z");
                time.normalized_utc = Some(time.raw_text.clone());
            }
            let peer = bundle.events[0].context.evidence_ref.clone();
            let zero = bundle.events[1].context.evidence_ref.clone();
            for _ in 0..2 {
                let snapshot = analyze_fixture(&bundle);
                let chain = &snapshot.update_chain;
                assert_eq!(
                    chain.state, expected,
                    "zero={zero_key:?} peer={peer_key:?} hour={zero_hour} failed={failed}"
                );
                assert_eq!(chain.evidence.len(), 2);
                let keyed = [zero_key, peer_key].into_iter().flatten().count();
                assert_eq!(chain.transactions.len(), keyed);
                assert_eq!(chain.unkeyed_observations.len(), 2 - keyed);
                for (key, evidence) in [(zero_key, &zero), (peer_key, &peer)] {
                    if let Some(guid) = key {
                        let tx = chain
                            .transactions
                            .iter()
                            .find(|tx| tx.key.update_id.as_deref() == Some(guid))
                            .unwrap();
                        assert_eq!(tx.evidence.as_slice(), std::slice::from_ref(evidence));
                        if key == zero_key {
                            assert_eq!(tx.state, UpdateTransactionState::NoApplicableUpdate);
                            assert_eq!(
                                tx.active_empty_detection.as_ref(),
                                (expected == NoApplicableUpdate).then_some(&zero)
                            );
                        }
                    } else {
                        assert_eq!(
                            &chain.unkeyed_observations[0].context.evidence_ref,
                            evidence
                        );
                    }
                }
                if expected == NoApplicableUpdate {
                    assert_eq!(cited_evidence(&snapshot, &empty_id), ["wu-26"]);
                } else {
                    assert!(!snapshot.findings.iter().any(|f| f.finding_id == empty_id));
                }
                if failed {
                    assert_eq!(cited_evidence(&snapshot, &failure_id), ["wu-25"]);
                }
                bundle.events.reverse();
            }
        }
    }
}

fn keyed_zero_with_scan_peer(zero_hour: u8) -> UpdateEvidenceBundle {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_SERVICE_GUID, NAMED_UPDATE_GUID,
    };

    let mut bundle = failed_and_empty_scans();
    for (event, hour) in bundle.events.iter_mut().zip([2, zero_hour]) {
        event.message = None;
        event.event_version = Some(1);
        event
            .named_data
            .retain(|v| !v.name.eq_ignore_ascii_case(NAMED_SERVICE_GUID));
        event.named_data.push(IntuneNamedValue {
            name: NAMED_SERVICE_GUID.into(),
            value: "{3DA21691-E39D-4da6-8A4B-B43877BCB1B7}".into(),
        });
        let time = event.context.source_timestamp.as_mut().unwrap();
        time.raw_text = format!("2026-07-31T{hour:02}:00:00Z");
        time.normalized_utc = Some(time.raw_text.clone());
    }
    bundle.events[1].named_data.push(IntuneNamedValue {
        name: NAMED_UPDATE_GUID.into(),
        value: "{aaaaaaaa-0000-0000-0000-000000000001}".into(),
    });
    bundle
}

#[test]
fn keyed_zero_resolves_only_an_earlier_device_scan_failure() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_GUID;
    use UpdateChainState::{InsufficientEvidence, NoApplicableUpdate, ScanFailed};

    let empty = format!("{UPDATE_FINDING_PREFIX}/no-applicable-update");
    let failed = format!("{UPDATE_FINDING_PREFIX}/scan-failed");
    for (hour, independent, expected) in [
        (3, false, NoApplicableUpdate),
        (2, false, InsufficientEvidence),
        (1, false, ScanFailed),
        (3, true, ScanFailed),
    ] {
        let mut bundle = keyed_zero_with_scan_peer(hour);
        if independent {
            let mut other = bundle.events[0].clone();
            other.context.evidence_ref.evidence_id = "other-key-failure".into();
            other.named_data.push(IntuneNamedValue {
                name: NAMED_UPDATE_GUID.into(),
                value: "{bbbbbbbb-0000-0000-0000-000000000002}".into(),
            });
            bundle.events.push(other);
        }
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let chain = &snapshot.update_chain;
            assert_eq!(
                chain.state, expected,
                "hour={hour} independent={independent}"
            );
            assert_eq!(chain.unkeyed_observations.len(), 1);
            assert_eq!(chain.evidence.len(), bundle.events.len());
            if independent {
                assert!(chain
                    .transactions
                    .iter()
                    .any(|tx| tx.state == UpdateTransactionState::ScanFailed));
                assert_eq!(cited_evidence(&snapshot, &failed), ["other-key-failure"]);
            } else if expected == ScanFailed {
                assert_eq!(cited_evidence(&snapshot, &failed), ["wu-25"]);
            } else {
                assert!(!snapshot.findings.iter().any(|f| f.finding_id == failed));
            }
            if expected == NoApplicableUpdate {
                assert_eq!(cited_evidence(&snapshot, &empty), ["wu-26"]);
            } else {
                assert!(!snapshot.findings.iter().any(|f| f.finding_id == empty));
            }
            bundle.events.reverse();
        }
    }
}

#[test]
fn a_positive_unkeyed_adapter_scan_vetoes_an_earlier_or_tied_keyed_zero() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        UpdateOutcome, NAMED_ADAPTER_OUTCOME, NAMED_ADAPTER_PHASE, NAMED_SERVICE_GUID,
        NAMED_UPDATE_COUNT,
    };
    use UpdateChainState::{InsufficientEvidence, NoApplicableUpdate};

    let empty = format!("{UPDATE_FINDING_PREFIX}/no-applicable-update");
    for (hour, expected) in [
        (1, InsufficientEvidence),
        (2, InsufficientEvidence),
        (3, NoApplicableUpdate),
    ] {
        let mut bundle = keyed_zero_with_scan_peer(hour);
        let adapter = &mut bundle.events[0];
        adapter.event_id = 9999;
        adapter.event_version = None;
        adapter.context.evidence_ref.evidence_id = "adapter-positive".into();
        adapter.named_data.retain(|v| v.name == NAMED_SERVICE_GUID);
        for (name, value) in [
            (NAMED_ADAPTER_PHASE, "scan"),
            (NAMED_ADAPTER_OUTCOME, "succeeded"),
            (NAMED_UPDATE_COUNT, "1"),
        ] {
            adapter.named_data.push(IntuneNamedValue {
                name: name.into(),
                value: value.into(),
            });
        }
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let chain = &snapshot.update_chain;
            let [peer] = chain.unkeyed_observations.as_slice() else {
                panic!("expected the adapter scan")
            };
            assert_eq!(
                (peer.phase, peer.outcome),
                (UpdatePhase::Scan, UpdateOutcome::Succeeded)
            );
            assert_eq!(chain.state, expected, "hour={hour}");
            let [tx] = chain.transactions.as_slice() else {
                panic!("expected one keyed zero")
            };
            assert_eq!(tx.state, UpdateTransactionState::NoApplicableUpdate);
            assert_eq!(
                tx.active_empty_detection.is_some(),
                expected == NoApplicableUpdate
            );
            assert!(!snapshot
                .findings
                .iter()
                .any(|f| f.finding_id.ends_with("/scan-failed")));
            if expected == NoApplicableUpdate {
                assert_eq!(cited_evidence(&snapshot, &empty), ["wu-26"]);
            } else {
                assert!(!snapshot.findings.iter().any(|f| f.finding_id == empty));
            }
            bundle.events.reverse();
        }
    }
}

fn same_update_scan_pair(zero_hour: u8) -> UpdateEvidenceBundle {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_GUID;
    let mut bundle = keyed_zero_with_scan_peer(zero_hour);
    let key = bundle.events[1]
        .named_data
        .iter()
        .find(|v| v.name == NAMED_UPDATE_GUID)
        .unwrap()
        .clone();
    bundle.events[0].named_data.push(key);
    bundle
}

#[test]
fn conflicting_articles_cannot_broaden_a_scan_failure_to_device_scope() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_KB_ARTICLE_IDS, NAMED_UPDATE_GUID, NAMED_UPDATE_REVISION,
    };
    for second in ["KB5000001", "KB5000002"] {
        let mut bundle = keyed_zero_with_scan_peer(3);
        let failure = &mut bundle.events[0];
        failure.context.access_state = IntuneAccessState::Capped;
        let capped = failure.context.evidence_ref.clone();
        for (name, value) in [
            (NAMED_UPDATE_GUID, "{bbbbbbbb-0000-0000-0000-000000000002}"),
            (NAMED_UPDATE_REVISION, "1"),
            (NAMED_KB_ARTICLE_IDS, "KB5000001"),
            (NAMED_KB_ARTICLE_IDS, second),
        ] {
            failure.named_data.push(IntuneNamedValue {
                name: name.into(),
                value: value.into(),
            });
        }
        for _ in 0..2 {
            let mut readable = bundle.clone();
            readable
                .events
                .iter_mut()
                .find(|e| e.event_id == 25)
                .unwrap()
                .context
                .access_state = IntuneAccessState::Available;
            let snapshot = analyze_fixture(&readable);
            let chain = &snapshot.update_chain;
            assert!(chain.evidence.contains(&capped));
            assert_eq!(chain.evidence.len(), 2);
            assert!(!snapshot.input_coverage.unusable_evidence.contains(&capped));
            assert!(
                matches!(
                    chain.state,
                    UpdateChainState::ScanFailed | UpdateChainState::InsufficientEvidence
                ),
                "second={second}, state={:?}",
                chain.state
            );
            assert!(chain
                .transactions
                .iter()
                .all(|tx| tx.active_empty_detection.is_none()));
            assert!(!snapshot
                .findings
                .iter()
                .any(|f| f.finding_id.ends_with("/no-applicable-update")));
            if second == "KB5000001" {
                assert_eq!(chain.state, UpdateChainState::ScanFailed);
            }
            if chain.state == UpdateChainState::ScanFailed {
                assert_eq!(
                    cited_evidence(&snapshot, &format!("{UPDATE_FINDING_PREFIX}/scan-failed")),
                    ["wu-25"]
                );
            }

            let snapshot = analyze_fixture(&bundle);
            let chain = &snapshot.update_chain;
            assert!(snapshot.input_coverage.unusable_evidence.contains(&capped));
            assert!(!chain.evidence.contains(&capped));
            assert_eq!(chain.transactions.len(), 1);
            assert_eq!(
                chain.state,
                UpdateChainState::InsufficientEvidence,
                "second={second}"
            );
            assert!(chain.transactions[0].active_empty_detection.is_none());
            assert!(!snapshot
                .findings
                .iter()
                .any(|f| f.finding_id.ends_with("/no-applicable-update")
                    || f.finding_id.ends_with("/scan-failed")));
            for event in &mut bundle.events {
                event.named_data.reverse();
            }
            bundle.events.reverse();
        }
    }
}

#[test]
fn tied_failures_on_one_scan_service_require_agreement_on_the_error() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_ERROR_CODE;
    let failed = format!("{UPDATE_FINDING_PREFIX}/scan-failed");
    for second in ["0x8024402C", "0x80070005"] {
        for (first_id, second_id) in [("a-25", "z-25"), ("z-25", "a-25")] {
            let mut bundle = same_update_scan_pair(3);
            bundle.events[1] = bundle.events[0].clone();
            for (event, (id, code)) in bundle
                .events
                .iter_mut()
                .zip([(first_id, "0x8024402C"), (second_id, second)])
            {
                event.context.evidence_ref.evidence_id = id.into();
                event
                    .named_data
                    .iter_mut()
                    .find(|v| v.name.eq_ignore_ascii_case(NAMED_ERROR_CODE))
                    .unwrap()
                    .value = code.into();
            }
            for _ in 0..2 {
                let snapshot = analyze_fixture(&bundle);
                let chain = &snapshot.update_chain;
                let [tx] = chain.transactions.as_slice() else {
                    panic!("expected one update")
                };
                assert_eq!(tx.evidence.len(), 2);
                assert_eq!(tx.state, UpdateTransactionState::ScanFailed);
                assert_eq!(chain.state, UpdateChainState::ScanFailed);
                assert!(!cited_evidence(&snapshot, &failed).is_empty());
                if second == "0x8024402C" {
                    assert_eq!(
                        tx.error.as_ref().and_then(|e| e.hex.as_deref()),
                        Some(second)
                    );
                } else {
                    assert!(tx.error.is_none(), "first={first_id} second={second_id}");
                }
                bundle.events.reverse();
            }
        }
    }
}

#[test]
fn a_capped_wsus_failure_cannot_be_cleared_by_a_windows_update_zero() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_SERVICE_GUID;
    let empty = format!("{UPDATE_FINDING_PREFIX}/no-applicable-update");
    for same in [true, false] {
        let mut bundle = same_update_scan_pair(3);
        bundle.events[0].context.access_state = IntuneAccessState::Capped;
        let capped = bundle.events[0].context.evidence_ref.clone();
        if !same {
            bundle.events[1]
                .named_data
                .iter_mut()
                .find(|v| v.name == NAMED_SERVICE_GUID)
                .unwrap()
                .value = "9482f4b4-e343-43b6-b170-9a65bc822c77".into();
        }
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let chain = &snapshot.update_chain;
            let [tx] = chain.transactions.as_slice() else {
                panic!("expected one readable update")
            };
            assert!(snapshot.input_coverage.unusable_evidence.contains(&capped));
            assert!(!chain.evidence.contains(&capped));
            assert_eq!(tx.evidence.len(), 1);
            assert!(!snapshot
                .findings
                .iter()
                .any(|f| f.finding_id.ends_with("/scan-failed")));
            if same {
                assert_eq!(chain.state, UpdateChainState::NoApplicableUpdate);
                assert_eq!(cited_evidence(&snapshot, &empty), ["wu-26"]);
            } else {
                assert_eq!(chain.state, UpdateChainState::InsufficientEvidence);
                assert_eq!(tx.state, UpdateTransactionState::InsufficientEvidence);
                assert!(tx.active_empty_detection.is_none());
                assert!(!snapshot.findings.iter().any(|f| f.finding_id == empty));
            }
            bundle.events.reverse();
        }
    }
}

#[test]
fn tied_scan_failures_cite_only_the_service_without_recovery() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_SERVICE_GUID, NAMED_UPDATE_COUNT,
    };
    let failed = format!("{UPDATE_FINDING_PREFIX}/scan-failed");
    for (active, resolved) in [("z-25", "a-25"), ("a-25", "z-25")] {
        let mut bundle = same_update_scan_pair(3);
        bundle.events[0].context.evidence_ref.evidence_id = resolved.into();
        bundle.events[1]
            .named_data
            .iter_mut()
            .find(|v| v.name == NAMED_UPDATE_COUNT)
            .unwrap()
            .value = "1".into();
        let mut windows = bundle.events[0].clone();
        windows.context.evidence_ref.evidence_id = active.into();
        windows
            .named_data
            .iter_mut()
            .find(|v| v.name == NAMED_SERVICE_GUID)
            .unwrap()
            .value = "9482f4b4-e343-43b6-b170-9a65bc822c77".into();
        bundle.events.push(windows);
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let chain = &snapshot.update_chain;
            let [tx] = chain.transactions.as_slice() else {
                panic!("expected one update")
            };
            assert_eq!(tx.evidence.len(), 3);
            assert_eq!(
                tx.state,
                UpdateTransactionState::ScanFailed,
                "active={active}"
            );
            assert_eq!(chain.state, UpdateChainState::ScanFailed);
            assert_eq!(cited_evidence(&snapshot, &failed), [active]);
            let mut replay: UpdateSnapshot =
                serde_json::from_value(serde_json::to_value(&snapshot).unwrap()).unwrap();
            replay.findings.clear();
            replay.findings = derive_findings(&replay);
            assert_eq!(cited_evidence(&replay, &failed), [active]);
            bundle.events.reverse();
        }
    }
}

#[test]
fn a_positive_scan_cannot_clear_another_services_failure_after_installation() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_SERVICE_GUID, NAMED_UPDATE_COUNT, NAMED_UPDATE_GUID,
    };
    for same in [true, false] {
        let mut bundle = same_update_scan_pair(3);
        let scan = &mut bundle.events[1];
        scan.named_data
            .iter_mut()
            .find(|v| v.name == NAMED_UPDATE_COUNT)
            .unwrap()
            .value = "1".into();
        if !same {
            scan.named_data
                .iter_mut()
                .find(|v| v.name == NAMED_SERVICE_GUID)
                .unwrap()
                .value = "9482f4b4-e343-43b6-b170-9a65bc822c77".into();
        }
        let mut install = single_install_event().events.remove(0);
        install.message = None;
        install.named_data.retain(|v| v.name == NAMED_UPDATE_GUID);
        let time = install.context.source_timestamp.as_mut().unwrap();
        time.raw_text = "2026-07-31T01:00:00Z".into();
        time.normalized_utc = Some(time.raw_text.clone());
        bundle.events.push(install);
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let chain = &snapshot.update_chain;
            let [tx] = chain.transactions.as_slice() else {
                panic!("expected one update")
            };
            assert_eq!(tx.evidence.len(), 3);
            let failed = format!("{UPDATE_FINDING_PREFIX}/scan-failed");
            if same {
                assert_eq!(tx.state, UpdateTransactionState::Installed);
                assert_eq!(chain.state, UpdateChainState::Installed);
                assert!(!snapshot.findings.iter().any(|f| f.finding_id == failed));
            } else {
                assert_eq!(tx.state, UpdateTransactionState::ScanFailed);
                assert_eq!(chain.state, UpdateChainState::ScanFailed);
                assert_eq!(cited_evidence(&snapshot, &failed), ["wu-25"]);
                assert!(!snapshot
                    .findings
                    .iter()
                    .any(|f| f.finding_id.contains("/installed/")));
            }
            bundle.events.reverse();
        }
    }
}

#[test]
fn an_unresolved_service_zero_cannot_erase_later_keyed_applicability() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_SERVICE_GUID, NAMED_UPDATE_GUID,
    };
    let mut bundle = same_update_scan_pair(3);
    bundle.events[1]
        .named_data
        .iter_mut()
        .find(|v| v.name == NAMED_SERVICE_GUID)
        .unwrap()
        .value = "9482f4b4-e343-43b6-b170-9a65bc822c77".into();
    let mut adapter = adapter_applicability_and_empty_detection().events.remove(0);
    let key = bundle.events[1]
        .named_data
        .iter()
        .find(|v| v.name == NAMED_UPDATE_GUID)
        .unwrap();
    adapter.named_data.push(key.clone());
    let time = adapter.context.source_timestamp.as_mut().unwrap();
    time.raw_text = "2026-07-31T04:00:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    bundle.events.push(adapter);
    let mut without_zero = bundle.clone();
    without_zero.events.remove(1);
    for mut input in [without_zero, bundle] {
        for _ in 0..2 {
            let snapshot = analyze_fixture(&input);
            let chain = &snapshot.update_chain;
            let [tx] = chain.transactions.as_slice() else {
                panic!("expected one update")
            };
            assert_eq!(tx.phases.len(), input.events.len());
            assert_eq!(
                tx.phases.last().unwrap().evidence.evidence_id,
                "adapter-applicability"
            );
            assert_eq!(tx.state, UpdateTransactionState::NoApplicableUpdate);
            assert!(tx.active_empty_detection.is_none());
            assert_eq!(chain.state, UpdateChainState::InsufficientEvidence);
            assert!(!snapshot
                .findings
                .iter()
                .any(|f| f.finding_id.ends_with("/no-applicable-update")));
            input.events.reverse();
        }
    }
}

#[test]
fn a_zero_on_another_service_cannot_clear_a_positive_detection() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_SERVICE_GUID, NAMED_UPDATE_COUNT, NAMED_UPDATE_GUID,
    };
    let windows = "9482f4b4-e343-43b6-b170-9a65bc822c77";
    let mut bundle = keyed_zero_with_scan_peer(3);
    bundle.events[1]
        .named_data
        .retain(|v| v.name != NAMED_UPDATE_GUID);
    let mut positive = bundle.events[1].clone();
    positive.context.source_timestamp = bundle.events[0].context.source_timestamp.clone();
    positive.context.evidence_ref.evidence_id = "windows-positive".into();
    positive
        .named_data
        .iter_mut()
        .find(|v| v.name == NAMED_SERVICE_GUID)
        .unwrap()
        .value = windows.into();
    positive
        .named_data
        .iter_mut()
        .find(|v| v.name == NAMED_UPDATE_COUNT)
        .unwrap()
        .value = "1".into();
    bundle.events[0] = positive;
    let mut same = bundle.clone();
    same.events[1]
        .named_data
        .iter_mut()
        .find(|v| v.name == NAMED_SERVICE_GUID)
        .unwrap()
        .value = windows.into();
    let empty = format!("{UPDATE_FINDING_PREFIX}/no-applicable-update");
    let microsoft = "7971f918-a847-4430-9279-4a52d1efe18d";
    let equivalent = "{9482F4B4-E343-43B6-B170-9A65BC822C77}";
    let mut cases = vec![(same.clone(), true), (bundle.clone(), false)];
    for (source, index, duplicate, resolved) in [
        (&same, 0, equivalent, true),
        (&same, 1, equivalent, true),
        (&same, 1, microsoft, false),
        (&same, 1, "malformed", false),
        (&bundle, 0, microsoft, false),
        (&bundle, 0, "malformed", false),
        (&same, 0, microsoft, false),
        (&same, 0, "malformed", false),
    ] {
        let mut input = source.clone();
        input.events[index].named_data.push(IntuneNamedValue {
            name: "SERVICEGUID".into(),
            value: duplicate.into(),
        });
        cases.push((input.clone(), resolved));
        input.events[index].named_data.reverse();
        cases.push((input, resolved));
    }
    for (mut input, resolved) in cases {
        for _ in 0..2 {
            let snapshot = analyze_fixture(&input);
            let chain = &snapshot.update_chain;
            assert_eq!(chain.unkeyed_observations.len(), 2);
            if resolved {
                assert_eq!(chain.state, UpdateChainState::NoApplicableUpdate);
                assert_eq!(cited_evidence(&snapshot, &empty), ["wu-26"]);
            } else {
                assert_eq!(chain.state, UpdateChainState::InsufficientEvidence);
                assert!(chain.active_unkeyed_scan.is_none());
                assert!(!snapshot.findings.iter().any(|f| f.finding_id == empty));
            }
            input.events.reverse();
        }
    }
}

#[test]
fn an_unrelated_later_zero_preserves_keyed_applicability_and_report_mismatch() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        ServiceReportedState, NAMED_SERVICE_GUID, NAMED_UPDATE_GUID,
    };
    let mut bundle = same_update_scan_pair(4);
    bundle.events[1]
        .named_data
        .iter_mut()
        .find(|v| v.name == NAMED_SERVICE_GUID)
        .unwrap()
        .value = "9482f4b4-e343-43b6-b170-9a65bc822c77".into();
    let key = bundle.events[1]
        .named_data
        .iter()
        .find(|v| v.name == NAMED_UPDATE_GUID)
        .unwrap()
        .clone();
    let mut adapter = adapter_applicability_and_empty_detection().events.remove(0);
    adapter.named_data.push(key.clone());
    let time = adapter.context.source_timestamp.as_mut().unwrap();
    time.raw_text = "2026-07-31T03:00:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    bundle.events.push(adapter);
    let scenario = "local-success-stale-service-report";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut report = build_bundle(scenario, &manifest).service_reports.remove(0);
    report.key = Default::default();
    report.key.update_id = Some(key.value);
    report.state = ServiceReportedState::Installed;
    report.context.evidence_ref.evidence_id = "service-installed".into();
    bundle.service_reports = vec![report];
    let mut control = bundle.clone();
    control.events.remove(1);
    for mut input in [control, bundle] {
        for _ in 0..2 {
            let snapshot = analyze_fixture(&input);
            let chain = &snapshot.update_chain;
            let [tx] = chain.transactions.as_slice() else {
                panic!("expected one update")
            };
            assert_eq!(tx.service_state, Some(ServiceReportedState::Installed));
            assert_eq!(tx.state, UpdateTransactionState::NoApplicableUpdate);
            assert!(tx.active_empty_detection.is_none());
            assert_eq!(chain.state, UpdateChainState::InsufficientEvidence);
            let id = format!(
                "{UPDATE_FINDING_PREFIX}/reporting-mismatch/{}",
                tx.key.label()
            );
            let citations = cited_evidence(&snapshot, &id);
            assert!(citations.iter().any(|id| id == "adapter-applicability"));
            assert!(citations.iter().any(|id| id == "service-installed"));
            assert!(!snapshot
                .findings
                .iter()
                .any(|f| f.finding_id.ends_with("/no-applicable-update")));
            input.events.reverse();
        }
    }
}

#[test]
fn duplicate_adapter_outcomes_cannot_authorize_a_stale_empty_scan() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_ADAPTER_OUTCOME, NAMED_ADAPTER_PHASE, NAMED_UPDATE_COUNT,
    };
    for second in ["SUCCEEDED", "unknown"] {
        let mut bundle = keyed_zero_with_scan_peer(1);
        let adapter = &mut bundle.events[0];
        adapter.event_id = 9999;
        adapter.event_version = None;
        adapter.context.evidence_ref.evidence_id = "adapter-positive".into();
        adapter.named_data = [
            (NAMED_ADAPTER_PHASE, "scan"),
            (NAMED_ADAPTER_OUTCOME, "succeeded"),
            ("CMTRACEUPDATEOUTCOME", second),
            (NAMED_UPDATE_COUNT, "1"),
        ]
        .into_iter()
        .map(|(name, value)| IntuneNamedValue {
            name: name.into(),
            value: value.into(),
        })
        .collect();
        for _ in 0..2 {
            for _ in 0..2 {
                let snapshot = analyze_fixture(&bundle);
                let chain = &snapshot.update_chain;
                assert_eq!(chain.evidence.len(), 2);
                assert_eq!(
                    chain.state,
                    UpdateChainState::InsufficientEvidence,
                    "second={second}"
                );
                assert!(chain.transactions[0].active_empty_detection.is_none());
                assert!(!snapshot
                    .findings
                    .iter()
                    .any(|f| f.finding_id.ends_with("/no-applicable-update")
                        || f.finding_id.ends_with("/scan-failed")));
                bundle.events.reverse();
            }
            bundle.events[0].named_data.reverse();
        }
    }
}

#[test]
fn positive_adapter_counts_resolve_keyed_applicability_by_time() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_ADAPTER_OUTCOME, NAMED_ADAPTER_PHASE, NAMED_UPDATE_COUNT, NAMED_UPDATE_GUID,
    };
    let empty = format!("{UPDATE_FINDING_PREFIX}/no-applicable-update");
    for (hour, second, active) in [
        (3, "01", true),
        (2, "2", false),
        (2, "01", false),
        (1, "01", false),
    ] {
        let mut bundle = same_update_scan_pair(hour);
        let adapter = &mut bundle.events[0];
        adapter.event_id = 9999;
        adapter.event_version = None;
        adapter.context.evidence_ref.evidence_id = "adapter-positive".into();
        adapter.named_data.retain(|v| v.name == NAMED_UPDATE_GUID);
        for (name, value) in [
            (NAMED_ADAPTER_PHASE, "scan"),
            (NAMED_ADAPTER_OUTCOME, "succeeded"),
            (NAMED_UPDATE_COUNT, "1"),
            ("UPDATECOUNT", second),
        ] {
            adapter.named_data.push(IntuneNamedValue {
                name: name.into(),
                value: value.into(),
            });
        }
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let chain = &snapshot.update_chain;
            let [tx] = chain.transactions.as_slice() else {
                panic!("expected one update")
            };
            assert_eq!(tx.evidence.len(), 2);
            assert_eq!(tx.active_empty_detection.is_some(), active);
            if active {
                assert_eq!(tx.state, UpdateTransactionState::NoApplicableUpdate);
                assert_eq!(chain.state, UpdateChainState::NoApplicableUpdate);
                assert_eq!(cited_evidence(&snapshot, &empty), ["wu-26"]);
            } else {
                assert_eq!(
                    tx.state,
                    UpdateTransactionState::InsufficientEvidence,
                    "hour={hour}"
                );
                assert_eq!(tx.confidence, IntuneFindingConfidence::Low);
                assert_eq!(chain.state, UpdateChainState::InsufficientEvidence);
                assert!(!snapshot.findings.iter().any(|f| f.finding_id == empty));
            }
            for event in &mut bundle.events {
                event.named_data.reverse();
            }
            bundle.events.reverse();
        }
    }
}

#[test]
fn keyed_applicability_cannot_revive_a_superseded_empty_detection() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_UPDATE_COUNT, NAMED_UPDATE_GUID,
    };
    let mut bundle = adapter_applicability_and_empty_detection();
    for event in &mut bundle.events {
        event.named_data.push(IntuneNamedValue {
            name: NAMED_UPDATE_GUID.into(),
            value: "{aaaaaaaa-0000-0000-0000-000000000001}".into(),
        });
    }
    let mut positive = bundle.events[1].clone();
    positive.context.evidence_ref.evidence_id = "positive-count".into();
    positive
        .named_data
        .iter_mut()
        .find(|field| field.name == NAMED_UPDATE_COUNT)
        .unwrap()
        .value = "1".into();
    bundle.events.push(positive);
    let finding = format!("{UPDATE_FINDING_PREFIX}/no-applicable-update");
    for (zero_hour, active) in [(3, true), (1, false), (2, false)] {
        for (event, hour) in bundle.events.iter_mut().zip([4, zero_hour, 2]) {
            let time = event.context.source_timestamp.as_mut().unwrap();
            time.raw_text = format!("2026-07-31T{hour:02}:00:00Z");
            time.normalized_utc = Some(time.raw_text.clone());
        }
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let [tx] = snapshot.update_chain.transactions.as_slice() else {
                panic!("expected one keyed transaction");
            };
            assert_eq!(tx.phases.len(), 3);
            assert_eq!(tx.state, UpdateTransactionState::NoApplicableUpdate);
            let wire = serde_json::to_value(tx).unwrap();
            let expected = active.then(|| {
                let source = &bundle.events[1].context.evidence_ref;
                let reference = serde_json::to_value(source).unwrap();
                assert_eq!(reference["evidenceId"], "wu-26");
                reference
            });
            assert_eq!(wire.get("activeEmptyDetection"), expected.as_ref());
            if active {
                assert_eq!(
                    snapshot.update_chain.state,
                    UpdateChainState::NoApplicableUpdate
                );
                assert_eq!(cited_evidence(&snapshot, &finding), ["wu-26"]);
            } else {
                assert_eq!(
                    snapshot.update_chain.state,
                    UpdateChainState::InsufficientEvidence,
                    "zero_hour={zero_hour}"
                );
                assert!(!snapshot.findings.iter().any(|f| f.finding_id == finding));
            }
            bundle.events.reverse();
        }
    }
}

#[test]
fn keyed_applicability_cannot_revive_an_empty_detection_after_scan_failure() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_GUID;
    let mut bundle = adapter_applicability_and_empty_detection();
    bundle
        .events
        .push(failed_and_empty_scans().events.remove(0));
    for event in &mut bundle.events {
        event.named_data.push(IntuneNamedValue {
            name: NAMED_UPDATE_GUID.into(),
            value: "{aaaaaaaa-0000-0000-0000-000000000001}".into(),
        });
    }
    let finding = format!("{UPDATE_FINDING_PREFIX}/no-applicable-update");
    for (zero_hour, active) in [(3, true), (2, false), (1, false)] {
        for (event, hour) in bundle.events.iter_mut().zip([4, zero_hour, 2]) {
            let time = event.context.source_timestamp.as_mut().unwrap();
            time.raw_text = format!("2026-07-31T{hour:02}:00:00Z");
            time.normalized_utc = Some(time.raw_text.clone());
        }
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let [tx] = snapshot.update_chain.transactions.as_slice() else {
                panic!("expected one keyed transaction");
            };
            assert_eq!(tx.phases.len(), 3);
            assert_eq!(
                snapshot.update_chain.state == UpdateChainState::NoApplicableUpdate,
                active,
                "zero_hour={zero_hour}"
            );
            assert_eq!(
                tx.active_empty_detection.as_ref(),
                active.then_some(&bundle.events[1].context.evidence_ref)
            );
            if active {
                assert_eq!(cited_evidence(&snapshot, &finding), ["wu-26"]);
            } else {
                assert!(!snapshot.findings.iter().any(|f| f.finding_id == finding));
            }
            bundle.events.reverse();
        }
    }
}

fn adapter_applicability_and_empty_detection() -> UpdateEvidenceBundle {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_ADAPTER_OUTCOME, NAMED_ADAPTER_PHASE,
    };
    let mut bundle = failed_and_empty_scans();
    let adapter = &mut bundle.events[0];
    adapter.event_id = 9999;
    adapter.event_version = None;
    adapter.context.evidence_ref.evidence_id = "adapter-applicability".into();
    adapter.message = None;
    adapter.named_data = [
        (NAMED_ADAPTER_PHASE, "applicability"),
        (NAMED_ADAPTER_OUTCOME, "notApplicable"),
    ]
    .into_iter()
    .map(|(name, value)| IntuneNamedValue {
        name: name.into(),
        value: value.into(),
    })
    .collect();
    bundle
}

#[test]
fn empty_detection_cites_only_the_scan_beside_keyed_adapter_applicability() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_GUID;
    let mut bundle = adapter_applicability_and_empty_detection();
    bundle.events[0].named_data.push(IntuneNamedValue {
        name: NAMED_UPDATE_GUID.into(),
        value: "{aaaaaaaa-0000-0000-0000-000000000001}".into(),
    });
    let snapshot = analyze_fixture(&bundle);
    assert_eq!(
        snapshot.update_chain.state,
        UpdateChainState::NoApplicableUpdate
    );
    let tx = &snapshot.update_chain.transactions[0];
    assert_eq!(tx.state, UpdateTransactionState::NoApplicableUpdate);
    assert_eq!(tx.phases[0].evidence.evidence_id, "adapter-applicability");
    assert_eq!(
        cited_evidence(
            &snapshot,
            &format!("{UPDATE_FINDING_PREFIX}/no-applicable-update")
        ),
        ["wu-26"]
    );
    let wire = serde_json::to_value(&snapshot).unwrap();
    assert_eq!(
        wire["updateChain"]["transactions"][0]["phases"][0]["eventId"],
        9999
    );
}

#[test]
fn unkeyed_adapter_applicability_without_a_count_cannot_establish_an_empty_scan() {
    let mut bundle = adapter_applicability_and_empty_detection();
    bundle.events.retain(|event| event.event_id == 9999);
    let snapshot = analyze_fixture(&bundle);
    let chain = &snapshot.update_chain;
    assert_eq!(chain.unkeyed_observations.len(), 1);
    assert_eq!(
        chain.unkeyed_observations[0].phase,
        UpdatePhase::Applicability
    );
    assert_eq!(chain.state, UpdateChainState::InsufficientEvidence);
    assert!(!snapshot
        .findings
        .iter()
        .any(|f| f.finding_id.ends_with("/no-applicable-update")));
}

#[test]
fn unplaced_device_scans_are_retained_without_deciding_the_chain() {
    use cmtraceopen_parser::intune::device::windows::updates::UpdateOutcome;

    for (event_id, outcome, state, suffix) in [
        (
            25,
            UpdateOutcome::Failed,
            UpdateChainState::ScanFailed,
            "scan-failed",
        ),
        (
            26,
            UpdateOutcome::NotApplicable,
            UpdateChainState::NoApplicableUpdate,
            "no-applicable-update",
        ),
    ] {
        let mut bundle = failed_and_empty_scans();
        bundle.events.retain(|event| event.event_id == event_id);
        let mut timed = bundle.events[0].clone();
        timed.context.evidence_ref.evidence_id = "timed-scan".into();
        bundle.events[0].context.source_timestamp = None;
        let finding_id = format!("{UPDATE_FINDING_PREFIX}/{suffix}");

        let snapshot = analyze_fixture(&bundle);
        let readings = &snapshot.update_chain.unkeyed_observations;
        assert_eq!(readings.len(), 1, "event {event_id}");
        assert_eq!(readings[0].outcome, outcome, "event {event_id}");
        assert_eq!(
            snapshot.update_chain.state,
            UpdateChainState::InsufficientEvidence,
            "event {event_id} without a source timestamp"
        );
        assert!(!snapshot.findings.iter().any(|f| f.finding_id == finding_id));

        bundle.events.push(timed);
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(snapshot.update_chain.unkeyed_observations.len(), 2);
        assert_eq!(snapshot.update_chain.state, state, "event {event_id}");
        assert_eq!(cited_evidence(&snapshot, &finding_id), ["timed-scan"]);
    }
}

#[test]
fn an_unplaced_keyed_scan_is_not_cited_for_a_device_wide_scan_failure() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_GUID;

    let mut bundle = failed_and_empty_scans();
    bundle.events.retain(|event| event.event_id == 25);
    let mut unplaced = bundle.events[0].clone();
    let timed_id = unplaced.context.evidence_ref.evidence_id.clone();
    unplaced.context.evidence_ref.evidence_id = "unplaced-keyed-scan".into();
    unplaced.context.source_timestamp = None;
    unplaced.named_data = vec![IntuneNamedValue {
        name: NAMED_UPDATE_GUID.into(),
        value: "{aaaaaaaa-0000-0000-0000-000000000001}".into(),
    }];
    bundle.events.push(unplaced);

    let snapshot = analyze_fixture(&bundle);
    assert_eq!(snapshot.update_chain.state, UpdateChainState::ScanFailed);
    assert_eq!(snapshot.update_chain.transactions.len(), 1);
    let transaction = &snapshot.update_chain.transactions[0];
    assert_eq!(
        transaction.state,
        UpdateTransactionState::InsufficientEvidence
    );
    assert_eq!(
        transaction.phases[0].evidence.evidence_id,
        "unplaced-keyed-scan"
    );
    assert_eq!(
        cited_evidence(&snapshot, &format!("{UPDATE_FINDING_PREFIX}/scan-failed")),
        [timed_id]
    );
}

#[test]
fn a_resolved_scan_is_not_the_cause_of_another_updates_scan_failure() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_GUID;

    let mut bundle = failed_and_empty_scans();
    let mut a_scan = bundle.events.remove(0);
    a_scan.context.evidence_ref.evidence_id = "a-timed-scan".into();
    a_scan.message = None;
    a_scan.named_data = vec![IntuneNamedValue {
        name: NAMED_UPDATE_GUID.into(),
        value: "{aaaaaaaa-0000-0000-0000-000000000001}".into(),
    }];
    let mut a_unplaced = a_scan.clone();
    a_unplaced.context.evidence_ref.evidence_id = "a-unplaced-scan".into();
    a_unplaced.context.source_timestamp = None;

    let mut b_scan = a_scan.clone();
    b_scan.context.evidence_ref.evidence_id = "b-resolved-scan".into();
    b_scan.named_data[0].value = "{bbbbbbbb-0000-0000-0000-000000000001}".into();
    let mut b_install = single_install_event().events.into_iter().next().unwrap();
    b_install.context.evidence_ref.evidence_id = "b-install".into();
    b_install.named_data.clone_from(&b_scan.named_data);
    b_install.message = None;
    let time = b_install.context.source_timestamp.as_mut().unwrap();
    time.raw_text = "2026-07-31T02:00:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    bundle.events = vec![a_scan, a_unplaced, b_scan, b_install];

    let snapshot = analyze_fixture(&bundle);
    let transactions = &snapshot.update_chain.transactions;
    let a = transactions
        .iter()
        .find(|tx| tx.evidence.iter().any(|e| e.evidence_id == "a-timed-scan"))
        .expect("transaction A retains its dated scan");
    assert!(!a.readings_are_placed);
    assert!(a
        .evidence
        .iter()
        .any(|e| e.evidence_id == "a-unplaced-scan"));
    let b = transactions
        .iter()
        .find(|tx| tx.evidence.iter().any(|e| e.evidence_id == "b-install"))
        .expect("transaction B retains its install");
    assert_eq!(b.state, UpdateTransactionState::Installed);
    assert!(b
        .evidence
        .iter()
        .any(|e| e.evidence_id == "b-resolved-scan"));

    let finding_id = format!("{UPDATE_FINDING_PREFIX}/scan-failed");
    let finding = snapshot
        .findings
        .iter()
        .find(|f| f.finding_id == finding_id)
        .expect("the dated failure still supports a scan-failed finding");
    assert_eq!(cited_evidence(&snapshot, &finding_id), ["a-timed-scan"]);
    assert_ne!(finding.confidence, IntuneFindingConfidence::High);
}

#[test]
fn a_resolved_unkeyed_scan_is_not_cited_for_a_keyed_scan_failure() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_GUID;

    let mut bundle = failed_and_empty_scans();
    bundle.events[0].named_data.clear();
    bundle.events[1].named_data = vec![IntuneNamedValue {
        name: "updateCount".into(),
        value: "1".into(),
    }];
    let mut keyed_failure = bundle.events[0].clone();
    keyed_failure.named_data.push(IntuneNamedValue {
        name: NAMED_UPDATE_GUID.into(),
        value: "{aaaaaaaa-0000-0000-0000-000000000001}".into(),
    });
    bundle.events.push(keyed_failure);

    let timeline = [
        ("resolved-unkeyed-failure", "2026-07-31T01:00:00Z"),
        ("clean-unkeyed-detection", "2026-07-31T02:00:00Z"),
        ("keyed-scan-failure", "2026-07-31T03:00:00Z"),
    ];
    for (event, (id, at)) in bundle.events.iter_mut().zip(timeline) {
        event.message = None;
        event.context.evidence_ref.evidence_id = id.into();
        let time = event.context.source_timestamp.as_mut().unwrap();
        time.raw_text = at.into();
        time.normalized_utc = Some(at.into());
    }

    let snapshot = analyze_fixture(&bundle);
    assert_eq!(snapshot.update_chain.state, UpdateChainState::ScanFailed);
    assert_eq!(
        cited_evidence(&snapshot, &format!("{UPDATE_FINDING_PREFIX}/scan-failed")),
        ["keyed-scan-failure"]
    );
}

#[test]
fn ambiguous_package_message_cannot_turn_a_failed_scan_into_an_install() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_REVISION;

    let mut bundle = single_install_event();
    let mut scan = failed_and_empty_scans().events.remove(0);
    scan.named_data.clone_from(&bundle.events[0].named_data);
    scan.message = None;
    let scan_id = scan.context.evidence_ref.evidence_id.clone();
    bundle.events[0]
        .named_data
        .retain(|field| field.name == NAMED_UPDATE_REVISION);
    assert_eq!(bundle.events[0].named_data.len(), 1);
    bundle.events.insert(0, scan);
    for (event, at) in bundle
        .events
        .iter_mut()
        .zip(["2026-07-31T01:00:00Z", "2026-07-31T02:00:00Z"])
    {
        event.activity_id = None;
        let time = event.context.source_timestamp.as_mut().unwrap();
        time.raw_text = at.into();
        time.normalized_utc = Some(at.into());
    }

    for package in ["KB5000002", "Package_for_KB5000002"] {
        bundle.events[1].message = Some(format!("Installed {package} (supersedes KB5000001)"));
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(
            snapshot.update_chain.state,
            UpdateChainState::ScanFailed,
            "{package}"
        );
        assert_eq!(
            cited_evidence(&snapshot, &format!("{UPDATE_FINDING_PREFIX}/scan-failed")),
            [scan_id.as_str()]
        );
        let [install] = snapshot.update_chain.unkeyed_observations.as_slice() else {
            panic!("expected one unkeyed install for {package}");
        };
        assert_eq!(install.phase, UpdatePhase::Install);
        assert_eq!(install.event_id, Some(19));
        assert!(!install.key.is_identified());
        assert_eq!(
            install.context.evidence_ref,
            bundle.events[1].context.evidence_ref
        );
        assert!(!snapshot
            .findings
            .iter()
            .any(|finding| finding.finding_id.contains("/installed/")));
    }
}

#[test]
fn a_keyed_scan_failure_cites_only_the_active_failure() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_GUID;

    let mut bundle = failed_and_empty_scans();
    let mut scan = bundle.events.remove(0);
    scan.named_data = vec![IntuneNamedValue {
        name: NAMED_UPDATE_GUID.into(),
        value: "{aaaaaaaa-0000-0000-0000-000000000001}".into(),
    }];
    let mut install = single_install_event().events.into_iter().next().unwrap();
    install.named_data.clone_from(&scan.named_data);
    bundle.events = vec![scan.clone(), install, scan];

    let timeline = [
        ("resolved-scan-failure", "2026-07-31T01:00:00Z"),
        ("successful-install", "2026-07-31T02:00:00Z"),
        ("active-scan-failure", "2026-07-31T03:00:00Z"),
    ];
    for (event, (id, at)) in bundle.events.iter_mut().zip(timeline) {
        event.message = None;
        event.context.evidence_ref.evidence_id = id.into();
        let time = event.context.source_timestamp.as_mut().unwrap();
        time.raw_text = at.into();
        time.normalized_utc = Some(at.into());
    }

    let snapshot = analyze_fixture(&bundle);
    let [transaction] = snapshot.update_chain.transactions.as_slice() else {
        panic!("the readings must resolve to one keyed transaction");
    };
    assert_eq!(transaction.state, UpdateTransactionState::ScanFailed);
    assert_eq!(
        cited_evidence(&snapshot, &format!("{UPDATE_FINDING_PREFIX}/scan-failed")),
        ["active-scan-failure"]
    );
    assert!(transaction.readings_are_placed);
    assert!(transaction.order_contradiction);
    assert_eq!(transaction.confidence, IntuneFindingConfidence::Low);
    let finding = snapshot
        .findings
        .iter()
        .find(|f| f.finding_id == "intune/windows/updates/update/scan-failed")
        .expect("the active scan failure is reported");
    assert_eq!(finding.confidence, transaction.confidence);
}

#[test]
fn keyed_scan_success_cannot_decide_an_install_or_hide_a_tie() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_GUID;

    for (install, later) in [(false, false), (false, true), (true, true)] {
        let mut bundle = failed_and_empty_scans();
        if install {
            bundle.events[0] = single_install_event().events.into_iter().next().unwrap();
            bundle.events[0].named_data.clear();
            bundle.events[0].message = None;
        }
        bundle.events[1]
            .named_data
            .iter_mut()
            .find(|v| v.name == "updateCount")
            .unwrap()
            .value = "1".into();
        for (index, event) in bundle.events.iter_mut().enumerate() {
            event.named_data.push(IntuneNamedValue {
                name: NAMED_UPDATE_GUID.into(),
                value: "{aaaaaaaa-0000-0000-0000-000000000001}".into(),
            });
            let time = event.context.source_timestamp.as_mut().unwrap();
            time.raw_text = if later && index == 1 {
                "2026-07-31T02:00:00Z"
            } else {
                "2026-07-31T01:00:00Z"
            }
            .into();
            time.normalized_utc = Some(time.raw_text.clone());
        }
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let [tx] = snapshot.update_chain.transactions.as_slice() else {
                panic!("expected one keyed transaction");
            };
            assert_eq!(tx.evidence.len(), 2);
            if install {
                assert_eq!(tx.state, UpdateTransactionState::Installed);
                assert_eq!(snapshot.update_chain.state, UpdateChainState::Installed);
            } else {
                assert_eq!(
                    tx.state,
                    UpdateTransactionState::InsufficientEvidence,
                    "later={later}"
                );
                assert_eq!(tx.confidence, IntuneFindingConfidence::Low);
                assert!(tx.error.is_none());
                assert_eq!(
                    snapshot.update_chain.state,
                    UpdateChainState::InsufficientEvidence
                );
            }
            assert!(!snapshot
                .findings
                .iter()
                .any(|f| f.finding_id.ends_with("/scan-failed")));
            bundle.events.reverse();
        }
    }
}

#[test]
fn uniformly_positive_counts_supersede_an_earlier_keyed_zero() {
    let mut bundle = keyed_zero_with_scan_peer(1);
    bundle.events.remove(0);
    let finding = format!("{UPDATE_FINDING_PREFIX}/no-applicable-update");
    assert_eq!(
        cited_evidence(&analyze_fixture(&bundle), &finding),
        ["wu-26"]
    );
    for (second, positive) in [("01", true), ("invalid", false), (" ", false), ("2", true)] {
        let mut later = bundle.events[0].clone();
        later.context.evidence_ref.evidence_id = "later-count".into();
        let time = later.context.source_timestamp.as_mut().unwrap();
        time.raw_text = "2026-07-31T02:00:00Z".into();
        time.normalized_utc = Some(time.raw_text.clone());
        later
            .named_data
            .iter_mut()
            .find(|v| v.name == "updateCount")
            .unwrap()
            .value = "1".into();
        later.named_data.push(IntuneNamedValue {
            name: "UPDATECOUNT".into(),
            value: second.into(),
        });
        bundle.events.push(later);
        for reversed in [false, true] {
            let snapshot = analyze_fixture(&bundle);
            let [tx] = snapshot.update_chain.transactions.as_slice() else {
                panic!("expected one keyed transaction");
            };
            assert_eq!(tx.evidence.len(), 2);
            assert_eq!(tx.phases[1].phase, UpdatePhase::Scan);
            let expected = if positive {
                UpdateTransactionState::InsufficientEvidence
            } else {
                UpdateTransactionState::NoApplicableUpdate
            };
            assert_eq!(tx.state, expected, "second={second:?}, reversed={reversed}");
            assert_eq!(tx.active_empty_detection.is_some(), !positive);
            if positive {
                assert_eq!(
                    snapshot.update_chain.state,
                    UpdateChainState::InsufficientEvidence
                );
                assert!(!snapshot.findings.iter().any(|f| f.finding_id == finding));
            } else {
                assert_eq!(cited_evidence(&snapshot, &finding), ["wu-26"]);
            }
            bundle.events[1].named_data.reverse();
        }
        bundle.events.pop();
    }
}

#[test]
fn later_positive_keyed_scan_cannot_revive_a_tied_empty_detection() {
    let mut bundle = failed_and_empty_scans();
    for event in &mut bundle.events {
        event.named_data.push(IntuneNamedValue {
            name: "updateGuid".into(),
            value: "{aaaaaaaa-0000-0000-0000-000000000001}".into(),
        });
    }
    let mut later = bundle.events[1].clone();
    later.context.evidence_ref.evidence_id = "later-positive".into();
    let time = later.context.source_timestamp.as_mut().unwrap();
    time.raw_text = "2026-07-31T02:00:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    later
        .named_data
        .iter_mut()
        .find(|v| v.name == "updateCount")
        .unwrap()
        .value = "1".into();
    bundle.events.push(later);
    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        let tx = &snapshot.update_chain.transactions[0];
        assert_eq!(tx.evidence.len(), 3);
        assert_eq!(tx.state, UpdateTransactionState::InsufficientEvidence);
        assert_eq!(
            snapshot.update_chain.state,
            UpdateChainState::InsufficientEvidence
        );
        bundle.events.reverse();
    }
}

#[test]
fn a_shared_update_guid_does_not_establish_scan_service_recovery() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_SERVICE_GUID, NAMED_UPDATE_GUID,
    };
    use UpdateChainState::{InsufficientEvidence, NoApplicableUpdate, ScanFailed};

    let empty = format!("{UPDATE_FINDING_PREFIX}/no-applicable-update");
    let failed = format!("{UPDATE_FINDING_PREFIX}/scan-failed");
    use cmtraceopen_parser::intune::device::windows::updates::{
        ServiceReportedState, NAMED_UPDATE_COUNT,
    };
    let scenario = "local-success-stale-service-report";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut report = build_bundle(scenario, &manifest).service_reports.remove(0);
    report.key = Default::default();
    report.state = ServiceReportedState::Installed;
    report.context.evidence_ref.evidence_id = "service-installed".into();
    for (changed, disputed) in [
        (None, false),
        (Some(1usize), false),
        (Some(1), true),
        (Some(0), true),
    ] {
        for (count, undated) in [
            (None, false),
            (Some("1"), false),
            (Some("1"), true),
            (None, true),
            (Some("0"), true),
        ] {
            if count == Some("0") && changed.is_some() {
                continue;
            }
            let mut bundle = same_update_scan_pair(3);
            report.key.update_id = Some(
                bundle.events[1]
                    .named_data
                    .iter()
                    .find(|v| v.name == NAMED_UPDATE_GUID)
                    .unwrap()
                    .value
                    .clone(),
            );
            bundle.service_reports = vec![report.clone()];
            if let Some(count) = count {
                let mut peer = bundle.events[1].clone();
                peer.context.source_timestamp = bundle.events[0].context.source_timestamp.clone();
                peer.context.evidence_ref.evidence_id = "peer-detection".into();
                peer.named_data
                    .iter_mut()
                    .find(|v| v.name == NAMED_UPDATE_COUNT)
                    .unwrap()
                    .value = count.into();
                bundle.events[0] = peer;
            }
            if undated {
                bundle.events[0].context.source_timestamp = None;
            }
            if let Some(index) = changed {
                let fields = &mut bundle.events[index].named_data;
                if !disputed {
                    fields.retain(|v| !v.name.eq_ignore_ascii_case(NAMED_SERVICE_GUID));
                }
                fields.push(IntuneNamedValue {
                    name: NAMED_SERVICE_GUID.into(),
                    value: "9482f4b4-e343-43b6-b170-9a65bc822c77".into(),
                });
            }
            for _ in 0..2 {
                let snapshot = analyze_fixture(&bundle);
                let chain = &snapshot.update_chain;
                let [tx] = chain.transactions.as_slice() else {
                    panic!("expected one keyed transaction")
                };
                assert_eq!(tx.evidence.len(), 2);
                assert!(chain.unkeyed_observations.is_empty());
                assert_eq!(tx.service_state, Some(ServiceReportedState::Installed));
                let mismatch = format!(
                    "{UPDATE_FINDING_PREFIX}/reporting-mismatch/{}",
                    tx.key.label()
                );
                if changed.is_none() && (!undated || count == Some("0")) {
                    assert_eq!(chain.state, NoApplicableUpdate);
                    assert_eq!(cited_evidence(&snapshot, &empty), ["wu-26"]);
                    assert!(cited_evidence(&snapshot, &mismatch)
                        .iter()
                        .any(|id| id == "service-installed"));
                } else {
                    if undated || count.is_some() {
                        assert_eq!(tx.state, UpdateTransactionState::InsufficientEvidence, "count={count:?} undated={undated} changed={changed:?} disputed={disputed}");
                        assert_eq!(chain.state, InsufficientEvidence);
                        assert!(!snapshot.findings.iter().any(|f| f.finding_id == mismatch));
                    }
                    assert!(
                        matches!(chain.state, ScanFailed | InsufficientEvidence),
                        "changed={changed:?} disputed={disputed} state={:?}",
                        chain.state
                    );
                    assert!(tx.active_empty_detection.is_none());
                    assert!(
                        tx.state != UpdateTransactionState::NoApplicableUpdate
                            || tx.confidence != IntuneFindingConfidence::High
                    );
                    assert!(!snapshot.findings.iter().any(|f| f.finding_id == empty));
                }
                if chain.state == ScanFailed {
                    assert_eq!(cited_evidence(&snapshot, &failed), ["wu-25"]);
                } else {
                    assert!(!snapshot.findings.iter().any(|f| f.finding_id == failed));
                }
                for event in &mut bundle.events {
                    event.named_data.reverse();
                }
                bundle.events.reverse();
            }
        }
    }
}

#[test]
fn an_unkeyed_zero_cannot_bypass_an_unresolved_keyed_service_failure() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_SERVICE_GUID, NAMED_UPDATE_GUID,
    };
    use UpdateChainState::{InsufficientEvidence, NoApplicableUpdate, ScanFailed};

    let mut bundle = keyed_zero_with_scan_peer(3);
    let mut retry = bundle.events[1].clone();
    retry.context.evidence_ref.evidence_id = "wsus-retry".into();
    let time = retry.context.source_timestamp.as_mut().unwrap();
    time.raw_text = "2026-07-31T04:00:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    bundle.events[1]
        .named_data
        .iter_mut()
        .find(|v| v.name == NAMED_SERVICE_GUID)
        .unwrap()
        .value = "9482f4b4-e343-43b6-b170-9a65bc822c77".into();
    let mut copy = bundle.events[1].clone();
    copy.context.evidence_ref.evidence_id = "unkeyed-windows-zero".into();
    let index = copy
        .named_data
        .iter()
        .position(|v| v.name == NAMED_UPDATE_GUID)
        .unwrap();
    bundle.events[0]
        .named_data
        .push(copy.named_data.remove(index));
    bundle.events.push(copy);
    let mut recovered = bundle.clone();
    recovered.events.push(retry);

    let empty = format!("{UPDATE_FINDING_PREFIX}/no-applicable-update");
    let failed = format!("{UPDATE_FINDING_PREFIX}/scan-failed");
    for (mut input, resolved) in [(recovered, true), (bundle, false)] {
        for _ in 0..2 {
            let snapshot = analyze_fixture(&input);
            let chain = &snapshot.update_chain;
            assert_eq!(chain.transactions.len(), 1);
            assert_eq!(chain.unkeyed_observations.len(), 1);
            assert_eq!(chain.evidence.len(), input.events.len());
            if resolved {
                assert_eq!(chain.state, NoApplicableUpdate);
                assert_eq!(cited_evidence(&snapshot, &empty), ["wsus-retry"]);
            } else {
                assert!(
                    matches!(chain.state, ScanFailed | InsufficientEvidence),
                    "{:?}",
                    chain.state
                );
                assert!(!snapshot.findings.iter().any(|f| f.finding_id == empty));
            }
            assert!(chain.active_unkeyed_scan.is_none());
            if chain.state == ScanFailed {
                assert_eq!(cited_evidence(&snapshot, &failed), ["wu-25"]);
            } else {
                assert!(!snapshot.findings.iter().any(|f| f.finding_id == failed));
            }
            input.events.reverse();
        }
    }
}

#[test]
fn conflicting_scan_services_cannot_resolve_a_device_failure_as_missing_ids() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_SERVICE_GUID;
    use UpdateChainState::{NoApplicableUpdate, ScanFailed};

    let windows = "9482f4b4-e343-43b6-b170-9a65bc822c77";
    let wsus = "3da21691-e39d-4da6-8a4b-b43877bcb1b7";
    let microsoft = "7971f918-a847-4430-9279-4a52d1efe18d";
    let store = "855e8a7c-ecb4-4ca3-b045-1dfa50104289";
    let missing: &[&str] = &[];
    let failed = format!("{UPDATE_FINDING_PREFIX}/scan-failed");
    let empty = format!("{UPDATE_FINDING_PREFIX}/no-applicable-update");
    for (before, after, expected) in [
        (missing, missing, NoApplicableUpdate),
        (
            &[wsus],
            &["{3DA21691-E39D-4DA6-8A4B-B43877BCB1B7}"],
            NoApplicableUpdate,
        ),
        (&[windows], &[microsoft], ScanFailed),
        (&[windows, wsus], &[microsoft, store], ScanFailed),
        (&[windows, wsus], missing, ScanFailed),
        (missing, &[microsoft, store], ScanFailed),
    ] {
        let mut bundle = failed_and_empty_scans();
        for (event, services) in bundle.events.iter_mut().zip([before, after]) {
            event.event_version = Some(1);
            event.message = None;
            event
                .named_data
                .retain(|field| !field.name.eq_ignore_ascii_case(NAMED_SERVICE_GUID));
            event
                .named_data
                .extend(services.iter().map(|id| IntuneNamedValue {
                    name: NAMED_SERVICE_GUID.into(),
                    value: (*id).into(),
                }));
        }
        let time = bundle.events[1].context.source_timestamp.as_mut().unwrap();
        time.raw_text = "2026-07-31T02:00:00Z".into();
        time.normalized_utc = Some(time.raw_text.clone());
        let (index, wanted, rejected) = if expected == ScanFailed {
            (0, &failed, &empty)
        } else {
            (1, &empty, &failed)
        };
        let active = bundle.events[index].context.evidence_ref.clone();
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            assert_eq!(
                snapshot.update_chain.state, expected,
                "{before:?} then {after:?}"
            );
            assert_eq!(snapshot.update_chain.unkeyed_observations.len(), 2);
            let wire = serde_json::to_value(&snapshot).unwrap();
            assert_eq!(
                wire["updateChain"]["activeUnkeyedScan"],
                serde_json::to_value(&active).unwrap()
            );
            let mut replay: UpdateSnapshot = serde_json::from_value(wire).unwrap();
            assert_eq!(
                replay.update_chain.active_unkeyed_scan.as_ref(),
                Some(&active)
            );
            replay.findings.clear();
            replay.findings = derive_findings(&replay);
            assert_eq!(replay.findings, snapshot.findings);
            assert_eq!(
                cited_evidence(&replay, wanted),
                [active.evidence_id.as_str()]
            );
            assert!(!replay.findings.iter().any(|f| &f.finding_id == rejected));
            for event in &mut bundle.events {
                event.named_data.reverse();
            }
            bundle.events.reverse();
        }
    }
}

#[test]
fn a_later_zero_count_detection_clears_a_failed_scan() {
    let mut bundle = failed_and_empty_scans();
    let time = bundle.events[1].context.source_timestamp.as_mut().unwrap();
    time.raw_text = "2026-07-31T02:00:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    bundle.events.reverse();
    let snapshot = analyze_fixture(&bundle);
    assert_eq!(
        snapshot.update_chain.state,
        UpdateChainState::NoApplicableUpdate
    );
    assert_eq!(
        cited_evidence(
            &snapshot,
            &format!("{UPDATE_FINDING_PREFIX}/no-applicable-update")
        ),
        ["wu-26"]
    );
    assert!(!snapshot
        .findings
        .iter()
        .any(|f| f.finding_id.ends_with("/scan-failed")));
}

#[test]
fn an_undated_success_disputes_only_its_own_services_dated_scan_failure() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_SERVICE_GUID, NAMED_UPDATE_COUNT, NAMED_UPDATE_GUID,
    };

    let failed = format!("{UPDATE_FINDING_PREFIX}/scan-failed");
    for same_service in [false, true] {
        let mut bundle = keyed_zero_with_scan_peer(3);
        let success = &mut bundle.events[1];
        success.context.source_timestamp = None;
        success.named_data.retain(|v| v.name != NAMED_UPDATE_GUID);
        success
            .named_data
            .iter_mut()
            .find(|v| v.name == NAMED_UPDATE_COUNT)
            .unwrap()
            .value = "1".into();
        if !same_service {
            success
                .named_data
                .iter_mut()
                .find(|v| v.name == NAMED_SERVICE_GUID)
                .unwrap()
                .value = "9482f4b4-e343-43b6-b170-9a65bc822c77".into();
        }
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let chain = &snapshot.update_chain;
            assert_eq!(chain.unkeyed_observations.len(), 2);
            if same_service {
                assert_eq!(chain.state, UpdateChainState::InsufficientEvidence);
                assert!(chain.active_unkeyed_scan.is_none());
                assert!(!snapshot.findings.iter().any(|f| f.finding_id == failed));
            } else {
                assert_eq!(chain.state, UpdateChainState::ScanFailed);
                assert_eq!(cited_evidence(&snapshot, &failed), ["wu-25"]);
            }
            bundle.events.reverse();
        }
    }
}

#[test]
fn simultaneous_failed_and_successful_detections_cannot_be_ordered_by_evidence_id() {
    for count in ["1", "0"] {
        for id in ["a-success", "z-success"] {
            let mut bundle = failed_and_empty_scans();
            let success = &mut bundle.events[1];
            success.context.evidence_ref.evidence_id = id.into();
            success
                .named_data
                .iter_mut()
                .find(|v| v.name == "updateCount")
                .unwrap()
                .value = count.into();
            for _ in 0..2 {
                let snapshot = analyze_fixture(&bundle);
                assert_eq!(snapshot.update_chain.unkeyed_observations.len(), 2);
                assert_eq!(
                    snapshot.update_chain.state,
                    UpdateChainState::InsufficientEvidence,
                    "count={count}, id={id}"
                );
                assert!(!snapshot
                    .findings
                    .iter()
                    .any(|f| f.finding_id.ends_with("/scan-failed")
                        || f.finding_id.ends_with("/no-applicable-update")));
                bundle.events.reverse();
            }
        }
    }
}

#[test]
fn malformed_detection_allows_the_install_service_but_conflicting_detection_vetoes_it() {
    let scenario = "policy-applied-update-installed-no-observed-restart";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let wsus = "{3DA21691-E39D-4DA6-8A4B-B43877BCB1B7}";
    for conflict in [true, false] {
        let mut bundle = build_bundle(scenario, &manifest);
        for (id, value) in [(19, wsus), (26, "not-a-guid")] {
            let event = bundle.events.iter_mut().find(|e| e.event_id == id).unwrap();
            if id == 26 && conflict {
                event.named_data.push(IntuneNamedValue {
                    name: "SERVICEGUID".into(),
                    value: wsus.into(),
                });
            } else {
                event
                    .named_data
                    .iter_mut()
                    .find(|field| field.name == "serviceGuid")
                    .unwrap()
                    .value = value.into();
            }
        }
        let snapshot = analyze_fixture(&bundle);
        let source = &snapshot.policy_chain.effective_source;
        assert_eq!(
            source.configured,
            Some(UpdateSource::WindowsUpdateForBusiness)
        );
        assert_eq!(source.scanned, (!conflict).then_some(UpdateSource::Wsus));
        assert_eq!(source.matches_expectation, (!conflict).then_some(false));
        assert_eq!(source.scanned_evidence.len(), 1);
        assert_eq!(
            source.scanned_evidence[0].evidence_id,
            if conflict { "wu-26" } else { "wu-19" }
        );
        assert_eq!(
            snapshot
                .findings
                .iter()
                .any(|finding| finding.finding_id.ends_with("/effective-source-mismatch")),
            !conflict
        );
    }
}

#[test]
fn a_later_install_service_does_not_replace_the_explicit_detection_service() {
    let scenario = "policy-applied-update-installed-no-observed-restart";
    let mut bundle = build_bundle(
        scenario,
        &load_json(&scenario_root(scenario).join("manifest.json")),
    );
    let install = bundle
        .events
        .iter_mut()
        .find(|event| event.event_id == 19)
        .unwrap();
    install
        .named_data
        .iter_mut()
        .find(|v| v.name == "serviceGuid")
        .unwrap()
        .value = "3da21691-e39d-4da6-8a4b-b43877bcb1b7".into();
    let snapshot = analyze_fixture(&bundle);
    assert_eq!(snapshot.update_chain.state, UpdateChainState::Installed);
    let source = &snapshot.policy_chain.effective_source;
    assert_eq!(source.scanned, Some(UpdateSource::WindowsUpdate));
    assert_eq!(source.matches_expectation, Some(true));
    assert!(!snapshot
        .findings
        .iter()
        .any(|f| f.finding_id.ends_with("/effective-source-mismatch")));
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

    let snapshot = analyze_fixture(&bundle);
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

#[test]
fn keyed_no_applicable_update_cites_only_causal_applicability() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_GUID;

    let mut bundle = failed_and_empty_scans();
    let update = IntuneNamedValue {
        name: NAMED_UPDATE_GUID.into(),
        value: "{aaaaaaaa-0000-0000-0000-000000000001}".into(),
    };
    let mut applicability = bundle.events.pop().unwrap();
    applicability.message = None;
    applicability.named_data = vec![
        update.clone(),
        IntuneNamedValue {
            name: "updateCount".into(),
            value: "0".into(),
        },
    ];
    let mut scan = applicability.clone();
    scan.event_id = 9999;
    scan.event_version = None;
    scan.named_data = vec![
        update,
        IntuneNamedValue {
            name: "cmtraceUpdatePhase".into(),
            value: "scan".into(),
        },
        IntuneNamedValue {
            name: "cmtraceUpdateOutcome".into(),
            value: "notApplicable".into(),
        },
    ];
    bundle.events = vec![applicability, scan];
    let timeline = [
        ("causal-applicability", "2026-07-31T01:00:00Z"),
        ("later-adapter-scan", "2026-07-31T02:00:00Z"),
    ];
    for (event, (id, at)) in bundle.events.iter_mut().zip(timeline) {
        event.context.evidence_ref.evidence_id = id.into();
        let time = event.context.source_timestamp.as_mut().unwrap();
        time.raw_text = at.into();
        time.normalized_utc = Some(at.into());
    }

    let snapshot = analyze_fixture(&bundle);
    let [transaction] = snapshot.update_chain.transactions.as_slice() else {
        panic!("both readings must resolve to one keyed transaction");
    };
    assert_eq!(
        transaction.state,
        UpdateTransactionState::NoApplicableUpdate
    );
    let [first, last] = transaction.phases.as_slice() else {
        panic!("both placed readings must be retained");
    };
    assert_eq!(first.phase, UpdatePhase::Applicability);
    assert_eq!(last.phase, UpdatePhase::Scan);
    assert!(first.is_placed && last.is_placed);
    assert_eq!(
        cited_evidence(
            &snapshot,
            &format!("{UPDATE_FINDING_PREFIX}/no-applicable-update")
        ),
        ["causal-applicability"]
    );
}

fn privacy_setting_reports() -> UpdateEvidenceBundle {
    let scenario = "conflicting-policy-sources";
    build_bundle(
        scenario,
        &load_json(&scenario_root(scenario).join("manifest.json")),
    )
}

#[test]
fn policy_observation_preserves_setting_id_beside_a_valid_uri() {
    let mut bundle = privacy_setting_reports();
    let upn = "fixture.owner@example.invalid";
    bundle.setting_reports[0].setting_id = Some(upn.into());
    let snapshot = analyze_fixture(&bundle);
    assert!(snapshot
        .policy_chain
        .observations
        .iter()
        .any(|o| o.setting_id.as_deref() == Some(upn)));
}

#[test]
fn equivalent_policy_guid_spellings_cannot_establish_a_conflict() {
    let mut bundle = privacy_setting_reports();
    for report in &mut bundle.setting_reports {
        report.named_data.clear();
    }
    let guid = "aaaaaaaa-0000-0000-0000-000000000001";
    bundle.setting_reports[0].policy_id = Some(guid.into());
    for spelling in [format!("{{{guid}}}"), guid.to_ascii_uppercase()] {
        bundle.setting_reports[1].policy_id = Some(spelling);
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let chain = &snapshot.policy_chain;
            assert_eq!(
                chain
                    .observations
                    .iter()
                    .filter(|o| o.signal == PolicySignal::Conflict)
                    .count(),
                2
            );
            assert!(chain.conflicts.is_empty());
            assert_eq!(chain.state, PolicyChainState::InsufficientEvidence);
            assert!(!snapshot.findings.iter().any(|f| f
                .finding_id
                .starts_with(&format!("{POLICY_FINDING_PREFIX}/conflict/"))));
            bundle.setting_reports.reverse();
        }
    }
}

#[test]
fn a_single_conflict_report_needs_agreeing_winner_ids_to_name_a_second_source() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_WINNING_POLICY_ID;
    use PolicyChainState::{Conflicted, InsufficientEvidence};

    let mut bundle = privacy_setting_reports();
    bundle.setting_reports.truncate(1);
    let a = "aaaaaaaa-0000-0000-0000-000000000001";
    let b = "bbbbbbbb-0000-0000-0000-000000000002";
    bundle.setting_reports[0].policy_id = Some(a.into());
    for (other, expected) in [
        (format!("{{{}}}", b.to_ascii_uppercase()), Conflicted),
        (format!("{{{a}}}"), InsufficientEvidence),
    ] {
        bundle.setting_reports[0].named_data = [other, b.to_owned()]
            .into_iter()
            .map(|value| IntuneNamedValue {
                name: NAMED_WINNING_POLICY_ID.into(),
                value,
            })
            .collect();
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            let chain = &snapshot.policy_chain;
            assert_eq!(chain.observations.len(), 1);
            assert_eq!(chain.observations[0].signal, PolicySignal::Conflict);
            assert_eq!(chain.state, expected);
            if expected == Conflicted {
                assert_eq!(chain.conflicts.len(), 1);
                assert_eq!(chain.conflicts[0].policy_ids.len(), 2);
            } else {
                assert!(chain.conflicts.is_empty());
            }
            assert_eq!(
                snapshot.findings.iter().any(|f| f
                    .finding_id
                    .starts_with(&format!("{POLICY_FINDING_PREFIX}/conflict/"))),
                expected == Conflicted
            );
            bundle.setting_reports[0].named_data.reverse();
        }
    }
}

#[test]
fn equivalent_node_spellings_keep_both_conflict_reports() {
    let mut bundle = privacy_setting_reports();
    let node = bundle.setting_reports[0].setting_uri.clone().unwrap();
    for spelling in [format!(" {node} "), node.to_ascii_uppercase()] {
        bundle.setting_reports[1].setting_uri = Some(spelling);
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            assert_eq!(snapshot.policy_chain.state, PolicyChainState::Conflicted);
            let [conflict] = snapshot.policy_chain.conflicts.as_slice() else {
                panic!("both policies target one node");
            };
            assert_eq!(conflict.policy_ids.len(), 2);
            assert_eq!(conflict.evidence.len(), 2);
            assert!(bundle
                .setting_reports
                .iter()
                .all(|report| { conflict.evidence.contains(&report.context.evidence_ref) }));
            let id = format!("{POLICY_FINDING_PREFIX}/conflict/{}", conflict.node);
            assert_eq!(
                cited_evidence(&snapshot, &id),
                ["report-conflict-a", "report-conflict-b"]
            );
            bundle.setting_reports.reverse();
        }
    }
}

#[test]
fn policy_conflict_and_finding_identify_the_original_uri() {
    for node in [
        "./Device/Vendor/MSFT/Policy/Config/Update/DeferQualityUpdatesPeriodInDays/fixture.owner@example.invalid",
        "./Device/Vendor/MSFT/Policy/Config/Update/PRIVATE-SRV01",
    ] {
        let mut bundle = privacy_setting_reports();
        for report in &mut bundle.setting_reports {
            report.setting_uri = Some(node.into());
        }
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(snapshot.policy_chain.conflicts[0].node, node);
        assert!(snapshot
            .findings
            .iter()
            .any(|f| f.finding_id.ends_with(node)));
        assert_eq!(snapshot.policy_chain.state, PolicyChainState::Conflicted);
        let conflict = &snapshot.policy_chain.conflicts[0];
        assert_eq!(conflict.evidence.len(), 2);
        let id = format!("{POLICY_FINDING_PREFIX}/conflict/{}", conflict.node);
        assert!(snapshot
            .findings
            .iter()
            .any(|f| f.finding_id == id && f.evidence == conflict.evidence));
    }
}

#[test]
fn a_log_reference_alone_cannot_scope_a_command_failure_to_update_policy() {
    let scenario = "csp-policy-delivery-failure";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let failure = format!("{POLICY_FINDING_PREFIX}/delivery-failed");
    bundle.events[0].message =
        Some("Command failed. See WindowsUpdate.log for diagnostics.".into());
    assert_eq!(
        cited_evidence(&analyze_fixture(&bundle), &failure),
        ["mdm-404"]
    );
    bundle.events[0].named_data.retain(|f| f.name != "Message5");
    let snapshot = analyze_fixture(&bundle);
    assert_ne!(
        snapshot.policy_chain.state,
        PolicyChainState::DeliveryFailed
    );
    assert!(!snapshot.findings.iter().any(|f| f.finding_id == failure));
}

#[test]
fn a_zero_update_guid_and_revision_cannot_identify_an_installation() {
    use cmtraceopen_parser::intune::device::windows::updates::{
        NAMED_UPDATE_GUID, NAMED_UPDATE_TITLE,
    };

    let scenario = "event-only-partial-bundle";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle.events.retain(|event| event.event_id == 19);
    bundle.events[0]
        .named_data
        .retain(|f| f.name != NAMED_UPDATE_TITLE);
    let control = analyze_fixture(&bundle);
    assert_eq!(control.update_chain.state, UpdateChainState::Installed);
    assert_eq!(control.update_chain.transactions.len(), 1);
    for zero in [
        "00000000-0000-0000-0000-000000000000",
        "{00000000-0000-0000-0000-000000000000}",
    ] {
        bundle.events[0]
            .named_data
            .iter_mut()
            .find(|f| f.name == NAMED_UPDATE_GUID)
            .unwrap()
            .value = zero.into();
        let snapshot = analyze_fixture(&bundle);
        let chain = &snapshot.update_chain;
        assert!(chain.transactions.is_empty(), "{zero}");
        assert_eq!(chain.unkeyed_observations.len(), 1);
        assert_ne!(chain.state, UpdateChainState::Installed);
        assert!(!snapshot
            .findings
            .iter()
            .any(|f| f.finding_id.contains("/installed/")));
    }
}

#[test]
fn explicit_csp_uri_scopes_delivery_failure_despite_windows_update_log_text() {
    let scenario = "csp-policy-delivery-failure";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    for scoped in [true, false] {
        let mut bundle = build_bundle(scenario, &manifest);
        let event = &mut bundle.events[0];
        assert_eq!(event.event_id, 404);
        let uri = event
            .named_data
            .iter_mut()
            .find(|field| field.name == "Message5")
            .unwrap();
        uri.name = "CSPURI".into();
        if !scoped {
            uri.value = "./Device/Vendor/MSFT/BitLocker/RequireDeviceEncryption".into();
        }
        event.message = Some("Command failed. See WindowsUpdate.log for diagnostics.".into());
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(
            snapshot.policy_chain.state == PolicyChainState::DeliveryFailed,
            scoped
        );
        assert_eq!(
            snapshot
                .findings
                .iter()
                .any(|finding| finding.finding_id
                    == format!("{POLICY_FINDING_PREFIX}/delivery-failed")),
            scoped
        );
    }
}

#[test]
fn duplicate_csp_uri_fields_must_agree_before_attributing_a_delivery_failure() {
    let scenario = "csp-policy-delivery-failure";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    for agree in [true, false] {
        let mut bundle = build_bundle(scenario, &manifest);
        let event = &mut bundle.events[0];
        assert_eq!(event.event_id, 404);
        let evidence = event.context.evidence_ref.clone();
        let uri = event
            .named_data
            .iter_mut()
            .find(|field| field.name == "Message5")
            .unwrap();
        uri.name = "CSPURI".into();
        let mut alias = uri.clone();
        alias.name = "cspuri".into();
        if !agree {
            alias.value = "./Device/Vendor/MSFT/BitLocker/RequireDeviceEncryption".into();
        }
        event.named_data.push(alias);
        event.message = Some("Command failed. See WindowsUpdate.log for diagnostics.".into());
        for reversed in [false, true] {
            let snapshot = analyze_fixture(&bundle);
            assert_eq!(
                snapshot.policy_chain.state == PolicyChainState::DeliveryFailed,
                agree,
                "reversed={reversed}"
            );
            assert_eq!(
                snapshot
                    .findings
                    .iter()
                    .any(|f| f.finding_id.ends_with("/delivery-failed")),
                agree
            );
            assert_eq!(snapshot.input_coverage.evidence.contains(&evidence), !agree);
            let wire = serde_json::to_value(&snapshot).unwrap();
            let coverage = &wire["inputCoverage"];
            if agree {
                assert!(coverage.get("conflictingMdmEvidence").is_none());
            } else {
                assert_known_node_conflict(&snapshot, &evidence);
                assert_eq!(
                    coverage["conflictingMdmEvidence"],
                    serde_json::json!([{
                        "evidenceId": "mdm-404",
                        "sourceArtifactId": "mdm-admin-events"
                    }])
                );
            }
            bundle.events[0].named_data.reverse();
        }
        if !agree {
            let scenario = "unknown-windows-event-schema";
            let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
            let mut unknown = build_bundle(scenario, &manifest);
            unknown.events.retain(|event| event.event_id == 9999);
            bundle.events.extend(unknown.events);
            let mixed = analyze_fixture(&bundle);
            assert_eq!(
                cited_evidence(
                    &mixed,
                    &format!("{EVIDENCE_FINDING_PREFIX}/conflicting-mdm-fields")
                ),
                ["mdm-404"]
            );
            assert_eq!(
                cited_evidence(&mixed, &format!("{EVIDENCE_FINDING_PREFIX}/unknown-schema")),
                ["wu-9999"]
            );
            bundle.events.reverse();
            assert_eq!(
                serde_json::to_string(&mixed).unwrap(),
                serde_json::to_string(&analyze_fixture(&bundle)).unwrap()
            );
        }
    }
}

fn assert_known_node_conflict(snapshot: &UpdateSnapshot, evidence: &IntuneEvidenceRef) {
    assert_eq!(snapshot.input_coverage.unmapped_event_ids, 0);
    assert!(!snapshot
        .input_coverage
        .unmapped_event_id_list
        .contains(&404));
    assert!(snapshot.input_coverage.evidence.contains(evidence));
    assert!(!snapshot.findings.iter().any(|f| {
        f.finding_id.ends_with("/unknown-schema") || f.finding_id.ends_with("/delivery-failed")
    }));
    assert!(snapshot.findings.iter().any(|f| {
        f.evidence.contains(evidence)
            && format!("{} {}", f.title, f.summary)
                .to_ascii_lowercase()
                .contains("conflict")
    }));
}

#[test]
fn explicit_and_template_command_uris_must_agree_on_a_known_404() {
    let scenario = "csp-policy-delivery-failure";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let other = "./Device/Vendor/MSFT/BitLocker/RequireDeviceEncryption";
    for (explicit_update, template_update) in [(true, true), (true, false), (false, true)] {
        let mut bundle = build_bundle(scenario, &manifest);
        let event = &mut bundle.events[0];
        assert_eq!(event.event_id, 404);
        let evidence = event.context.evidence_ref.clone();
        let template = event
            .named_data
            .iter_mut()
            .find(|field| field.name == "Message5")
            .unwrap();
        let update = template.value.clone();
        if !template_update {
            template.value = other.into();
        }
        event.named_data.push(IntuneNamedValue {
            name: "CSPURI".into(),
            value: if explicit_update {
                update
            } else {
                other.into()
            },
        });
        let agree = explicit_update == template_update;
        if agree {
            event.named_data.push(IntuneNamedValue {
                name: "Area".into(),
                value: "Update".into(),
            });
        }
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(
            snapshot.policy_chain.state == PolicyChainState::DeliveryFailed,
            agree
        );
        if !agree {
            assert_known_node_conflict(&snapshot, &evidence);
        }
    }
}

#[test]
fn update_uri_cannot_override_a_contradictory_policy_manager_area() {
    let scenario = "reboot-pending";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    for (compatible, extra_area) in [(true, true), (false, false), (false, true)] {
        let mut bundle = build_bundle(scenario, &manifest);
        bundle.events.retain(|event| event.event_id == 814);
        bundle.setting_reports.clear();
        bundle.registry_facts.clear();
        let event = &mut bundle.events[0];
        let evidence = event.context.evidence_ref.clone();
        if !compatible {
            for field in &mut event.named_data {
                match field.name.as_str() {
                    "Message1" => field.value = "RequireDeviceEncryption".into(),
                    "Message2" => field.value = "BitLocker".into(),
                    _ => {}
                }
            }
        }
        event.named_data.push(IntuneNamedValue {
            name: "cmtraceNodeUri".into(),
            value: "./Device/Vendor/MSFT/Policy/Config/Update/DeferQualityUpdatesPeriodInDays"
                .into(),
        });
        if extra_area {
            event.named_data.push(IntuneNamedValue {
                name: "Area".into(),
                value: "Update".into(),
            });
        }
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(
            snapshot.policy_chain.state == PolicyChainState::Applied,
            compatible
        );
        assert_eq!(
            snapshot
                .findings
                .iter()
                .any(|f| f.finding_id.ends_with("/policy/applied")),
            compatible
        );
        if !compatible {
            assert_known_node_conflict(&snapshot, &evidence);
            assert_eq!(
                cited_evidence(
                    &snapshot,
                    &format!("{EVIDENCE_FINDING_PREFIX}/conflicting-mdm-fields")
                ),
                [evidence.evidence_id]
            );
        }
    }
}

#[test]
fn blank_csp_uri_does_not_hide_the_structured_command_node() {
    let scenario = "csp-policy-delivery-failure";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    for scoped in [false, true] {
        let mut bundle = build_bundle(scenario, &manifest);
        let event = &mut bundle.events[0];
        assert_eq!(event.event_id, 404);
        event.named_data.insert(
            0,
            IntuneNamedValue {
                name: "CSPURI".into(),
                value: " \t ".into(),
            },
        );
        let node = event
            .named_data
            .iter_mut()
            .find(|field| field.name == "Message5")
            .unwrap();
        if !scoped {
            node.value = "./Device/Vendor/MSFT/BitLocker/RequireDeviceEncryption".into();
        }
        let uri = node.value.clone();
        event.message = Some(if scoped {
            format!("Command failed for {uri}")
        } else {
            "Command failed. See WindowsUpdate.log for diagnostics.".into()
        });
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(
            snapshot.policy_chain.state == PolicyChainState::DeliveryFailed,
            scoped
        );
        if scoped {
            assert_eq!(
                snapshot.policy_chain.observations[0].setting_uri.as_deref(),
                Some(uri.as_str())
            );
        }
        assert_eq!(
            snapshot
                .findings
                .iter()
                .any(|finding| finding.finding_id.ends_with("/delivery-failed")),
            scoped
        );
    }
}

#[test]
fn restricted_policy_delivery_errors_keep_the_failure_and_its_evidence() {
    let scenario = "csp-policy-delivery-failure";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    assert_eq!(bundle.events[0].event_id, 404);
    bundle.events[0].context.sensitivity = IntuneSensitivity::Restricted;
    for code in ["0x82B00003", "0x80070005"] {
        bundle.events[0]
            .named_data
            .iter_mut()
            .find(|field| field.name == "HexInt1")
            .unwrap()
            .value = code.into();
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(
            snapshot.policy_chain.state,
            PolicyChainState::DeliveryFailed
        );
        let failure = &snapshot.policy_chain.observations[0];
        assert_eq!(failure.signal, PolicySignal::DeliveryFailed);
        assert!(snapshot.findings.iter().any(|finding| {
            finding.finding_id == format!("{POLICY_FINDING_PREFIX}/delivery-failed")
                && finding.evidence.contains(&failure.context.evidence_ref)
        }));
    }
}

fn mdm_failure_then_application() -> UpdateEvidenceBundle {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_ERROR_CODE;
    use cmtraceopen_parser::intune::normalized::NormalizedEventLevel;

    let scenario = "reboot-pending";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle.events.retain(|event| event.event_id == 814);
    bundle.setting_reports.clear();
    bundle.registry_facts.clear();
    assert_eq!(bundle.events.len(), 1);
    let mut later = bundle.events[0].clone();
    let failed = &mut bundle.events[0];
    failed.level = NormalizedEventLevel::Error;
    failed.named_data.push(IntuneNamedValue {
        name: NAMED_ERROR_CODE.into(),
        value: "0x80070005".into(),
    });
    later.context.evidence_ref.evidence_id = "mdm-814-later".into();
    later.record_id = Some(12);
    later.context.provenance.record_number = Some(12);
    later.context.provenance.event.as_mut().unwrap().record_id = Some(12);
    let time = later.context.source_timestamp.as_mut().unwrap();
    time.raw_text = "2026-07-31T01:16:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    bundle.events.push(later);
    bundle
}

fn check_mdm_814_error_fields(extra: &str, expected: Option<&str>) {
    let mut bundle = mdm_failure_then_application();
    bundle.events.truncate(1);
    bundle.events[0].named_data.push(IntuneNamedValue {
        name: "ERRORCODE".into(),
        value: extra.into(),
    });
    let id = format!("{POLICY_FINDING_PREFIX}/delivery-failed");
    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(
            snapshot.policy_chain.state,
            PolicyChainState::DeliveryFailed
        );
        let failure = &snapshot.policy_chain.observations[0];
        assert_eq!(failure.signal, PolicySignal::DeliveryFailed);
        assert_eq!(
            failure.error.as_ref().and_then(|e| e.hex.as_deref()),
            expected
        );
        assert_eq!(cited_evidence(&snapshot, &id), ["mdm-814"]);
        assert!(!snapshot
            .findings
            .iter()
            .any(|f| f.finding_id.ends_with("/policy/applied")));
        bundle.events[0].named_data.reverse();
    }
}

#[test]
fn a_blank_mdm_error_field_cannot_hide_a_delivery_failure() {
    for extra in ["  ", "0x80070005"] {
        check_mdm_814_error_fields(extra, Some("0x80070005"));
    }
}

#[test]
fn disputed_mdm_error_codes_cannot_establish_application() {
    check_mdm_814_error_fields("0x82B00003", None);
}

#[test]
fn a_later_mdm_activity_cannot_clear_an_enrollment_peers_failure() {
    let mut bundle = mdm_failure_then_application();
    bundle.events[0].activity_id = Some("{aaaaaaaa-0000-0000-0000-000000000001}".into());
    bundle.events[1].activity_id = Some("{bbbbbbbb-0000-0000-0000-000000000002}".into());
    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(snapshot.policy_chain.observations.len(), 2);
        assert_eq!(
            snapshot.policy_chain.state,
            PolicyChainState::DeliveryFailed
        );
        assert_eq!(
            cited_evidence(
                &snapshot,
                &format!("{POLICY_FINDING_PREFIX}/delivery-failed")
            ),
            ["mdm-814"]
        );
        bundle.events.reverse();
    }
}

#[test]
fn contradictory_mdm_enrollment_fields_cannot_clear_a_failure_in_either_order() {
    let mut bundle = mdm_failure_then_application();
    bundle.events[1].named_data.push(IntuneNamedValue {
        name: "Message3".into(),
        value: "00000000-0000-0000-0000-0000000000e2".into(),
    });
    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(
            snapshot.policy_chain.state,
            PolicyChainState::DeliveryFailed
        );
        assert_eq!(
            cited_evidence(
                &snapshot,
                &format!("{POLICY_FINDING_PREFIX}/delivery-failed")
            ),
            ["mdm-814"]
        );
        bundle.events[1].named_data.reverse();
    }
}

#[test]
fn a_later_capped_setting_failure_blocks_only_the_matching_applied_retry() {
    for (later, same_setting, expected) in [
        (false, true, PolicyChainState::Applied),
        (true, false, PolicyChainState::Applied),
        (true, true, PolicyChainState::InsufficientEvidence),
    ] {
        let mut bundle = policy_delivery_retry_bundle();
        let mut capped = bundle.setting_reports[0].clone();
        capped.context.access_state = IntuneAccessState::Capped;
        capped.context.evidence_ref.evidence_id = "capped-setting".into();
        if later {
            let time = capped.context.source_timestamp.as_mut().unwrap();
            time.raw_text = "2026-07-31T02:00:00Z".into();
            time.normalized_utc = Some(time.raw_text.clone());
        }
        if !same_setting {
            capped.setting_uri = Some(
                "./Device/Vendor/MSFT/Policy/Config/Update/SetPolicyDrivenUpdateSourceForQualityUpdates"
                    .into(),
            );
        }
        let excluded = capped.context.evidence_ref.clone();
        bundle.setting_reports.push(capped);
        for _ in 0..2 {
            let snapshot = analyze_fixture(&bundle);
            assert_eq!(snapshot.input_coverage.unusable_records, 1);
            assert!(snapshot
                .input_coverage
                .unusable_evidence
                .contains(&excluded));
            assert!(!snapshot.policy_chain.evidence.contains(&excluded));
            assert_eq!(
                cited_evidence(
                    &snapshot,
                    &format!("{EVIDENCE_FINDING_PREFIX}/unusable-records")
                ),
                ["capped-setting"]
            );
            assert_eq!(
                snapshot.policy_chain.state, expected,
                "later={later}, same_setting={same_setting}"
            );
            assert!(!snapshot
                .findings
                .iter()
                .any(|f| f.finding_id.ends_with("/delivery-failed")));
            let applied = format!("{POLICY_FINDING_PREFIX}/applied");
            if expected == PolicyChainState::Applied {
                assert_eq!(cited_evidence(&snapshot, &applied), ["applied-retry"]);
            } else {
                assert!(!snapshot.findings.iter().any(|f| f.finding_id == applied));
            }
            bundle.setting_reports.reverse();
        }
    }
}

fn policy_delivery_retry_bundle() -> UpdateEvidenceBundle {
    use cmtraceopen_parser::intune::normalized::NormalizedSettingOutcome;

    let mut bundle = privacy_setting_reports();
    let mut failed = bundle.setting_reports[0].clone();
    failed.named_data.clear();
    failed.outcome = NormalizedSettingOutcome::Failed;
    failed.context.evidence_ref.evidence_id = "failed-setting".into();
    let (policy, _, _) = analyze("policy-applied-update-installed-no-observed-restart");
    let mut time = policy.policy_chain.observations[0]
        .context
        .source_timestamp
        .clone()
        .unwrap();
    time.raw_text = "2026-07-31T01:14:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    failed.context.source_timestamp = Some(time.clone());

    let mut retry = failed.clone();
    retry.outcome = NormalizedSettingOutcome::Applied;
    retry.error = None;
    retry.context.evidence_ref.evidence_id = "applied-retry".into();
    time.raw_text = "2026-07-31T01:16:00Z".into();
    time.normalized_utc = Some(time.raw_text.clone());
    retry.context.source_timestamp = Some(time);
    bundle.setting_reports = vec![failed, retry];
    bundle
}

#[test]
fn policy_delivery_retry_supersedes_the_earlier_failure_but_keeps_its_history() {
    assert_applied_retry(policy_delivery_retry_bundle());
}

#[test]
fn policy_delivery_retry_can_omit_the_setting_id_for_the_same_concrete_uri() {
    let mut bundle = policy_delivery_retry_bundle();
    let uri = "./Device/Vendor/MSFT/Policy/Config/Update/DeferQualityUpdatesPeriodInDays";
    for report in &mut bundle.setting_reports {
        report.setting_uri = Some(uri.into());
    }
    bundle.setting_reports[0].setting_id = Some("DeferQualityUpdatesPeriodInDays".into());
    bundle.setting_reports[1].setting_id = None;
    assert_applied_retry(bundle);
}

fn assert_applied_retry(mut bundle: UpdateEvidenceBundle) {
    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(snapshot.policy_chain.observations.len(), 2);
        assert_eq!(snapshot.policy_chain.evidence.len(), 2);
        assert_eq!(snapshot.policy_chain.state, PolicyChainState::Applied);
        assert_eq!(
            cited_evidence(&snapshot, &format!("{POLICY_FINDING_PREFIX}/applied")),
            ["applied-retry"]
        );
        assert!(!snapshot
            .findings
            .iter()
            .any(|f| f.finding_id.ends_with("/delivery-failed")));
        bundle.setting_reports.reverse();
    }
}

#[test]
fn policy_delivery_retry_leaves_only_the_other_settings_failure_active() {
    let mut bundle = policy_delivery_retry_bundle();
    let mut other = bundle.setting_reports[0].clone();
    other.context.evidence_ref.evidence_id = "other-failure".into();
    other.setting_uri = Some(
        "./Device/Vendor/MSFT/Policy/Config/Update/SetPolicyDrivenUpdateSourceForQualityUpdates"
            .into(),
    );
    other.setting_id = None;
    other.error = None;
    assert_ne!(other.setting_uri, bundle.setting_reports[0].setting_uri);
    bundle.setting_reports.push(other);
    let resolved = &mut bundle.setting_reports[0];
    resolved.context.sensitivity = IntuneSensitivity::Public;
    resolved.error = Some(IntuneErrorCode {
        raw: "0x80070005".into(),
        hex: Some("0x80070005".into()),
        decimal: None,
    });
    let id = format!("{POLICY_FINDING_PREFIX}/delivery-failed");
    for _ in 0..2 {
        let snapshot = analyze_fixture(&bundle);
        assert_eq!(snapshot.policy_chain.observations.len(), 3);
        assert_eq!(
            snapshot.policy_chain.state,
            PolicyChainState::DeliveryFailed
        );
        assert_eq!(cited_evidence(&snapshot, &id), ["other-failure"]);
        let finding = snapshot
            .findings
            .iter()
            .find(|f| f.finding_id == id)
            .unwrap();
        assert!(!finding.summary.contains("0x80070005"));
        bundle.setting_reports.reverse();
    }
}

#[test]
fn policy_delivery_retry_needs_a_strictly_later_instant_to_resolve_a_conflict() {
    for missing in [None, Some(0usize), Some(1)] {
        let mut bundle = policy_delivery_retry_bundle();
        bundle.setting_reports[1].context.source_timestamp =
            bundle.setting_reports[0].context.source_timestamp.clone();
        if let Some(index) = missing {
            bundle.setting_reports[index].context.source_timestamp = None;
        }
        for id in ["applied-retry", "z-retry"] {
            bundle.setting_reports[1].context.evidence_ref.evidence_id = id.into();
            for _ in 0..2 {
                let snapshot = analyze_fixture(&bundle);
                assert_eq!(snapshot.policy_chain.observations.len(), 2);
                assert_eq!(snapshot.policy_chain.evidence.len(), 2);
                assert_eq!(
                    snapshot.policy_chain.state,
                    PolicyChainState::InsufficientEvidence,
                    "missing={missing:?}, id={id}"
                );
                assert_ne!(
                    snapshot.policy_chain.confidence,
                    IntuneFindingConfidence::High
                );
                assert!(!snapshot.findings.iter().any(|f| {
                    f.finding_id == format!("{POLICY_FINDING_PREFIX}/applied")
                        || f.finding_id == format!("{POLICY_FINDING_PREFIX}/delivery-failed")
                }));
                bundle.setting_reports.reverse();
            }
        }
    }
}

#[test]
fn failed_setting_report_preserves_the_original_error_fields() {
    use cmtraceopen_parser::intune::normalized::NormalizedSettingOutcome;
    let mut bundle = privacy_setting_reports();
    bundle.setting_reports.truncate(1);
    let report = &mut bundle.setting_reports[0];
    report.outcome = NormalizedSettingOutcome::Failed;
    let path = r"C:\Users\fixture.owner\Diagnostics\failure.txt";
    report.error = Some(IntuneErrorCode {
        raw: path.into(),
        decimal: Some(5),
        hex: Some(path.into()),
    });
    let snapshot = analyze_fixture(&bundle);
    assert_eq!(
        snapshot.policy_chain.observations[0]
            .error
            .as_ref()
            .unwrap()
            .hex
            .as_deref(),
        Some(path)
    );
    assert_eq!(
        snapshot.policy_chain.state,
        PolicyChainState::DeliveryFailed
    );
    assert_eq!(
        snapshot.policy_chain.observations[0]
            .error
            .as_ref()
            .unwrap()
            .decimal,
        Some(5)
    );
    assert!(snapshot
        .findings
        .iter()
        .any(|f| f.finding_id.ends_with("/delivery-failed") && !f.evidence.is_empty()));
}

/// A finding reports an unreadable token without repeating it.
#[test]
fn a_finding_summary_never_echoes_an_unreadable_token() {
    let scenario = "csp-policy-delivery-failure";
    let root = scenario_root(scenario);
    let manifest = load_json(&root.join("manifest.json"));
    let mut snapshot = analyze_fixture(&build_bundle(scenario, &manifest));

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
        "a summary echoed an unreadable token: {prose}"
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

        let left = serde_json::to_string(&analyze_fixture(&forward)).unwrap();
        let right = serde_json::to_string(&analyze_fixture(&reversed)).unwrap();
        assert_eq!(
            left, right,
            "{scenario}: reversing the bundle changed the snapshot"
        );
    }
}

#[test]
fn a_policy_conflict_does_not_establish_a_winner_under_configuration_manager() {
    let scenario = "co-management-workload-not-owned-by-intune";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = privacy_setting_reports();
    bundle.device = build_bundle(scenario, &manifest).device;
    let snapshot = analyze_fixture(&bundle);
    assert_eq!(
        snapshot.policy_chain.state,
        PolicyChainState::NotOwnedByIntune
    );
    let [conflict] = snapshot.policy_chain.conflicts.as_slice() else {
        panic!("both reports must retain their shared conflict");
    };
    let id = format!("{POLICY_FINDING_PREFIX}/conflict/{}", conflict.node);
    let finding = snapshot
        .findings
        .iter()
        .find(|f| f.finding_id == id)
        .unwrap();
    assert_eq!(finding.evidence, conflict.evidence);
    assert_eq!(
        cited_evidence(&snapshot, &id),
        ["report-conflict-a", "report-conflict-b"]
    );
    assert!(finding.summary.contains(&conflict.node));
    assert!(!finding.recommended_checks.is_empty());
    let checks = finding.recommended_checks.join(" ");
    let diagnostic = format!("{} {checks}", finding.summary).to_ascii_lowercase();
    for claim in [
        "applies one of them",
        "others are not in force",
        "which source won",
    ] {
        assert!(
            !diagnostic.contains(claim),
            "unsupported winner claim: {diagnostic}"
        );
    }
}

/// A conflict finding names the actionable node without echoing enrollment identifiers.
#[test]
fn the_conflict_finding_does_not_echo_policy_ids() {
    let scenario = "conflicting-policy-sources";
    let root = scenario_root(scenario);
    let manifest = load_json(&root.join("manifest.json"));
    let snapshot = analyze_fixture(&build_bundle(scenario, &manifest));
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
            "a summary echoed a policy id: {prose}"
        );
    }
    assert!(
        prose.contains(&conflict.node),
        "the node is what an operator acts on and stays: {prose}"
    );
}

/// A finding must not echo an unrecognized vocabulary value either.
///
/// The expected source is caller-supplied. Describe an unrecognized value without repeating it.
#[test]
fn the_mismatch_finding_does_not_echo_an_unrecognized_expected_source() {
    let scenario = "effective-wsus-source-when-wufb-expected";
    let root = scenario_root(scenario);
    let manifest = load_json(&root.join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    let planted = "expectation.example.invalid";
    bundle.device.expected_update_source = Some(UpdateSource::Unknown(planted.to_owned()));

    let snapshot = analyze_fixture(&bundle);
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

#[test]
fn embedded_kb_identifiers_cannot_supply_or_displace_a_message_article() {
    let mut bundle = single_install_event();
    bundle.events[0].named_data.clear();
    bundle.events[0].message = Some("Package_for_KB5000001".into());
    let chain = analyze_fixture(&bundle).update_chain;
    assert!(chain.transactions.is_empty());
    assert_eq!(chain.unkeyed_observations.len(), 1);
    assert_ne!(chain.state, UpdateChainState::Installed);

    for identifier in ["Package_for_KB5000001", "Vendor_KB5000002"] {
        bundle.events[0].message = Some(format!("{identifier} (KB5000001)"));
        let chain = analyze_fixture(&bundle).update_chain;
        assert_eq!(chain.state, UpdateChainState::Installed, "{identifier}");
        let [tx] = chain.transactions.as_slice() else {
            panic!("{identifier}: expected one installation");
        };
        assert_eq!(tx.key.kb_article.as_deref(), Some("KB5000001"));
    }
}

#[test]
fn malformed_update_guid_braces_cannot_establish_installation() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_GUID;

    let mut bundle = single_install_event();
    bundle.events[0].message = None;
    for malformed in [
        "{aaaaaaaa-0000-0000-0000-000000000001",
        "aaaaaaaa-0000-0000-0000-000000000001}",
        "{{aaaaaaaa-0000-0000-0000-000000000001}",
        "{aaaaaaaa-0000-0000-0000-000000000001}}",
        "{{aaaaaaaa-0000-0000-0000-000000000001}}",
    ] {
        bundle.events[0].named_data = vec![IntuneNamedValue {
            name: NAMED_UPDATE_GUID.into(),
            value: malformed.into(),
        }];
        let chain = analyze_fixture(&bundle).update_chain;
        assert!(chain.transactions.is_empty(), "{malformed}");
        assert_eq!(chain.unkeyed_observations.len(), 1, "{malformed}");
        assert_ne!(chain.state, UpdateChainState::Installed, "{malformed}");
    }
}

#[test]
fn ambiguous_message_articles_cannot_establish_an_installation() {
    let mut bundle = single_install_event();
    bundle.events[0].named_data.clear();
    bundle.events[0].message = Some("Update KB5000001 (kb5000001)".into());
    let control = analyze_fixture(&bundle).update_chain;
    assert_eq!(control.state, UpdateChainState::Installed);
    assert_eq!(control.transactions.len(), 1);
    assert_eq!(
        control.transactions[0].key.kb_article.as_deref(),
        Some("KB5000001")
    );

    for articles in ["KB5000001, KB5000002", "KB5000002, KB5000001"] {
        bundle.events[0].message = Some(format!("Cumulative update ({articles})"));
        let snapshot = analyze_fixture(&bundle);
        let chain = &snapshot.update_chain;
        assert!(chain.transactions.is_empty(), "{articles}");
        assert_eq!(chain.unkeyed_observations.len(), 1);
        assert_ne!(chain.state, UpdateChainState::Installed);
        assert!(!snapshot
            .findings
            .iter()
            .any(|finding| finding.finding_id.contains("/installed/")));
    }
}

#[test]
fn a_message_kb_cannot_override_the_named_update_title() {
    use cmtraceopen_parser::intune::device::windows::updates::NAMED_UPDATE_TITLE;

    let mut bundle = single_install_event();
    bundle.events[0].named_data = vec![IntuneNamedValue {
        name: NAMED_UPDATE_TITLE.into(),
        value: "KB5000001".into(),
    }];
    bundle.events[0].message = Some("KB5000003".into());
    let chain = analyze_fixture(&bundle).update_chain;
    assert!(!chain.transactions.iter().any(|tx| {
        tx.state == UpdateTransactionState::Installed
            && tx.key.kb_article.as_deref() == Some("KB5000003")
    }));
}

#[test]
fn a_capped_mdm_record_cannot_establish_applied_policy() {
    let scenario = "reboot-pending";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle.events.retain(|event| event.event_id == 814);
    assert_eq!(bundle.events.len(), 1);
    bundle.setting_reports.clear();
    bundle.registry_facts.clear();
    assert_eq!(
        analyze_fixture(&bundle).policy_chain.state,
        PolicyChainState::Applied
    );

    bundle.events[0].context.access_state = IntuneAccessState::Capped;
    let snapshot = analyze_fixture(&bundle);
    assert_eq!(snapshot.policy_chain.state, PolicyChainState::NotObserved);
    assert_eq!(snapshot.input_coverage.unusable_records, 1);
}

#[test]
fn reversing_capped_client_records_preserves_the_serialized_snapshot() {
    let scenario = "reboot-pending";
    let manifest = load_json(&scenario_root(scenario).join("manifest.json"));
    let mut bundle = build_bundle(scenario, &manifest);
    bundle
        .events
        .retain(|event| matches!(event.event_id, 19 | 21));
    for event in &mut bundle.events {
        event.context.access_state = IntuneAccessState::Capped;
    }
    let forward = analyze_fixture(&bundle);
    assert_eq!(forward.input_coverage.unusable_evidence.len(), 2);
    bundle.events.reverse();
    let reversed = analyze_fixture(&bundle);
    assert_eq!(
        serde_json::to_string(&forward).unwrap(),
        serde_json::to_string(&reversed).unwrap()
    );
}

#[test]
fn unkeyed_reading_preserves_the_original_activity_id() {
    let mut bundle = single_install_event();
    let event = &mut bundle.events[0];
    let email = "fixture.owner@example.invalid";
    event.named_data.clear();
    event.message = None;
    event.activity_id = Some(email.into());
    let snapshot = analyze_fixture(&bundle);
    let reading = &snapshot.update_chain.unkeyed_observations[0];
    assert_eq!(reading.activity_id.as_deref(), Some(email));
}
