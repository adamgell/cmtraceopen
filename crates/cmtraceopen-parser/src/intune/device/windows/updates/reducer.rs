//! Reduction of classified observations into one immutable [`UpdateSnapshot`].
//!
//! The reducer builds the two chains independently and only afterwards asks
//! whether anything defensible connects them. That order is deliberate: a
//! reducer that built one combined timeline would have to *un*-merge policy and
//! update facts to answer "did Intune deliver the setting?" separately from "did
//! Windows install the update?", and un-merging is where the conflation bug of
//! issue #365 would reappear.
//!
//! Nothing here reads a clock, a file, or a registry. Every input arrives in the
//! bundle.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::intune::common::RecordedInstant;
use crate::intune::evidence::{
    IntuneAccessState, IntuneArtifactCoverage, IntuneArtifactStatus, IntuneEvidenceRef,
    IntuneFindingConfidence, IntuneObservationContext, IntuneParseState, IntuneSensitivity,
    IntuneTimestampKind,
};

use super::models::*;
use super::rules::derive_findings;
use super::sources::{
    classify_event, classify_registry_fact, classify_setting_report, read_supplemental,
    workload_owner_from, EventClassification, UPDATE_SERVICE_URL_VALUE, USE_WU_SERVER_VALUE,
    WINDOWS_UPDATE_CLIENT_PROVIDER, WSUS_SERVER_VALUE,
};

/// Reduce one evidence bundle into a snapshot, findings included.
pub fn reduce_bundle(
    bundle: &UpdateEvidenceBundle,
    coverage: Vec<IntuneArtifactCoverage>,
) -> UpdateSnapshot {
    let mut input_coverage = UpdateInputCoverage::default();
    let mut policy_observations = Vec::new();
    let mut update_observations = Vec::new();
    let mut invalid_client_sources = Vec::new();
    let mut unknown_providers = BTreeSet::new();
    let mut unmapped_ids = BTreeSet::new();
    let mut client_record_gap = false;
    let mut excluded_install_failures = Vec::new();
    let mut excluded_scan_failures = Vec::new();
    let mut record_blocker = |failure: &UpdateObservation| {
        let Some(key) = super::sources::failure_identity(failure) else {
            return;
        };
        excluded_install_failures.push((
            key,
            InstallFailure {
                at: context_instant(&failure.context),
                activity_id: failure.activity_id.clone(),
            },
        ));
    };

    for event in &bundle.events {
        let is_client = event
            .provider
            .eq_ignore_ascii_case(WINDOWS_UPDATE_CLIENT_PROVIDER);
        if !record_can_be_read(&event.context) {
            client_record_gap |= is_client;
            // A recognized failure can block success without becoming a reading.
            // The client classifier owns template precedence and adapter admission.
            if is_client {
                if let Some(failure) = super::sources::classify_update_client_event(event) {
                    match (failure.phase, failure.outcome) {
                        (UpdatePhase::Install | UpdatePhase::Download, UpdateOutcome::Failed) => {
                            record_blocker(&failure);
                        }
                        (UpdatePhase::Scan, UpdateOutcome::Failed) => {
                            excluded_scan_failures.push(failure);
                        }
                        _ => {}
                    }
                }
            }
            exclude_unreadable(&mut input_coverage, &event.context);
            continue;
        }
        match classify_event(event) {
            EventClassification::Policy(observation) => policy_observations.push(*observation),
            EventClassification::Update(observation) => {
                if is_client_execution_failure(&observation) && !observation.key.is_identified() {
                    record_blocker(&observation);
                }
                if observation.source.is_none() {
                    if let Err(issue) = super::sources::client_service_source(event) {
                        invalid_client_sources.push((observation.phase, &event.context, issue));
                    }
                }
                update_observations.push(*observation);
            }
            EventClassification::ConflictingMdmFields => {
                let evidence = &event.context.evidence_ref;
                input_coverage.evidence.push(evidence.clone());
                input_coverage
                    .conflicting_mdm_evidence
                    .insert(evidence.clone());
            }
            EventClassification::UnmappedEventId(event_id) => {
                client_record_gap |= is_client;
                input_coverage.unmapped_event_ids += 1;
                unmapped_ids.insert(event_id);
                input_coverage
                    .evidence
                    .push(event.context.evidence_ref.clone());
            }
            EventClassification::UnknownProvider(provider) => {
                input_coverage.unknown_provider_events += 1;
                unknown_providers.insert(
                    if event.context.sensitivity == IntuneSensitivity::Restricted {
                        "[redacted]".to_owned()
                    } else {
                        provider
                    },
                );
                input_coverage
                    .evidence
                    .push(event.context.evidence_ref.clone());
            }
            EventClassification::OutOfScope => {}
        }
    }

    use crate::intune::normalized::NormalizedSettingOutcome;

    let mut excluded_policy_failures = Vec::new();
    for report in &bundle.setting_reports {
        if record_can_be_read(&report.context) {
            let Some(observation) = classify_setting_report(report) else {
                continue;
            };
            let disputed = report.outcome == NormalizedSettingOutcome::Applied
                && observation.signal == PolicySignal::Informational;
            policy_observations.push(observation);
            if !disputed {
                continue;
            }
        } else {
            exclude_unreadable(&mut input_coverage, &report.context);
        }

        // Excluded failures, excluded Conflict selectors and disputed or unreadable
        // Applied selectors can veto a matching success by identity and timestamp.
        let Some(node) = report
            .setting_uri
            .as_deref()
            .or(report.setting_id.as_deref())
        else {
            continue;
        };
        if !super::sources::is_update_policy_node(node) {
            continue;
        }
        let signal = match report.outcome {
            NormalizedSettingOutcome::Failed => PolicySignal::DeliveryFailed,
            NormalizedSettingOutcome::Applied | NormalizedSettingOutcome::Conflict
                if super::sources::is_source_selector(node) =>
            {
                PolicySignal::Informational
            }
            _ => continue,
        };
        excluded_policy_failures.push(PolicyObservation {
            context: report.context.clone(),
            signal,
            setting_uri: report.setting_uri.clone(),
            setting_id: report.setting_id.clone(),
            policy_id: report.policy_id.clone(),
            value: None,
            error: None,
            event_id: None,
            source: None,
            named_data: Vec::new(),
        });
    }
    let mut invalid_registry_selectors = Vec::new();
    for fact in &bundle.registry_facts {
        if !record_can_be_read(&fact.context) {
            exclude_unreadable(&mut input_coverage, &fact.context);
        } else if let Some(observation) = classify_registry_fact(fact) {
            policy_observations.push(observation);
            continue;
        }
        // An unreadable selector can dispute an older choice using provenance alone.
        if let Some((key, name)) = super::sources::machine_registry(&fact.context)
            .and_then(super::sources::registry_selector)
        {
            invalid_registry_selectors.push((key, name, &fact.context));
        }
    }
    for log in &bundle.supplemental_logs {
        // The log context describes the file. Complete lines in a capped file
        // can still corroborate a client observation.
        if log.context.parse_state != IntuneParseState::Parsed
            || !matches!(
                log.context.access_state,
                IntuneAccessState::Available | IntuneAccessState::Capped
            )
        {
            exclude_unreadable(&mut input_coverage, &log.context);
            continue;
        }
        let reading = read_supplemental(log);
        input_coverage.supplemental_parse_errors += reading.parse_errors;
        update_observations.extend(reading.observations);
    }

    for report in &bundle.service_reports {
        // The update chain skips unreadable reports. Count their exclusion here.
        if !record_can_be_read(&report.context) {
            exclude_unreadable(&mut input_coverage, &report.context);
        }
    }

    // Device facts arrive in one record. If that record could not be read, the
    // facts it carries are not evidence -- including the workload owner, which
    // decides whether an Intune update ring is in force at all.
    let device = match bundle.device.context.as_ref() {
        Some(context) if !record_can_be_read(context) => {
            exclude_unreadable(&mut input_coverage, context);
            UpdateDeviceFacts::default()
        }
        _ => bundle.device.clone(),
    };

    input_coverage.unmapped_event_id_list = unmapped_ids.into_iter().collect();
    input_coverage.unknown_providers = unknown_providers.into_iter().collect();
    input_coverage.extraction_profile = bundle.extraction_profile.clone();
    input_coverage.extraction_profile_unsupported = bundle
        .extraction_profile
        .as_deref()
        .is_some_and(|profile| !profile.eq_ignore_ascii_case(UPDATES_EXTRACTION_PROFILE));
    sort_evidence(&mut input_coverage.evidence);
    sort_evidence(&mut input_coverage.unusable_evidence);

    let mut snapshot = UpdateSnapshot {
        schema_version: INTUNE_WINDOWS_UPDATES_SCHEMA_VERSION,
        generated_at_utc: bundle.generated_at_utc.clone(),
        device,
        input_coverage,
        coverage,
        ..Default::default()
    };
    // Keep capture and gap evidence. Neither chain can interpret an unknown extraction.
    if !snapshot.input_coverage.profile_admitted() {
        if !policy_observations.is_empty()
            || snapshot.device.update_workload_owner.is_some()
            || workload_owner_from(&snapshot.device.named_data).is_some()
        {
            snapshot.policy_chain.state = PolicyChainState::InsufficientEvidence;
        }
        if !update_observations.is_empty() || !bundle.service_reports.is_empty() {
            snapshot.update_chain.state = UpdateChainState::InsufficientEvidence;
        }
        snapshot.findings = derive_findings(&snapshot);
        return snapshot;
    }

    // Both chains read their readings in canonical order, never in the order
    // the caller happened to list the artifacts in.
    sort_policy_readings(&mut policy_observations);
    sort_readings(&mut update_observations);

    // The policy chain needs the update client's own scanned service id to
    // complete its source assessment, and nothing else. Passing only the
    // client-backed observations keeps a supplemental CBS or DISM line from
    // ever influencing a policy conclusion.
    let client_observations: Vec<UpdateObservation> = update_observations
        .iter()
        .filter(|observation| observation.is_update_client_evidence())
        .cloned()
        .collect();

    snapshot.policy_chain = build_policy_chain(
        &snapshot.device,
        &policy_observations,
        &client_observations,
        &invalid_client_sources,
        &excluded_policy_failures,
        &invalid_registry_selectors,
    );
    snapshot.update_chain = build_update_chain(
        bundle,
        update_observations,
        excluded_install_failures,
        excluded_scan_failures,
        client_record_gap,
    );
    snapshot.linkage = link_chains(&snapshot.policy_chain);
    snapshot.findings = derive_findings(&snapshot);
    snapshot
}

/// Whether a captured record may become evidence.
///
/// A record the adapter could not parse, or could not read at all, is a coverage
/// state rather than a reading. Classifying it anyway is what let a malformed,
/// access-denied install establish an `Installed` transaction at High confidence
/// in an earlier revision of this leaf.
///
/// A cap on an individual record leaves only coverage evidence. A complete
/// record from a capped artifact remains usable.
fn record_can_be_read(context: &IntuneObservationContext) -> bool {
    context.parse_state == IntuneParseState::Parsed
        && context.access_state == IntuneAccessState::Available
}

/// Count an excluded record and keep its reference, so the exclusion shows up
/// in the snapshot rather than looking like evidence that was never captured.
fn exclude_unreadable(coverage: &mut UpdateInputCoverage, context: &IntuneObservationContext) {
    coverage.unusable_records += 1;
    coverage
        .unusable_evidence
        .push(context.evidence_ref.clone());
}

/// Sort and deduplicate evidence so a snapshot never depends on input order.
fn sort_evidence(evidence: &mut Vec<IntuneEvidenceRef>) {
    evidence.sort();
    evidence.dedup();
}

/// Put the readings of one pass in their canonical order.
///
/// The terminal state is the *last* decisive reading, so "last" has to mean
/// last in time. Ordering by the record's own timestamp, instead of trusting
/// the order a caller listed artifacts in, is what makes a snapshot a function
/// of the evidence rather than of the collection order.
///
/// A reading with no usable timestamp sorts first. That is not cosmetic: an
/// unplaceable reading must not become the terminal one merely because it was
/// handed over last, and an earlier revision of this leaf did exactly that --
/// reversing one bundle changed a transaction's state and which scan source was
/// selected.
fn sort_readings(readings: &mut [UpdateObservation]) {
    readings.sort_by(|left, right| {
        compare_contexts(&left.context, &right.context)
            .then_with(|| left.phase.cmp(&right.phase))
            .then_with(|| left.outcome.cmp(&right.outcome))
    });
}

/// Canonical order lets each source selector resolve its latest instant independently.
fn sort_policy_readings(readings: &mut [PolicyObservation]) {
    readings.sort_by(|left, right| {
        compare_contexts(&left.context, &right.context)
            .then_with(|| left.signal.cmp(&right.signal))
            .then_with(|| left.setting_uri.cmp(&right.setting_uri))
            .then_with(|| left.setting_id.cmp(&right.setting_id))
            .then_with(|| left.policy_id.cmp(&right.policy_id))
            .then_with(|| left.event_id.cmp(&right.event_id))
    });
}

/// Order two readings by the record they came from.
///
/// One rule for both chains, so "which record comes first" has a single
/// definition. Ties break on the evidence pointer, then the line, then the
/// record number, so two runs over the same bytes agree even when two records
/// share an instant.
fn compare_contexts(left: &IntuneObservationContext, right: &IntuneObservationContext) -> Ordering {
    context_instant(left)
        .cmp(&context_instant(right))
        .then_with(|| left.evidence_ref.cmp(&right.evidence_ref))
        .then_with(|| {
            left.provenance
                .line_number
                .cmp(&right.provenance.line_number)
        })
        .then_with(|| {
            left.provenance
                .record_number
                .cmp(&right.provenance.record_number)
        })
}

/// The instant a reading places itself at, or `None` when it cannot be placed.
///
/// A timestamp the adapter marked invalid counts as unplaceable, which is the
/// same reading `phase_order` takes of it.
///
/// `pub(super)` so the findings pass can ask the same question about a reading
/// rather than inventing a second answer to it.
pub(super) fn context_instant(context: &IntuneObservationContext) -> Option<RecordedInstant> {
    let timestamp = context.source_timestamp.as_ref()?;
    if timestamp.kind == IntuneTimestampKind::Invalid {
        return None;
    }
    RecordedInstant::parse_normalized_utc(timestamp.normalized_utc.as_deref()?)
}

// ── Policy chain ────────────────────────────────────────────────────────────

fn build_policy_chain(
    device: &UpdateDeviceFacts,
    observations: &[PolicyObservation],
    client_observations: &[UpdateObservation],
    invalid_client_sources: &[(
        UpdatePhase,
        &IntuneObservationContext,
        super::sources::ServiceGuidIssue,
    )],
    excluded_policy_failures: &[PolicyObservation],
    invalid_registry_selectors: &[(&str, &str, &IntuneObservationContext)],
) -> PolicyChain {
    let workload_owner = device
        .update_workload_owner
        .clone()
        .or_else(|| workload_owner_from(&device.named_data))
        .unwrap_or_default();

    let conflicts = collect_conflicts(observations);
    let effective_source = assess_effective_source(
        device,
        observations,
        client_observations,
        invalid_client_sources,
        excluded_policy_failures,
        invalid_registry_selectors,
    );

    let mut evidence: Vec<IntuneEvidenceRef> = observations
        .iter()
        .map(|observation| observation.context.evidence_ref.clone())
        .collect();
    sort_evidence(&mut evidence);

    let state = policy_state(
        &workload_owner,
        observations,
        &conflicts,
        excluded_policy_failures,
    );
    let confidence = match state {
        PolicyChainState::NotObserved | PolicyChainState::InsufficientEvidence => {
            IntuneFindingConfidence::Low
        }
        PolicyChainState::NotOwnedByIntune => {
            if device.update_workload_owner.is_some() {
                IntuneFindingConfidence::High
            } else {
                IntuneFindingConfidence::Medium
            }
        }
        _ => IntuneFindingConfidence::High,
    };

    PolicyChain {
        state,
        workload_owner,
        effective_source,
        observations: observations.to_vec(),
        conflicts,
        evidence,
        confidence,
    }
}

pub(super) struct PolicyDelivery<'a> {
    pub(super) failed: Vec<&'a PolicyObservation>,
    pub(super) applied: Vec<&'a PolicyObservation>,
    unresolved: bool,
}

fn policy_source_key(raw: &str) -> Option<String> {
    let policy = raw.trim();
    match super::sources::guid_body(policy) {
        Some(_) => super::sources::nonzero_guid_body(policy).map(str::to_ascii_lowercase),
        None if !policy.is_empty() => Some(policy.to_owned()),
        None => None,
    }
}

/// Only setting reports name the policy being retried. An MDM enrollment
/// may issue independent commands against the same setting.
fn delivery_key(reading: &PolicyObservation) -> Option<(String, String, String)> {
    if reading.event_id.is_some() {
        return None;
    }
    let policy = policy_source_key(reading.policy_id.as_deref()?)?;
    let normalize = |value: Option<&str>| value.unwrap_or_default().trim().to_ascii_lowercase();
    let uri = normalize(reading.setting_uri.as_deref());
    let id = normalize(reading.setting_id.as_deref());
    let concrete = |name: &str| {
        let name = name.trim_end_matches('/');
        !matches!(name, "" | "update" | "area=update") && !name.ends_with("/update")
    };
    if concrete(&uri) {
        Some((policy, uri, String::new()))
    } else if concrete(&id) {
        Some((policy, String::new(), id))
    } else {
        None
    }
}

/// Select delivery evidence without removing history from the public chain.
/// Only a strictly earlier, dated opponent can be superseded.
pub(super) fn policy_delivery(observations: &[PolicyObservation]) -> PolicyDelivery<'_> {
    let mut groups = BTreeMap::new();
    let mut current = Vec::new();
    let mut unresolved = false;
    for reading in observations {
        if !matches!(
            reading.signal,
            PolicySignal::Applied | PolicySignal::DeliveryFailed
        ) {
            continue;
        }
        let Some(key) = delivery_key(reading) else {
            // A reading without a complete identity cannot clear another record.
            current.push(reading);
            continue;
        };
        groups
            .entry(key)
            .or_insert_with(Vec::new)
            .push((context_instant(&reading.context), reading));
    }
    for group in groups.into_values() {
        let Some((latest, candidate)) = group.iter().copied().max_by_key(|(at, _)| *at) else {
            continue;
        };
        if group.iter().any(|(at, reading)| {
            (at.is_none() || *at == latest) && reading.signal != candidate.signal
        }) {
            unresolved = true;
            continue;
        }
        current.extend(
            group
                .into_iter()
                .filter_map(|(at, reading)| (at == latest).then_some(reading)),
        );
    }
    let (failed, applied) = current
        .into_iter()
        .partition(|reading| reading.signal == PolicySignal::DeliveryFailed);
    PolicyDelivery {
        failed,
        applied,
        unresolved,
    }
}

/// Terminal reading of the policy chain.
///
/// Ownership outranks everything: if Configuration Manager owns the update
/// workload, an Intune update ring is not in force regardless of how cleanly it
/// was delivered, and reporting "applied" would be actively misleading.
fn policy_state(
    owner: &UpdateWorkloadOwner,
    observations: &[PolicyObservation],
    conflicts: &[PolicyConflict],
    excluded_policy_failures: &[PolicyObservation],
) -> PolicyChainState {
    if owner == &UpdateWorkloadOwner::ConfigurationManager {
        return PolicyChainState::NotOwnedByIntune;
    }
    if observations.is_empty() {
        return PolicyChainState::NotObserved;
    }
    let has = |signal: PolicySignal| {
        observations
            .iter()
            .any(|observation| observation.signal == signal)
    };
    let mut delivery = policy_delivery(observations);
    if !excluded_policy_failures.is_empty() {
        // All selected successes for one report key share its latest instant.
        let applied: BTreeMap<_, _> = delivery
            .applied
            .iter()
            .filter_map(|reading| Some((delivery_key(reading)?, context_instant(&reading.context))))
            .collect();
        delivery.unresolved |= excluded_policy_failures.iter().any(|failure| {
            let Some(at) = delivery_key(failure).and_then(|key| applied.get(&key)) else {
                return false;
            };
            !matches!(
                (context_instant(&failure.context), *at),
                (Some(excluded), Some(success)) if excluded < success
            )
        });
    }

    if !delivery.failed.is_empty() {
        PolicyChainState::DeliveryFailed
    } else if !conflicts.is_empty() {
        PolicyChainState::Conflicted
    } else if has(PolicySignal::UnsupportedValue) {
        PolicyChainState::UnsupportedValue
    } else if !delivery.unresolved && !delivery.applied.is_empty() && !has(PolicySignal::Conflict) {
        PolicyChainState::Applied
    } else {
        PolicyChainState::InsufficientEvidence
    }
}

fn agreed_policy_winner(observation: &PolicyObservation) -> Option<String> {
    use super::sources::NAMED_WINNING_POLICY_ID;

    let mut winners = observation
        .named_data
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case(NAMED_WINNING_POLICY_ID))
        .map(|field| field.value.as_str());
    let mut chosen = winners.next()?;
    let key = policy_source_key(chosen)?;
    for other in winners {
        if policy_source_key(other)? != key {
            return None;
        }
        // Keep an original spelling independent of field order.
        chosen = chosen.min(other);
    }
    Some(chosen.to_owned())
}

/// A conflict needs two *named* sources for one node.
///
/// A conflict row that names only one policy id is retained as an observation
/// but does not become a `PolicyConflict`: naming a single contender as a
/// conflict gives an administrator nothing to reconcile.
fn collect_conflicts(observations: &[PolicyObservation]) -> Vec<PolicyConflict> {
    let mut nodes: Vec<(String, Vec<String>, Vec<IntuneEvidenceRef>)> = Vec::new();

    for observation in observations {
        if observation.signal != PolicySignal::Conflict {
            continue;
        }
        let Some(node) = observation
            .setting_uri
            .clone()
            .or_else(|| observation.setting_id.clone())
        else {
            continue;
        };

        let mut ids = Vec::new();
        if let Some(policy_id) = &observation.policy_id {
            ids.push(policy_id.clone());
        }
        if let Some(winner) = agreed_policy_winner(observation) {
            ids.push(winner);
        }

        // Canonical observation order supplies a stable original spelling for display.
        match nodes
            .iter_mut()
            .find(|(existing, _, _)| existing.trim().eq_ignore_ascii_case(node.trim()))
        {
            Some((_, existing_ids, evidence)) => {
                existing_ids.extend(ids);
                evidence.push(observation.context.evidence_ref.clone());
            }
            None => nodes.push((node, ids, vec![observation.context.evidence_ref.clone()])),
        }
    }

    let mut conflicts: Vec<PolicyConflict> = nodes
        .into_iter()
        .filter_map(|(node, mut policy_ids, mut evidence)| {
            let mut seen = BTreeSet::new();
            policy_ids.retain(|id| policy_source_key(id).is_some_and(|key| seen.insert(key)));
            if policy_ids.len() < 2 {
                return None;
            }
            policy_ids.sort();
            sort_evidence(&mut evidence);
            Some(PolicyConflict {
                node,
                policy_ids,
                evidence,
            })
        })
        .collect();
    conflicts.sort_by(|left, right| left.node.cmp(&right.node));
    conflicts
}

/// Observations arrive in canonical order, with undated readings grouped first.
#[derive(Default)]
struct LatestSource {
    seen: bool,
    instant: Option<RecordedInstant>,
    source: Option<UpdateSource>,
}

impl LatestSource {
    fn observe(&mut self, context: &IntuneObservationContext, source: &UpdateSource) {
        let instant = context_instant(context);
        if !self.seen || instant != self.instant {
            self.seen = true;
            self.instant = instant;
            self.source = Some(source.clone());
        } else if self
            .source
            .as_ref()
            .is_some_and(|prior| !sources_agree(prior, source))
        {
            self.source = None;
        }
    }

    // A dispute supplies no source. Only a strictly later dated choice resolves it.
    fn dispute_selector(&mut self, context: &IntuneObservationContext) {
        let resolved = self
            .instant
            .zip(context_instant(context))
            .is_some_and(|(choice, dispute)| choice > dispute);
        if !resolved {
            self.source = None;
        }
    }

    // Conflicts are folded in after observations with a usable source.
    fn observe_conflict(&mut self, context: &IntuneObservationContext) {
        let instant = context_instant(context);
        if !self.seen || instant >= self.instant {
            self.seen = true;
            self.instant = instant;
            self.source = None;
        }
    }
}

/// Decide what source the device is *configured* for, and what it actually
/// scanned.
///
/// The configured decision follows the real precedence on a Windows device: a
/// WSUS server value only takes effect when `UseWUServer` turns it on, so
/// `UseWUServer=0` alongside a populated `WUServer` means the WSUS entry is
/// inert. Collapsing that to "WSUS is configured" would send an administrator
/// after a redirection that is not happening.
fn assess_effective_source(
    device: &UpdateDeviceFacts,
    policy_observations: &[PolicyObservation],
    update_observations: &[UpdateObservation],
    invalid_client_sources: &[(
        UpdatePhase,
        &IntuneObservationContext,
        super::sources::ServiceGuidIssue,
    )],
    excluded_policy_failures: &[PolicyObservation],
    invalid_registry_selectors: &[(&str, &str, &IntuneObservationContext)],
) -> EffectiveSourceAssessment {
    let mut configured_evidence = Vec::new();
    let mut use_wu_server = LatestSource::default();
    let mut policy_driven = BTreeMap::<String, LatestSource>::new();
    let mut service_url = LatestSource::default();
    let mut service_urls = Vec::new();

    for observation in policy_observations {
        if !matches!(
            observation.signal,
            PolicySignal::Applied | PolicySignal::EffectiveSource
        ) {
            continue;
        }
        let Some(source) = &observation.source else {
            continue;
        };
        let setting = observation.setting_id.as_deref().unwrap_or_default();
        let registry_value = |name: &str| {
            observation.signal == PolicySignal::EffectiveSource
                && setting.eq_ignore_ascii_case(name)
        };
        if registry_value(UPDATE_SERVICE_URL_VALUE) {
            let previous = service_url.instant;
            service_url.observe(&observation.context, source);
            if previous != service_url.instant {
                service_urls.clear();
            }
            service_urls.push(observation.context.evidence_ref.clone());
            continue;
        }
        if registry_value(USE_WU_SERVER_VALUE) {
            use_wu_server.observe(&observation.context, source);
        } else if !registry_value(WSUS_SERVER_VALUE) {
            let node = observation.setting_uri.as_deref().unwrap_or(setting);
            policy_driven
                .entry(node.trim().trim_start_matches('\\').to_ascii_lowercase())
                .or_default()
                .observe(&observation.context, source);
        }
        configured_evidence.push(observation.context.evidence_ref.clone());
    }
    // Only a strictly later dated choice resolves a dispute on this selector.
    let disputes = policy_observations.iter().filter(|observation| {
        matches!(
            observation.signal,
            PolicySignal::Conflict | PolicySignal::DeliveryFailed | PolicySignal::UnsupportedValue
        ) || (observation.signal == PolicySignal::Applied
            && observation.event_id.is_none()
            && observation.source.is_none())
    });
    // Private vetoes supply neither a source nor a citation.
    for observation in disputes.chain(excluded_policy_failures) {
        let node = observation
            .setting_uri
            .as_deref()
            .or(observation.setting_id.as_deref());
        let Some(selector) = node.and_then(|n| {
            policy_driven.get_mut(&n.trim().trim_start_matches('\\').to_ascii_lowercase())
        }) else {
            continue;
        };
        selector.dispute_selector(&observation.context);
    }
    for &(key, name, context) in invalid_registry_selectors {
        if name.eq_ignore_ascii_case(USE_WU_SERVER_VALUE) {
            use_wu_server.dispute_selector(context);
        } else if name.eq_ignore_ascii_case(UPDATE_SERVICE_URL_VALUE) {
            service_url.dispute_selector(context);
        } else if let Some(selector) =
            policy_driven.get_mut(&format!("{key}\\{name}").to_ascii_lowercase())
        {
            selector.dispute_selector(context);
        }
    }
    let configured = match use_wu_server.source {
        None if use_wu_server.seen => None,
        Some(UpdateSource::Wsus) => Some(UpdateSource::Wsus),
        fallback if policy_driven.is_empty() => fallback,
        _ => {
            // A newer reading of one policy says nothing about a different policy.
            let mut selectors = policy_driven.into_values();
            let first = selectors.next().and_then(|selector| selector.source);
            let agreed = first.filter(|source| {
                selectors.all(|selector| {
                    selector
                        .source
                        .as_ref()
                        .is_some_and(|other| sources_agree(source, other))
                })
            });
            match agreed {
                Some(UpdateSource::Wsus) if service_url.source.is_none() => None,
                Some(UpdateSource::Wsus) => {
                    configured_evidence.extend(service_urls);
                    Some(UpdateSource::Wsus)
                }
                other => other,
            }
        }
    };
    sort_evidence(&mut configured_evidence);

    let mut scanned_evidence = Vec::new();
    let mut scans = LatestSource::default();
    let detection = |phase| matches!(phase, UpdatePhase::Scan | UpdatePhase::Applicability);
    let has_detection_source = update_observations
        .iter()
        .any(|reading| detection(reading.phase) && reading.source.is_some())
        || invalid_client_sources.iter().any(|(phase, _, issue)| {
            detection(*phase) && matches!(issue, super::sources::ServiceGuidIssue::Conflict)
        });
    // A malformed detection can invalidate an older detection but names no service itself.
    let counts_for_scan = |phase| {
        if has_detection_source {
            detection(phase)
        } else {
            phase == UpdatePhase::Install
        }
    };
    for observation in update_observations {
        if !counts_for_scan(observation.phase) {
            continue;
        }
        if let Some(source) = &observation.source {
            scans.observe(&observation.context, source);
            scanned_evidence.push(observation.context.evidence_ref.clone());
        }
    }
    for &(phase, context, issue) in invalid_client_sources {
        if counts_for_scan(phase) {
            scans.observe_conflict(context);
            // A malformed field invalidates a stale scan but names no service.
            if matches!(issue, super::sources::ServiceGuidIssue::Conflict) {
                scanned_evidence.push(context.evidence_ref.clone());
            }
        }
    }
    let scanned = scans.source;
    sort_evidence(&mut scanned_evidence);

    let expected = device.expected_update_source.clone();
    let effective = if scanned_evidence.is_empty() {
        configured.as_ref()
    } else {
        scanned.as_ref()
    };
    let matches_expectation = expected
        .as_ref()
        .zip(effective)
        .map(|(expected, effective)| sources_agree(expected, effective));

    EffectiveSourceAssessment {
        expected,
        configured,
        scanned_is_placed: scanned.is_some() && scans.instant.is_some(),
        scanned,
        matches_expectation,
        configured_evidence,
        scanned_evidence,
    }
}

/// Windows Update and Windows Update for Business scan the same service, so an
/// expectation of one is satisfied by the other. Unrecognized service GUIDs
/// compare without braces or case differences. Other pairs must match exactly.
fn sources_agree(expected: &UpdateSource, effective: &UpdateSource) -> bool {
    let service = |source: &UpdateSource| match source {
        UpdateSource::Unknown(raw) => super::sources::source_for_service_id(raw),
        _ => None,
    };
    let (left, right) = (service(expected), service(effective));
    let expected = left.as_ref().unwrap_or(expected);
    let effective = right.as_ref().unwrap_or(effective);
    if let (UpdateSource::Unknown(a), UpdateSource::Unknown(b)) = (expected, effective) {
        if let (Some(a), Some(b)) = (
            super::sources::nonzero_guid_body(a),
            super::sources::nonzero_guid_body(b),
        ) {
            return a.eq_ignore_ascii_case(b);
        }
    }
    let public_wu = |source: &UpdateSource| {
        matches!(
            source,
            UpdateSource::WindowsUpdate | UpdateSource::WindowsUpdateForBusiness
        )
    };
    expected == effective || (public_wu(expected) && public_wu(effective))
}

// ── Update chain ────────────────────────────────────────────────────────────

/// Complete a key only when all explicit matches agree. A missing field is
/// not permission to pick the first of several GUIDs, KBs or revisions.
fn agreed_key<'a>(
    key: &UpdateKey,
    candidates: impl Iterator<Item = &'a UpdateKey>,
) -> Option<UpdateKey> {
    if key.update_id.is_some() && key.kb_article.is_some() && key.revision.is_some() {
        return Some(key.clone());
    }
    let mut agreed = key.clone();
    for other in candidates.filter(|other| key.joins(other)) {
        if !agreed.joins(other) {
            return None;
        }
        agreed.absorb(other);
    }
    Some(agreed)
}

fn client_identities(observations: &[UpdateObservation]) -> BTreeMap<UpdateKey, UpdateKey> {
    let keys: BTreeSet<_> = observations
        .iter()
        .filter(|reading| reading.is_update_client_evidence() && reading.key.is_identified())
        .map(|reading| reading.key.clone())
        .collect();
    let paired = |key: &UpdateKey| key.update_id.is_some() && key.kb_article.is_some();
    // A revision on a partial reading cannot be given to both GUIDs sharing a KB.
    let donors: Vec<_> = keys
        .iter()
        .filter(|key| key.revision.is_some() && agreed_key(key, keys.iter()).is_some())
        .collect();
    let mut resolved = BTreeMap::new();
    for key in &keys {
        let identity = if paired(key) && key.revision.is_none() {
            agreed_key(key, donors.iter().copied()).unwrap_or_else(|| key.clone())
        } else {
            key.clone()
        };
        resolved.insert(key.clone(), identity);
    }
    let candidates: BTreeSet<_> = resolved.values().cloned().collect();
    for (key, identity) in &mut resolved {
        if paired(key) {
            continue;
        }
        let Some(agreed) = agreed_key(key, candidates.iter()) else {
            continue;
        };
        // A pair still lacking a revision cannot bridge readings from two
        // different revisions. Keep their explicit identities intact.
        if paired(&agreed) && agreed.revision.is_some() && !candidates.contains(&agreed) {
            continue;
        }
        *identity = agreed;
    }
    resolved
}

fn build_update_chain(
    bundle: &UpdateEvidenceBundle,
    observations: Vec<UpdateObservation>,
    excluded_install_failures: Vec<(UpdateKey, InstallFailure)>,
    excluded_scan_failures: Vec<UpdateObservation>,
    client_input_incomplete: bool,
) -> UpdateChain {
    let identities = client_identities(&observations);
    let clients: BTreeSet<_> = identities.values().cloned().collect();
    // An unresolved client still competes for a KB-only report. Count all
    // matches before checking whether the sole candidate is itself ambiguous.
    let mut targets = BTreeMap::new();
    let mut target = |key: &UpdateKey| {
        targets
            .entry(key.clone())
            .or_insert_with(|| {
                let mut matches = clients.iter().filter(|client| client.joins(key));
                let first = matches.next()?;
                if matches.next().is_some() {
                    return None;
                }
                agreed_key(first, clients.iter())?;
                Some(first.clone())
            })
            .clone()
    };
    // Resolve against readable clients only. An excluded record cannot donate
    // an identity, join by a message KB alone, or choose between revisions.
    let mut blockers: BTreeMap<UpdateKey, Vec<_>> = BTreeMap::new();
    for (failure, blocker) in excluded_install_failures {
        if failure.update_id.is_none() {
            if let Some(key) = target(&failure).filter(|key| key.revision == failure.revision) {
                blockers.entry(key).or_default().push(blocker);
            }
            continue;
        }
        // A revisionless reading cannot obscure an explicit revision match.
        let exact = failure.revision.as_ref().and_then(|revision| {
            if let Some(identity) = clients.get(&failure) {
                return Some(identity.clone());
            }
            let mut candidates = clients.iter().filter(|key| {
                key.update_id.is_some()
                    && key.revision.as_ref() == Some(revision)
                    && key.joins(&failure)
            });
            let first = candidates.next()?;
            candidates.next().is_none().then(|| first.clone())
        });
        if let Some(key) = exact.or_else(|| target(&failure).filter(|key| key.update_id.is_some()))
        {
            blockers.entry(key).or_default().push(blocker);
        }
    }
    let mut reports: BTreeMap<UpdateKey, Vec<&UpdateServiceReport>> = BTreeMap::new();
    let mut unmatched_reports = Vec::new();
    for report in &bundle.service_reports {
        if record_can_be_read(&report.context) {
            let key = target(&report.key).or_else(|| {
                let complete = |key: &UpdateKey| {
                    key.update_id.is_some() && key.kb_article.is_some() && key.revision.is_some()
                };
                if !complete(&report.key) {
                    return None;
                }
                let mut matches = clients
                    .iter()
                    .filter(|client| complete(client) && client.joins(&report.key));
                let exact = matches.next()?;
                matches.next().is_none().then(|| exact.clone())
            });
            if let Some(key) = key {
                reports.entry(key).or_default().push(report);
            } else {
                unmatched_reports.push(report.context.evidence_ref.clone());
            }
        }
    }

    let mut scans = device_level_signals(&observations);
    let mut buckets: BTreeMap<UpdateKey, Vec<UpdateObservation>> = BTreeMap::new();
    let mut unkeyed = Vec::new();
    // Iterate the already sorted readings, not the keys, to retain chronology.
    for observation in observations {
        if !observation.key.is_identified() {
            unkeyed.push(observation);
            continue;
        }
        let key = if observation.is_update_client_evidence() {
            identities[&observation.key].clone()
        } else if let Some(key) = target(&observation.key) {
            key
        } else if clients.contains(&observation.key) {
            unkeyed.push(observation);
            continue;
        } else {
            observation.key.clone()
        };
        buckets.entry(key).or_default().push(observation);
    }

    let mut keyed_scans: BTreeMap<_, _> = buckets
        .iter()
        .map(|(key, group)| (key.clone(), scan_signals(group, true)))
        .collect();
    let mut blocked = keyed_scans.values().any(|scope| scope.blocks_empty);
    for failure in excluded_scan_failures {
        // Excluded records can veto a zero, never establish a failure or donate an identity.
        let local = super::sources::failure_identity(&failure)
            .and_then(|key| target(&key))
            .and_then(|key| keyed_scans.get_mut(&key));
        let scope = local.as_deref().unwrap_or(&scans);
        let recovered = matches!(
            (context_instant(&failure.context), verified_scan_service(&failure)),
            (Some(at), service @ Some(_)) if scope.empty_at.or(scans.empty_at).is_some_and(|zero| at < zero)
                && scope.successes.get(&service).is_some_and(|retry| at < *retry)
                && (!has_update_scope(&failure) || local.is_some())
        );
        if !recovered {
            blocked = true;
            if let Some(scope) = local {
                scope.empty_at = None;
            }
        }
    }
    if blocked {
        scans.empty_at = None;
        scans.no_applicable_update = None;
    }
    let latest_empty = scans.empty_at;
    let current_empty = |group: &[UpdateObservation], reference: &IntuneEvidenceRef| {
        latest_empty.is_some()
            && group.iter().any(|reading| {
                reading.is_update_client_evidence()
                    && reading.outcome == UpdateOutcome::NotApplicable
                    && &reading.context.evidence_ref == reference
                    && context_instant(&reading.context) == latest_empty
            })
    };
    let mut transactions: Vec<UpdateTransaction> = buckets
        .into_iter()
        .map(|(key, group)| {
            let matched = reports.get(&key).map(Vec::as_slice).unwrap_or_default();
            let failures = blockers.get(&key).map(Vec::as_slice).unwrap_or_default();
            let scope = &keyed_scans[&key];
            let mut tx = build_transaction(key, &group, matched, failures, scope);
            tx.active_empty_detection = tx
                .active_empty_detection
                .filter(|reference| current_empty(&group, reference));
            tx
        })
        .collect();
    transactions.sort_by_key(|transaction| transaction.key.label());

    let device_signals = DeviceSignals {
        scans,
        restart_outcome: latest_restart_outcome(&unkeyed),
        placed_pending_restart: has_placed_pending_restart(&unkeyed),
        client_evidence_present: unkeyed
            .iter()
            .any(UpdateObservation::is_update_client_evidence),
    };
    let state = chain_state(&transactions, &device_signals);

    let reboot_pending = reboot_pending_flag(
        &transactions,
        &device_signals,
        &bundle.coverage,
        client_input_incomplete,
    );

    let mut evidence: Vec<IntuneEvidenceRef> = transactions
        .iter()
        .flat_map(|transaction| transaction.evidence.iter().cloned())
        .chain(unmatched_reports)
        .chain(
            unkeyed
                .iter()
                .map(|observation| observation.context.evidence_ref.clone()),
        )
        .collect();
    sort_evidence(&mut evidence);

    let active_unkeyed_scan = match state {
        UpdateChainState::ScanFailed => device_signals.scans.scan_failed,
        UpdateChainState::NoApplicableUpdate
            if !transactions
                .iter()
                .any(|tx| tx.active_empty_detection.is_some()) =>
        {
            device_signals.scans.no_applicable_update
        }
        _ => None,
    };
    UpdateChain {
        state,
        transactions,
        unkeyed_observations: unkeyed,
        active_unkeyed_scan,
        reboot_pending,
        evidence,
    }
}

struct DeviceSignals {
    scans: DeviceScans,
    restart_outcome: Option<UpdateOutcome>,
    placed_pending_restart: bool,
    client_evidence_present: bool,
}

struct DeviceScans {
    successes: BTreeMap<Option<String>, RecordedInstant>,
    empty_at: Option<RecordedInstant>,
    blocks_empty: bool,
    scan_failed: Option<IntuneEvidenceRef>,
    no_applicable_update: Option<IntuneEvidenceRef>,
}

fn device_level_signals(observations: &[UpdateObservation]) -> DeviceScans {
    scan_signals(observations, false)
}

// A positive count can contradict emptiness even when scan health is unknown.
fn positive_detection(reading: &UpdateObservation) -> bool {
    reading.phase == UpdatePhase::Scan
        && matches!(
            reading.outcome,
            UpdateOutcome::Succeeded | UpdateOutcome::Unknown
        )
        && super::sources::all_update_counts_positive(&reading.named_data)
}

fn has_update_scope(reading: &UpdateObservation) -> bool {
    use super::sources::{
        NAMED_KB_ARTICLE_IDS, NAMED_UPDATE_GUID, NAMED_UPDATE_REVISION, NAMED_UPDATE_TITLE,
    };
    reading.key.is_identified()
        || reading.named_data.iter().any(|field| {
            [
                NAMED_UPDATE_GUID,
                NAMED_KB_ARTICLE_IDS,
                NAMED_UPDATE_REVISION,
                NAMED_UPDATE_TITLE,
            ]
            .iter()
            .any(|name| field.name.eq_ignore_ascii_case(name))
        })
}

fn verified_scan_service(reading: &UpdateObservation) -> Option<String> {
    use super::sources::{nonzero_guid_body, NAMED_SERVICE_GUID};
    // The classifier checks the client template and agreement of every copy.
    reading.source.as_ref()?;
    let field = reading
        .named_data
        .iter()
        .find(|v| v.name.eq_ignore_ascii_case(NAMED_SERVICE_GUID))?;
    nonzero_guid_body(field.value.trim()).map(str::to_ascii_lowercase)
}

/// Compare ordered client readings before keyed phases lose their times.
/// A count describes applicability. A successful scan also establishes health
/// for its own service, even when the count cannot be read.
fn scan_signals(observations: &[UpdateObservation], within_transaction: bool) -> DeviceScans {
    use super::sources::{agreed_update_count, NAMED_SERVICE_GUID};

    let mut failures = BTreeMap::new();
    let mut unresolved_failure = None;
    let mut successes = BTreeMap::new();
    let mut undated_successes = BTreeSet::new();
    let mut pending_positive = BTreeMap::new();
    let mut empty_at = None;
    let mut unkeyed_empty = None;
    let mut contrary = None;
    let mut unplaced_contrary = false;
    for reading in observations
        .iter()
        .filter(|r| r.is_update_client_evidence())
    {
        let unkeyed = !reading.key.is_identified();
        // Losing an adapter's supplied update identity cannot broaden its scope.
        let unresolved_scope = unkeyed && reading.event_id != Some(26) && has_update_scope(reading);
        let failed = reading.phase == UpdatePhase::Scan && reading.outcome == UpdateOutcome::Failed;
        let succeeded = !unresolved_scope
            && reading.phase == UpdatePhase::Scan
            && reading.outcome == UpdateOutcome::Succeeded;
        let empty = matches!(
            reading.phase,
            UpdatePhase::Scan | UpdatePhase::Applicability
        ) && reading.outcome == UpdateOutcome::NotApplicable
            && !unresolved_scope
            && (unkeyed || reading.event_id == Some(26))
            && agreed_update_count(&reading.named_data) == Some(0);
        let positive = positive_detection(reading);
        if !failed && !succeeded && !empty && !positive {
            continue;
        }
        let opposes_empty = failed || positive;
        let in_scope = within_transaction || unkeyed;
        let service = verified_scan_service(reading);
        // Only genuinely absent fields may share the unnamed service history.
        let invalid_service = service.is_none()
            && reading
                .named_data
                .iter()
                .any(|field| field.name.eq_ignore_ascii_case(NAMED_SERVICE_GUID));
        let service_success =
            (succeeded || empty) && !invalid_service && (in_scope || service.is_some());
        let Some(at) = context_instant(&reading.context) else {
            unplaced_contrary |= opposes_empty;
            if service_success {
                undated_successes.insert(service);
            }
            continue;
        };
        let reference = &reading.context.evidence_ref;
        if opposes_empty {
            contrary = Some(at);
        } else if empty {
            empty_at = Some(at);
            if unkeyed {
                unkeyed_empty = Some((at, reference));
            }
        }

        // A service match alone cannot resolve a failure whose supplied
        // update identity is disputed.
        if (failed && unresolved_scope) || invalid_service {
            // A positive event 26 with an unverifiable service cannot be
            // placed on a service timeline for a later zero to resolve.
            unplaced_contrary |= positive && reading.event_id == Some(26);
            if failed && in_scope {
                unresolved_failure = Some((at, reference));
            }
            continue;
        }
        if let Some(id) = &service {
            if positive {
                pending_positive.insert(id.clone(), at);
            } else if empty && pending_positive.get(id).is_some_and(|prior| *prior < at) {
                pending_positive.remove(id);
            }
        }
        if failed {
            if in_scope {
                failures.insert(service, (at, reference));
            }
        } else if service_success {
            successes.insert(service, at);
        }
    }

    // A tie proves neither failure nor recovery. Only a strictly later
    // success on the same service permits an empty device conclusion.
    let blocks_empty = unresolved_failure.is_some()
        || failures
            .iter()
            .any(|(service, (at, _))| Some(at) >= successes.get(service));
    // An undated success disputes a current failure but cannot establish recovery.
    let scan_failed = failures
        .into_iter()
        .filter(|(service, _)| !undated_successes.contains(service))
        .filter_map(|(service, (at, reference))| {
            (Some(&at) > successes.get(&service)).then_some((at, reference))
        })
        .chain(unresolved_failure)
        .max()
        .map(|(_, reference)| reference.clone());
    let empty_at = empty_at.filter(|at| {
        pending_positive.is_empty() && !unplaced_contrary && !blocks_empty && Some(*at) > contrary
    });
    let no_applicable_update = unkeyed_empty
        .filter(|(at, _)| Some(*at) == empty_at)
        .map(|(_, reference)| reference.clone());
    DeviceScans {
        successes,
        empty_at,
        blocks_empty,
        scan_failed,
        no_applicable_update,
    }
}

fn is_client_execution_failure(reading: &UpdateObservation) -> bool {
    reading.is_update_client_evidence()
        && matches!(reading.phase, UpdatePhase::Install | UpdatePhase::Download)
        && reading.outcome == UpdateOutcome::Failed
}

fn is_client_install(reading: &UpdateObservation, outcome: UpdateOutcome) -> bool {
    reading.is_update_client_evidence()
        && reading.phase == UpdatePhase::Install
        && reading.outcome == outcome
}

struct InstallFailure {
    at: Option<RecordedInstant>,
    activity_id: Option<String>,
}

fn install_failures_cleared(
    observations: &[UpdateObservation],
    excluded_failures: &[InstallFailure],
) -> bool {
    let excluded = excluded_failures
        .iter()
        .map(|failure| (failure.at, failure.activity_id.as_deref()));
    let readable = observations.iter().filter_map(|reading| {
        if !is_client_execution_failure(reading) {
            return None;
        }
        let at = context_instant(&reading.context);
        // Dated downloads already participate in terminal ordering. An undated
        // failure cannot be shown to precede the successful installation.
        if reading.phase == UpdatePhase::Download && at.is_some() {
            return None;
        }
        Some((at, reading.activity_id.as_deref()))
    });

    // A success after the latest failure in an activity clears all earlier failures there.
    let mut pending = BTreeMap::<String, RecordedInstant>::new();
    for (at, activity) in excluded.chain(readable) {
        let (Some(at), Some(id)) = (at, activity.and_then(super::sources::nonzero_guid_body))
        else {
            return false;
        };
        pending
            .entry(id.to_ascii_lowercase())
            .and_modify(|latest| *latest = (*latest).max(at))
            .or_insert(at);
    }

    for reading in observations {
        if pending.is_empty() {
            return true;
        }
        if !is_client_install(reading, UpdateOutcome::Succeeded) {
            continue;
        }
        let (Some(at), Some(id)) = (
            context_instant(&reading.context),
            reading
                .activity_id
                .as_deref()
                .and_then(super::sources::nonzero_guid_body),
        ) else {
            continue;
        };
        let key = id.to_ascii_lowercase();
        if pending.get(&key).is_some_and(|latest| at > *latest) {
            pending.remove(&key);
        }
    }
    pending.is_empty()
}

fn build_transaction(
    key: UpdateKey,
    observations: &[UpdateObservation],
    service_reports: &[&UpdateServiceReport],
    excluded_failures: &[InstallFailure],
    scans: &DeviceScans,
) -> UpdateTransaction {
    let phases: Vec<UpdatePhaseRecord> = observations
        .iter()
        .map(|observation| UpdatePhaseRecord {
            phase: observation.phase,
            outcome: observation.outcome,
            event_id: observation.event_id,
            evidence: observation.context.evidence_ref.clone(),
            is_placed: context_instant(&observation.context).is_some(),
            supplemental: observation.supplemental.clone(),
        })
        .collect();

    let mut evidence = Vec::new();
    let mut corroborating = Vec::new();
    for observation in observations {
        if observation.is_update_client_evidence() {
            evidence.push(observation.context.evidence_ref.clone());
        } else {
            corroborating.push(observation.context.evidence_ref.clone());
        }
    }
    sort_evidence(&mut evidence);
    sort_evidence(&mut corroborating);

    let (mut state, active_empty_detection) = transaction_state(observations, scans);
    let unresolved = match state {
        UpdateTransactionState::Installed | UpdateTransactionState::RebootPending => {
            !install_failures_cleared(observations, excluded_failures)
        }
        UpdateTransactionState::InstallFailed => observations.iter().any(|reading| {
            is_client_install(reading, UpdateOutcome::Succeeded)
                && context_instant(&reading.context).is_none()
        }),
        _ => false,
    };
    if unresolved {
        state = UpdateTransactionState::InsufficientEvidence;
    }
    let active_scan_failure = if state == UpdateTransactionState::ScanFailed {
        scans.scan_failed.clone()
    } else {
        None
    };
    let error = terminal_error(observations, state, scans);
    let readings_are_placed = phases
        .iter()
        .filter(|phase| phase.supplemental.is_none())
        .all(|phase| phase.is_placed);
    // Transactions do not retain the title's source sensitivity.
    let title = observations
        .iter()
        .filter(|observation| observation.context.sensitivity != IntuneSensitivity::Restricted)
        .find_map(|observation| observation.title.clone());
    let order = phase_order(observations);

    let mut service_state = None;
    let mut service_evidence = Vec::new();
    for report in service_reports {
        if service_evidence.is_empty() {
            service_state = Some(report.state.clone());
        } else if service_state.as_ref() != Some(&report.state) {
            service_state = None;
        }
        service_evidence.push(report.context.evidence_ref.clone());
    }
    sort_evidence(&mut service_evidence);

    let confidence = if order != PhaseOrder::Consistent
        || evidence.is_empty()
        || state == UpdateTransactionState::InsufficientEvidence
    {
        IntuneFindingConfidence::Low
    } else if readings_are_placed && key.update_id.is_some() {
        IntuneFindingConfidence::High
    } else {
        IntuneFindingConfidence::Medium
    };

    UpdateTransaction {
        key,
        state,
        active_empty_detection,
        active_scan_failure,
        restart_outcome: latest_restart_outcome(observations),
        phases,
        error,
        title,
        readings_are_placed,
        evidence,
        corroborating_evidence: corroborating,
        service_state,
        service_evidence,
        confidence,
        order_contradiction: order == PhaseOrder::Contradictory,
    }
}

/// Use placed update-client readings to establish the terminal state.
///
/// Last rather than worst, because an update that failed to download and then
/// downloaded and installed on retry did install, and reporting the earlier
/// failure as the outcome would send an administrator after a resolved problem.
///
/// Supplemental readings are skipped entirely here. CBS and DISM corroborate a
/// state; they never establish one, which is what keeps them from becoming
/// hidden requirements.
fn transaction_state(
    observations: &[UpdateObservation],
    scans: &DeviceScans,
) -> (UpdateTransactionState, Option<IntuneEvidenceRef>) {
    use super::sources::agreed_update_count;

    // Read the ordered client observations while counts and times are available.
    let mut last_scan_failure = None;
    let mut last_positive_detection = None;
    let mut last_empty_detection = None;
    for reading in observations
        .iter()
        .filter(|r| r.is_update_client_evidence())
    {
        let Some(at) = context_instant(&reading.context) else {
            continue;
        };
        if positive_detection(reading) {
            last_positive_detection = Some(at);
        }
        match (reading.phase, reading.outcome) {
            (UpdatePhase::Scan, UpdateOutcome::Failed) => last_scan_failure = Some(at),
            (UpdatePhase::Applicability, UpdateOutcome::NotApplicable)
                if reading.event_id == Some(26)
                    && agreed_update_count(&reading.named_data) == Some(0) =>
            {
                last_empty_detection = Some((at, &reading.context.evidence_ref));
            }
            _ => {}
        }
    }
    let select =
        |include_empty| terminal_state(observations, scans, last_positive_detection, include_empty);
    let state = select(true);
    let active_empty_detection = last_empty_detection
        .filter(|(at, _)| {
            state == UpdateTransactionState::NoApplicableUpdate
                && Some(*at) > last_positive_detection
                && Some(*at) > last_scan_failure
        })
        .map(|(_, evidence)| evidence.clone());
    let tied_counts = state == UpdateTransactionState::InsufficientEvidence
        && last_empty_detection.is_some_and(|(at, _)| Some(at) == last_positive_detection);
    if active_empty_detection.is_some() || tied_counts {
        // A detection cannot establish recovery from a download or installation failure.
        let independent = select(false);
        if matches!(
            independent,
            UpdateTransactionState::DownloadFailed | UpdateTransactionState::InstallFailed
        ) {
            return (independent, None);
        }
        if scans.empty_at.is_none() {
            return if independent == state {
                (state, None)
            } else {
                (UpdateTransactionState::InsufficientEvidence, None)
            };
        }
    }
    (state, active_empty_detection)
}

fn terminal_state(
    observations: &[UpdateObservation],
    scans: &DeviceScans,
    last_positive_detection: Option<RecordedInstant>,
    include_empty: bool,
) -> UpdateTransactionState {
    let mut state = UpdateTransactionState::InsufficientEvidence;
    let mut latest = None;
    for observation in observations.iter().rev() {
        if !observation.is_update_client_evidence()
            || (!include_empty
                && observation.event_id == Some(26)
                && observation.outcome == UpdateOutcome::NotApplicable)
        {
            continue;
        }
        let instant = context_instant(&observation.context);
        if latest.is_some() && instant != latest {
            break;
        }
        if instant.is_none() {
            continue;
        }
        let next = match (observation.phase, observation.outcome) {
            (_, UpdateOutcome::Deferred) => UpdateTransactionState::Deferred,
            (UpdatePhase::Scan, UpdateOutcome::Failed) => {
                if !scans.blocks_empty {
                    continue;
                }
                let Some(active) = &scans.scan_failed else {
                    return UpdateTransactionState::InsufficientEvidence;
                };
                if active != &observation.context.evidence_ref {
                    continue;
                }
                UpdateTransactionState::ScanFailed
            }
            (UpdatePhase::Applicability, UpdateOutcome::NotApplicable) => {
                if last_positive_detection == instant {
                    return UpdateTransactionState::InsufficientEvidence;
                }
                if last_positive_detection > instant {
                    continue;
                }
                UpdateTransactionState::NoApplicableUpdate
            }
            (UpdatePhase::Download, UpdateOutcome::Failed) => {
                UpdateTransactionState::DownloadFailed
            }
            (UpdatePhase::Install, UpdateOutcome::Failed) => UpdateTransactionState::InstallFailed,
            (UpdatePhase::Install, UpdateOutcome::Succeeded) => UpdateTransactionState::Installed,
            // Restart history is resolved separately. Neither reading establishes
            // installation or supersedes an earlier execution failure.
            (UpdatePhase::Reboot, UpdateOutcome::Pending | UpdateOutcome::Succeeded) => continue,
            (UpdatePhase::Download, UpdateOutcome::Succeeded)
            | (_, UpdateOutcome::Started)
            | (_, UpdateOutcome::Pending) => UpdateTransactionState::InProgress,
            _ => continue,
        };
        // Evidence pointers give tied records a stable display order only.
        if latest.is_some() && state != next {
            return UpdateTransactionState::InsufficientEvidence;
        }
        latest = instant;
        state = next;
    }
    // A pending restart can stand alone or qualify a successful installation.
    // Other execution outcomes and their error codes remain independently visible.
    if latest.is_none() || state == UpdateTransactionState::Installed {
        match latest_restart_outcome(observations) {
            Some(UpdateOutcome::Unknown) => return UpdateTransactionState::InsufficientEvidence,
            Some(UpdateOutcome::Pending) => {
                return if has_placed_pending_restart(observations) {
                    UpdateTransactionState::RebootPending
                } else {
                    UpdateTransactionState::InsufficientEvidence
                };
            }
            _ => {}
        }
    }
    state
}

/// An undated restart can support the pending flag but cannot establish a terminal state.
fn has_placed_pending_restart(observations: &[UpdateObservation]) -> bool {
    observations.iter().any(|reading| {
        reading.is_update_client_evidence()
            && reading.phase == UpdatePhase::Reboot
            && reading.outcome == UpdateOutcome::Pending
            && context_instant(&reading.context).is_some()
    })
}

/// Resolve client restart readings while their timestamps are still available.
pub(super) fn latest_restart_outcome(observations: &[UpdateObservation]) -> Option<UpdateOutcome> {
    let mut restarts = observations.iter().rev().filter(|observation| {
        observation.is_update_client_evidence()
            && observation.phase == UpdatePhase::Reboot
            && matches!(
                observation.outcome,
                UpdateOutcome::Pending | UpdateOutcome::Succeeded
            )
    });
    let last = restarts.next()?;
    let at = context_instant(&last.context);
    // An undated opponent may follow any dated reading. Only a strictly
    // earlier, placed opponent is superseded by the latest reading.
    if restarts.any(|restart| {
        let other = context_instant(&restart.context);
        restart.outcome != last.outcome && (other.is_none() || other == at)
    }) {
        return Some(UpdateOutcome::Unknown);
    }
    Some(last.outcome)
}

/// The error belonging to the terminal state, not merely the last error seen.
fn terminal_error(
    observations: &[UpdateObservation],
    state: UpdateTransactionState,
    scans: &DeviceScans,
) -> Option<crate::intune::evidence::IntuneErrorCode> {
    let wanted_phase = match state {
        UpdateTransactionState::ScanFailed => UpdatePhase::Scan,
        UpdateTransactionState::DownloadFailed => UpdatePhase::Download,
        UpdateTransactionState::InstallFailed => UpdatePhase::Install,
        _ => return None,
    };
    let active_scan = if wanted_phase == UpdatePhase::Scan {
        let reference = scans.scan_failed.as_ref()?;
        let active = observations.iter().rev().find(|reading| {
            reading.is_update_client_evidence()
                && reading.phase == UpdatePhase::Scan
                && reading.outcome == UpdateOutcome::Failed
                && &reading.context.evidence_ref == reference
        })?;
        Some((
            context_instant(&active.context)?,
            verified_scan_service(active),
        ))
    } else {
        None
    };
    let mut failures = observations.iter().rev().filter_map(|observation| {
        if !observation.is_update_client_evidence()
            || observation.phase != wanted_phase
            || observation.outcome != UpdateOutcome::Failed
        {
            return None;
        }
        let instant = context_instant(&observation.context)?;
        if let Some((at, active_service)) = &active_scan {
            if instant != *at {
                return None;
            }
            let service = verified_scan_service(observation);
            if service.is_none()
                && observation.named_data.iter().any(|field| {
                    field
                        .name
                        .eq_ignore_ascii_case(super::sources::NAMED_SERVICE_GUID)
                })
            {
                return Some((instant, None));
            }
            if scans
                .successes
                .get(&service)
                .is_some_and(|retry| *retry >= instant)
            {
                return None;
            }
            if &service != active_service {
                return Some((instant, None));
            }
        }
        // Transactions retain the failure but lose its sensitivity context.
        // Keep its instant so an older code cannot stand in for it.
        let error = if observation.context.sensitivity == IntuneSensitivity::Restricted {
            None
        } else {
            observation.error.as_ref()
        };
        Some((instant, error))
    });
    let (latest, error) = failures.next()?;
    let error = error?;
    for (instant, other) in failures {
        if instant != latest {
            break;
        }
        if other != Some(error) {
            return None;
        }
    }
    Some(error.clone())
}

/// Phase ordering used only to detect impossible sequences.
fn phase_rank(phase: UpdatePhase) -> u8 {
    match phase {
        UpdatePhase::Scan => 0,
        UpdatePhase::Applicability => 1,
        UpdatePhase::Download => 2,
        UpdatePhase::Install => 3,
        UpdatePhase::Reboot => 4,
        UpdatePhase::Reporting => 5,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PhaseOrder {
    Consistent,
    Uncertain,
    Contradictory,
}

/// An inversion across distinct recorded activities may span separate attempts.
/// It lowers confidence, but only a comparable inversion or invalid timestamp
/// establishes a contradiction.
fn phase_order(observations: &[UpdateObservation]) -> PhaseOrder {
    let mut stamped: Vec<(u8, RecordedInstant, Option<&str>)> = Vec::new();
    for observation in observations {
        // Supplemental evidence does not establish a transaction phase.
        if observation.supplemental.is_some() {
            continue;
        }
        // Missing or unplaced timestamps cannot establish an inversion.
        let Some(timestamp) = &observation.context.source_timestamp else {
            continue;
        };
        if timestamp.kind == IntuneTimestampKind::Invalid {
            return PhaseOrder::Contradictory;
        }
        let Some(normalized) = timestamp.normalized_utc.as_deref() else {
            continue;
        };
        let Some(parsed) = RecordedInstant::parse_normalized_utc(normalized) else {
            return PhaseOrder::Contradictory;
        };
        let activity = observation
            .activity_id
            .as_deref()
            .and_then(super::sources::nonzero_guid_body);
        stamped.push((phase_rank(observation.phase), parsed, activity));
    }

    let mut order = PhaseOrder::Consistent;
    for (rank, at, activity) in &stamped {
        for (other_rank, other_at, other_activity) in &stamped {
            if other_rank <= rank || other_at >= at {
                continue;
            }
            if matches!((activity, other_activity), (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b))
            {
                // A different pair may still establish a contradiction.
                order = PhaseOrder::Uncertain;
                continue;
            }
            return PhaseOrder::Contradictory;
        }
    }
    order
}

/// Aggregate the per-update states plus the device-level signals.
///
/// Worst-first here, unlike within a transaction: across several updates there
/// is no "latest" to prefer, and the most actionable outcome is the one an
/// administrator needs to see.
fn chain_state(transactions: &[UpdateTransaction], signals: &DeviceSignals) -> UpdateChainState {
    if signals.scans.scan_failed.is_some() {
        return UpdateChainState::ScanFailed;
    }

    let mut states: HashSet<UpdateTransactionState> = transactions
        .iter()
        .filter(|tx| {
            tx.state != UpdateTransactionState::NoApplicableUpdate
                || tx.active_empty_detection.is_some()
        })
        .map(|transaction| transaction.state)
        .collect();
    let keyed_pending = transactions.iter().any(|tx| {
        matches!(
            tx.state,
            UpdateTransactionState::InProgress | UpdateTransactionState::NoApplicableUpdate
        ) && tx.restart_outcome == Some(UpdateOutcome::Pending)
            && tx.phases.iter().any(|phase| {
                phase.supplemental.is_none()
                    && phase.is_placed
                    && phase.phase == UpdatePhase::Reboot
                    && phase.outcome == UpdateOutcome::Pending
            })
    });
    if keyed_pending
        || (signals.placed_pending_restart
            && signals.restart_outcome == Some(UpdateOutcome::Pending))
    {
        states.insert(UpdateTransactionState::RebootPending);
    }

    for (candidate, chain) in [
        (
            UpdateTransactionState::ScanFailed,
            UpdateChainState::ScanFailed,
        ),
        (
            UpdateTransactionState::InstallFailed,
            UpdateChainState::InstallFailed,
        ),
        (
            UpdateTransactionState::DownloadFailed,
            UpdateChainState::DownloadFailed,
        ),
        (UpdateTransactionState::Deferred, UpdateChainState::Deferred),
        (
            UpdateTransactionState::RebootPending,
            UpdateChainState::RebootPending,
        ),
        (
            UpdateTransactionState::InProgress,
            UpdateChainState::InProgress,
        ),
        (
            UpdateTransactionState::Installed,
            UpdateChainState::Installed,
        ),
        (
            UpdateTransactionState::NoApplicableUpdate,
            UpdateChainState::NoApplicableUpdate,
        ),
    ] {
        if states.contains(&candidate) {
            return chain;
        }
    }

    if signals.scans.no_applicable_update.is_some() {
        return UpdateChainState::NoApplicableUpdate;
    }
    if signals.client_evidence_present || !transactions.is_empty() {
        return UpdateChainState::InsufficientEvidence;
    }
    UpdateChainState::NotObserved
}

/// The artifact family that carries the update client's own readings.
///
/// Only this family can establish a pending restart. Supplemental readings --
/// the update-agent log and the servicing logs -- corroborate and never
/// establish one, so a truncated or unparseable supplemental artifact cannot
/// invalidate a claim the client channel itself supports.
const CLIENT_FAMILY: &str = "windowsUpdateClient";

/// Whether the capture described the client channel well enough to trust what is
/// missing from it.
///
/// Two ways to lose that trust: an entry that reports the client artifact as
/// something other than available, and no entry at all. A bundle that never
/// describes the channel cannot support "no restart is pending" any more than one
/// that describes it as truncated -- "not captured cleanly" and "not described"
/// both leave the absence unexplained.
fn client_capture_is_incomplete(coverage: &[IntuneArtifactCoverage]) -> bool {
    let client_entries: Vec<&IntuneArtifactCoverage> = coverage
        .iter()
        .filter(|entry| entry.family.eq_ignore_ascii_case(CLIENT_FAMILY))
        .collect();
    client_entries.is_empty()
        || client_entries
            .iter()
            .any(|entry| entry.status != IntuneArtifactStatus::Available)
}

fn reboot_pending_flag(
    transactions: &[UpdateTransaction],
    signals: &DeviceSignals,
    coverage: &[IntuneArtifactCoverage],
    client_input_incomplete: bool,
) -> Option<bool> {
    if signals.restart_outcome == Some(UpdateOutcome::Pending)
        || transactions
            .iter()
            .any(|transaction| transaction.restart_outcome == Some(UpdateOutcome::Pending))
    {
        return Some(true);
    }
    if !signals.client_evidence_present && transactions.iter().all(|tx| tx.evidence.is_empty()) {
        return None;
    }
    // An excluded client record can hide a restart.
    if signals.restart_outcome == Some(UpdateOutcome::Unknown)
        || client_input_incomplete
        || client_capture_is_incomplete(coverage)
        || transactions.iter().any(|transaction| {
            if transaction.evidence.is_empty() {
                return false;
            }
            if transaction.restart_outcome == Some(UpdateOutcome::Unknown) {
                return true;
            }
            // A completed restart-only history answers the restart question even
            // though the installation outcome is still unknown.
            transaction.state == UpdateTransactionState::InsufficientEvidence
                && !(transaction.restart_outcome == Some(UpdateOutcome::Succeeded)
                    && transaction.readings_are_placed
                    && transaction.phases.iter().all(|phase| {
                        phase.supplemental.is_some()
                            || (phase.phase == UpdatePhase::Reboot
                                && matches!(
                                    phase.outcome,
                                    UpdateOutcome::Pending | UpdateOutcome::Succeeded
                                ))
                    }))
        })
    {
        return None;
    }
    Some(false)
}

// ── Linkage ─────────────────────────────────────────────────────────────────

/// Connect the chains only through the one identifier they genuinely share.
///
/// The update service id is that identifier: policy and registry evidence say
/// which service the device should use, and the update client's own
/// `serviceGuid` says which it did use. Nothing else in the two chains refers to
/// the same thing, so nothing else may create a link.
fn link_chains(policy: &PolicyChain) -> ChainLinkage {
    let (Some(configured), Some(scanned)) = (
        policy.effective_source.configured.as_ref(),
        policy.effective_source.scanned.as_ref(),
    ) else {
        return ChainLinkage::default();
    };

    let mut evidence = policy.effective_source.configured_evidence.clone();
    evidence.extend(policy.effective_source.scanned_evidence.iter().cloned());
    sort_evidence(&mut evidence);

    let state = if sources_agree(configured, scanned) {
        ChainLinkState::SharedUpdateSource
    } else {
        ChainLinkState::SourceDisagreement
    };
    ChainLinkage {
        state,
        confidence: IntuneFindingConfidence::High,
        basis: state.basis().to_owned(),
        evidence,
    }
}

#[cfg(test)]
mod sources_agree_tests {
    use super::*;

    #[test]
    fn windows_update_and_wufb_are_treated_as_the_same_service() {
        // They scan the same backend service, so an expectation of one is
        // satisfied by the other. The exact values stay visible on
        // EffectiveSourceAssessment, so this is not hidden.
        assert!(sources_agree(
            &UpdateSource::WindowsUpdateForBusiness,
            &UpdateSource::WindowsUpdate
        ));
        assert!(sources_agree(
            &UpdateSource::WindowsUpdate,
            &UpdateSource::WindowsUpdateForBusiness
        ));
    }

    #[test]
    fn distinct_sources_do_not_agree() {
        assert!(!sources_agree(
            &UpdateSource::WindowsUpdateForBusiness,
            &UpdateSource::Wsus
        ));
        assert!(!sources_agree(
            &UpdateSource::WindowsUpdate,
            &UpdateSource::MicrosoftStore
        ));
        assert!(sources_agree(&UpdateSource::Wsus, &UpdateSource::Wsus));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A supplemental format corroborates; it cannot contradict the client.
    ///
    /// A CBS or DISM line arrives with its own timestamps and used to take part
    /// in the ordering check, so a supplement could drop a client-backed
    /// transaction to low confidence without saying anything about the client.
    #[test]
    fn a_supplemental_reading_cannot_contradict_the_client_ordering() {
        let install = reading_at("install", "succeeded", "wu-2", "2026-01-01T01:00:00Z");
        let mut download = reading_at("download", "started", "wu-1", "2026-01-01T02:00:00Z");

        assert!(
            phase_order(&[download.clone(), install.clone()]) == PhaseOrder::Contradictory,
            "the client's own records contradict each other here"
        );

        download.supplemental = Some(SupplementalLogKind::Cbs);

        assert!(
            phase_order(&[download, install]) == PhaseOrder::Consistent,
            "a supplemental line is not a contradiction with the client's ordering"
        );
    }

    /// An unplaceable reading never becomes the terminal one.
    ///
    /// `sort_readings` puts readings with no usable timestamp first precisely so
    /// this cannot happen, and nothing in the fixture corpus exercises it: every
    /// scenario reports a usable instant. A device whose newest install report
    /// carries an unreadable time must still be read from its placed records.
    #[test]
    fn an_unplaceable_reading_does_not_become_the_terminal_state() {
        let mut unreadable = reading_at("install", "succeeded", "wu-30", "2026-01-01T03:00:00Z");
        if let Some(timestamp) = unreadable.context.source_timestamp.as_mut() {
            timestamp.kind = IntuneTimestampKind::Invalid;
            timestamp.normalized_utc = None;
        }
        let placed = reading_at("download", "failed", "wu-31", "2026-01-01T02:00:00Z");

        // Canonical order: the unplaceable reading sorts first.
        let readings = [unreadable, placed];
        let (state, _) = transaction_state(&readings, &scan_signals(&readings, true));

        assert_eq!(
            state,
            UpdateTransactionState::DownloadFailed,
            "the placed record states the terminal outcome"
        );
    }

    /// The scanned source is the latest reading, not the first.
    ///
    /// A device that moved from WSUS to WUfB kept being assessed as WSUS while
    /// the first reading won, and that value drives `matches_expectation`, the
    /// linked chains and the effective-source-mismatch finding.
    #[test]
    fn the_scanned_source_is_the_latest_reading() {
        let mut older = reading_at("applicability", "succeeded", "wu-1", "2026-01-01T01:00:00Z");
        older.source = Some(UpdateSource::Wsus);
        let mut newer = reading_at("applicability", "succeeded", "wu-2", "2026-01-01T02:00:00Z");
        newer.source = Some(UpdateSource::WindowsUpdateForBusiness);

        // Readings reach this function in canonical order, which is the contract
        // its own comment states.
        let assessment = assess_effective_source(
            &UpdateDeviceFacts::default(),
            &[],
            &[older, newer],
            &[],
            &[],
            &[],
        );

        assert_eq!(
            assessment.scanned,
            Some(UpdateSource::WindowsUpdateForBusiness),
            "the latest placed reading is the scanned source"
        );
    }

    /// One unkeyed device reading, built from the context a fixture carries.
    ///
    /// The shape is copied from the corpus rather than invented, so a change to
    /// the observation context shows up here as a deserialization failure.
    const CONTEXT: &str = r#"{"evidenceRef":{"evidenceId":"{evidence_id}","sourceArtifactId":"wu-client-events"},"provenance":{"sourceKind":"eventLog","sourceArtifactId":"wu-client-events","filePath":null,"lineNumber":null,"recordNumber":201,"registry":null,"event":{"channel":"Microsoft-Windows-WindowsUpdateClient/Operational","provider":"Microsoft-Windows-WindowsUpdateClient","eventId":25,"recordId":201}},"sourceTimestamp":{"rawText":"2026-07-31T01:00:00Z","originalOffset":null,"normalizedUtc":"2026-07-31T01:00:00Z","kind":"utc"},"observedAtUtc":"2026-07-31T03:00:00Z","sensitivity":"public","parseState":"parsed","accessState":"available"}"#;

    fn reading(phase: &str, outcome: &str, evidence_id: &str) -> UpdateObservation {
        reading_at(phase, outcome, evidence_id, "2026-01-01T01:00:00Z")
    }

    /// The same reading, at a stated instant.
    fn reading_at(phase: &str, outcome: &str, evidence_id: &str, at: &str) -> UpdateObservation {
        let mut context: IntuneObservationContext =
            serde_json::from_str(&CONTEXT.replace("{evidence_id}", evidence_id))
                .expect("the corpus context deserializes");
        if let Some(timestamp) = context.source_timestamp.as_mut() {
            timestamp.normalized_utc = Some(at.to_owned());
        }
        UpdateObservation {
            context,
            phase: match phase {
                "scan" => UpdatePhase::Scan,
                "applicability" => UpdatePhase::Applicability,
                "download" => UpdatePhase::Download,
                "install" => UpdatePhase::Install,
                other => panic!("unknown phase {other}"),
            },
            outcome: match outcome {
                "failed" => UpdateOutcome::Failed,
                "succeeded" => UpdateOutcome::Succeeded,
                "started" => UpdateOutcome::Started,
                other => panic!("unknown outcome {other}"),
            },
            key: UpdateKey::default(),
            error: None,
            activity_id: None,
            event_id: None,
            source: None,
            title: None,
            supplemental: None,
            named_data: Vec::new(),
        }
    }

    /// A later successful scan also clears an earlier "nothing applies" verdict.
    ///
    /// The same rule as the failure below, which this branch applied to
    /// `scan_failed` only: an event 26 reporting `updateCount=0` left the device
    /// reading as `NoApplicableUpdate` after a later scan found updates, beside a
    /// finding that cited the earlier scan.
    #[test]
    fn a_later_successful_scan_clears_an_earlier_no_applicable_verdict() {
        use crate::intune::device::windows::updates::NAMED_UPDATE_COUNT;
        use crate::intune::evidence::IntuneNamedValue;

        let mut empty = reading_at(
            "applicability",
            "succeeded",
            "wu-40",
            "2026-01-01T01:00:00Z",
        );
        empty.event_id = Some(26);
        empty.outcome = UpdateOutcome::NotApplicable;
        empty.named_data.push(IntuneNamedValue {
            name: NAMED_UPDATE_COUNT.into(),
            value: "0".into(),
        });
        let control = device_level_signals(std::slice::from_ref(&empty));
        assert_eq!(
            control.no_applicable_update.as_ref(),
            Some(&empty.context.evidence_ref)
        );

        let mut later = reading_at("scan", "succeeded", "wu-41", "2026-01-01T02:00:00Z");
        later.event_id = Some(26);
        later.named_data.push(IntuneNamedValue {
            name: NAMED_UPDATE_COUNT.into(),
            value: "1".into(),
        });

        let signals = device_level_signals(&[empty, later]);

        assert!(
            signals.no_applicable_update.is_none(),
            "the later scan reported updates, so the earlier verdict does not stand"
        );
    }

    /// A later successful scan clears an earlier failure.
    ///
    /// Event 25 is unkeyed and often transient, and the transaction design reads
    /// last rather than worst, so a device-level reading has to do the same: the
    /// readings are already in canonical time order. Keeping the first failure
    /// left the chain at `ScanFailed` beside a finding that cited a successful
    /// install.
    #[test]
    fn a_later_successful_scan_clears_an_earlier_failure() {
        let signals = device_level_signals(&[
            reading("scan", "failed", "wu-25"),
            reading_at("scan", "succeeded", "wu-26", "2026-01-01T02:00:00Z"),
        ]);

        assert_eq!(
            signals.scan_failed, None,
            "the later success is the device's scan health"
        );
    }

    /// A failure after a success is still a failure.
    #[test]
    fn a_failure_after_a_success_is_still_a_failure() {
        let signals = device_level_signals(&[
            reading("scan", "succeeded", "wu-26"),
            reading_at("scan", "failed", "wu-25", "2026-01-01T02:00:00Z"),
        ]);

        assert!(
            signals.scan_failed.is_some(),
            "the last reading is the device's scan health"
        );
    }
}
