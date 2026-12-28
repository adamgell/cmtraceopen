//! Privacy-safe export projection.
//!
//! The default export must not carry identity, device, tenant, path, or token
//! material. What survives is the diagnostic skeleton: which record, from which
//! provider, at which phase, with which outcome and error code.
//!
//! That promise is enforced field by field, and by two different means:
//!
//! * **Values this leaf classifies** are masked wholesale -- policy values,
//!   named-value content outside the Microsoft-defined identifiers, the policy
//!   id, artifact `detail` free text, and any value in a field that expects one
//!   of a known few (`UpdateSource::Unknown`, `UpdateWorkloadOwner::Unknown`,
//!   `ServiceReportedState::Unknown`). An unrecognized value is not a validated
//!   term, so it gets the same default-deny as a named value.
//! * **Text a capture supplied** that the export keeps for diagnosis -- update
//!   titles, finding text, unknown provider names, an error token that did not
//!   read as a code -- is scrubbed through the shared Intune text grammar
//!   ([`redact_text`]) rather than trusted because of the field it sits in. A
//!   title is a product string in practice, but "in practice" is not an
//!   enforcement, and the same field can carry a UPN, a path, or a secret.
//!
//! What deliberately survives, because a finding cannot be traced without it:
//! safe artifact and evidence identifiers, record and line numbers, channel and
//! provider identity, policy node URIs and setting ids (policy *locations*, the
//! same reason the registry provenance survives), activity ids, Windows build
//! and edition, and error codes that read as codes.
//!
//! [`redacted_export_projection`] is the export entry point. `UpdateSnapshot`
//! itself serializes as it stands, for debugging and for the crate's own tests;
//! serializing it directly is not an export.
//!
//! The projection is a pure function of the snapshot, so the same snapshot
//! always exports the same bytes. It reuses [`UpdateSnapshot`] rather than
//! introducing an export-only type, which keeps one shape to golden-test and
//! makes "what did redaction change?" a field-by-field diff.

use crate::intune::apps::windows::common::redact_text;
use crate::intune::evidence::{
    IntuneErrorCode, IntuneNamedValue, IntuneObservationContext, IntuneSensitivity,
};

use super::models::*;

/// Placeholder written in place of any value redaction removed.
///
/// A constant rather than an empty string: "this was removed" and "this was
/// empty" are different facts, and collapsing them would make an export
/// ambiguous.
pub const REDACTED: &str = "[redacted]";

/// Project a snapshot into its redacted export form.
pub fn redacted_export_projection(
    snapshot: &UpdateSnapshot,
) -> Result<UpdateSnapshot, super::UpdateBundleError> {
    let mut projected = snapshot.clone();
    mask_untrusted_utc(&mut projected.generated_at_utc);

    projected.device = redact_device(&snapshot.device);
    projected.linkage.basis = snapshot.linkage.state.basis().to_owned();

    for observation in &mut projected.policy_chain.observations {
        redact_context(&mut observation.context);
        // A policy value is the single most likely carrier of tenant data: WSUS
        // URLs, service URLs, and account names all arrive here.
        if observation.value.is_some() {
            observation.value = Some(REDACTED.to_owned());
        }
        // The policy id is the enrollment's own identifier, which is exactly the
        // kind of tenant-bearing value this projection promises not to carry.
        mask_present(&mut observation.policy_id);
        mask_unknown_source(&mut observation.source);
        if observation.context.sensitivity == IntuneSensitivity::Restricted {
            observation.error = None;
        } else {
            mask_unreadable_error(&mut observation.error);
        }
        observation.named_data = redact_named(&observation.named_data, Some(&observation.context));
    }

    for conflict in &mut projected.policy_chain.conflicts {
        mask_all(&mut conflict.policy_ids);
    }
    mask_unknown_owner(
        &mut projected.policy_chain.workload_owner,
        snapshot.device.context.as_ref(),
    );
    mask_unknown_source(&mut projected.policy_chain.effective_source.expected);
    mask_unknown_source(&mut projected.policy_chain.effective_source.configured);
    mask_unknown_source(&mut projected.policy_chain.effective_source.scanned);

    for observation in &mut projected.update_chain.unkeyed_observations {
        mask_unknown_supplemental(&mut observation.supplemental);
        redact_context(&mut observation.context);
        mask_unknown_source(&mut observation.source);
        if !observation
            .activity_id
            .as_deref()
            .is_some_and(reads_as_guid)
        {
            mask_present(&mut observation.activity_id);
        }
        if observation.context.sensitivity == IntuneSensitivity::Restricted {
            observation.title = None;
            if !observation.key.is_identified() {
                observation.key.revision = None;
            }
            observation.error = None;
        } else {
            scrub_text_option(&mut observation.title);
            mask_unreadable_error(&mut observation.error);
        }
        observation.named_data = redact_named(&observation.named_data, Some(&observation.context));
    }

    for transaction in &mut projected.update_chain.transactions {
        scrub_text_option(&mut transaction.title);
        mask_unreadable_error(&mut transaction.error);
        mask_unknown_service_state(&mut transaction.service_state);
        for phase in &mut transaction.phases {
            mask_unknown_supplemental(&mut phase.supplemental);
        }
    }

    project_policy_locations(snapshot, &mut projected)?;
    project_artifact_references(snapshot, &mut projected)?;

    // Findings are prose this crate wrote, but some of it interpolates the
    // capture: an error token, a policy node, a provider name, an artifact id.
    for finding in &mut projected.findings {
        finding.title = redact_text(&finding.title);
        finding.summary = redact_text(&finding.summary);
    }

    for coverage in &mut projected.coverage {
        mask_untrusted_utc(&mut coverage.observed_at_utc);
        // `detail` is adapter free text and can name a path or an account.
        if coverage.detail.is_some() {
            coverage.detail = Some(REDACTED.to_owned());
        }
    }

    for provider in &mut projected.input_coverage.unknown_providers {
        *provider = redact_text(provider);
    }
    scrub_text_option(&mut projected.input_coverage.extraction_profile);

    Ok(projected)
}

fn mask_unknown_supplemental(kind: &mut Option<SupplementalLogKind>) {
    if let Some(SupplementalLogKind::Unknown(value)) = kind {
        *value = REDACTED.to_owned();
    }
}

fn mask_untrusted_utc(value: &mut String) {
    if !value.is_empty()
        && crate::intune::common::RecordedInstant::parse_normalized_utc(value).is_none()
    {
        *value = REDACTED.to_owned();
    }
}

fn known_update_value(name: &str) -> bool {
    use super::sources::{
        POLICY_DRIVEN_SOURCE_VALUES, UPDATE_SERVICE_URL_VALUE, USE_WU_SERVER_VALUE,
        WSUS_SERVER_VALUE,
    };

    POLICY_DRIVEN_SOURCE_VALUES
        .into_iter()
        .chain([
            WSUS_SERVER_VALUE,
            USE_WU_SERVER_VALUE,
            UPDATE_SERVICE_URL_VALUE,
        ])
        .any(|known| known.eq_ignore_ascii_case(name))
}

fn update_policy_key(key: &str) -> bool {
    use super::sources::{POLICY_MANAGER_UPDATE_KEY, WSUS_AU_POLICY_KEY, WSUS_POLICY_KEY};

    [
        POLICY_MANAGER_UPDATE_KEY,
        WSUS_POLICY_KEY,
        WSUS_AU_POLICY_KEY,
    ]
    .iter()
    .any(|known| key.trim_start_matches('\\').eq_ignore_ascii_case(known))
}

fn known_update_setting(name: &str) -> bool {
    known_update_value(name)
        || [
            "DeferQualityUpdatesPeriodInDays",
            "ConfigureDeadlineForQualityUpdates",
        ]
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known))
}

fn public_policy_location(value: &str) -> bool {
    if value.eq_ignore_ascii_case("Update") || known_update_setting(value) {
        return true;
    }
    if let Some((area, name)) = value.rsplit_once('/') {
        return known_update_setting(name)
            && [
                "Update",
                "./Device/Vendor/MSFT/Policy/Config/Update",
                "./Device/Vendor/MSFT/Policy/Result/Update",
            ]
            .iter()
            .any(|known| area.eq_ignore_ascii_case(known));
    }
    value
        .rsplit_once('\\')
        .is_some_and(|(key, name)| known_update_value(name) && update_policy_key(key))
}

fn project_policy_locations(
    original: &UpdateSnapshot,
    out: &mut UpdateSnapshot,
) -> Result<(), super::UpdateBundleError> {
    use super::UpdateBundleError::UnsafeExportReference;
    use std::collections::BTreeMap;

    let mut nodes = BTreeMap::new();
    for (index, conflict) in original.policy_chain.conflicts.iter().enumerate() {
        let raw = conflict.node.as_str();
        if raw.is_empty() || nodes.insert(raw, index).is_some() {
            return Err(UnsafeExportReference);
        }
        if !public_policy_location(raw) {
            out.policy_chain.conflicts[index].node = format!("conflicts[{index}]");
        }
    }
    let conflicts = &out.policy_chain.conflicts;
    for observation in &mut out.policy_chain.observations {
        for field in [&mut observation.setting_uri, &mut observation.setting_id]
            .into_iter()
            .flatten()
        {
            if !public_policy_location(field) {
                *field = match nodes.get(field.as_str()) {
                    Some(index) => conflicts[*index].node.clone(),
                    None => REDACTED.to_owned(),
                };
            }
        }
    }
    let prefix = format!("{}/conflict/", super::rules::POLICY_FINDING_PREFIX);
    for finding in &mut out.findings {
        let Some(raw) = finding.finding_id.strip_prefix(prefix.as_str()) else {
            continue;
        };
        let index = *nodes.get(raw).ok_or(UnsafeExportReference)?;
        let target = &conflicts[index].node;
        if target != raw {
            let rest = finding
                .summary
                .strip_prefix(raw)
                .ok_or(UnsafeExportReference)?;
            finding.summary = format!("{target}{rest}");
            finding.finding_id = format!("{prefix}{target}");
        }
    }
    Ok(())
}

fn project_artifact_references(
    original: &UpdateSnapshot,
    out: &mut UpdateSnapshot,
) -> Result<(), super::UpdateBundleError> {
    use super::UpdateBundleError::UnsafeExportReference;
    use crate::intune::evidence::IntuneEvidenceRef;
    use std::collections::BTreeMap;

    let mut rows = BTreeMap::new();
    for (index, row) in original.coverage.iter().enumerate() {
        if row.artifact_id.trim().is_empty()
            || rows.insert(row.artifact_id.as_str(), index).is_some()
        {
            return Err(UnsafeExportReference);
        }
    }
    // References are meaningful only within this export. A caller's ID can itself be a
    // device name. Assign aliases by coverage position and the complete evidence pair.
    let artifact = |id: &str| -> Result<String, super::UpdateBundleError> {
        let index = rows.get(id).ok_or(UnsafeExportReference)?;
        Ok(format!("coverage[{index}]"))
    };
    // Preserve a line number only when this transaction corroborates it and no
    // transaction uses that reference as a direct or service reading.
    use std::collections::BTreeSet;
    let transactions = &original.update_chain.transactions;
    let direct_or_service: BTreeSet<_> = transactions
        .iter()
        .flat_map(|tx| tx.evidence.iter().chain(&tx.service_evidence))
        .collect();
    let mut supplemental = BTreeSet::new();
    for tx in transactions {
        let corroborating: BTreeSet<_> = tx.corroborating_evidence.iter().collect();
        for phase in tx
            .phases
            .iter()
            .filter(|phase| phase.supplemental.is_some())
        {
            if !corroborating.contains(&phase.evidence)
                || direct_or_service.contains(&phase.evidence)
            {
                return Err(UnsafeExportReference);
            }
            supplemental.insert(&phase.evidence);
        }
    }
    let mut aliases = BTreeMap::<IntuneEvidenceRef, usize>::new();
    let mut citations = |refs: &mut [IntuneEvidenceRef]| -> Result<(), super::UpdateBundleError> {
        for reference in refs {
            let source = reference.source_artifact_id.as_str();
            let target = artifact(source)?;
            let id = reference.evidence_id.as_str();
            if id.trim().is_empty() {
                return Err(UnsafeExportReference);
            }
            let line = id
                .strip_prefix(source)
                .and_then(|suffix| suffix.strip_prefix('#'))
                .and_then(|digits| {
                    let number = digits.parse::<u32>().ok()?;
                    (number > 0 && number.to_string() == digits).then_some(number)
                })
                .filter(|_| supplemental.contains(&*reference));
            reference.evidence_id = if id == source {
                target.clone()
            } else if let Some(number) = line {
                format!("{target}#{number}")
            } else {
                let next = aliases.len();
                let index = *aliases.entry(reference.clone()).or_insert(next);
                format!("evidence[{index}]")
            };
            reference.source_artifact_id = target;
        }
        Ok(())
    };

    let policy = &mut out.policy_chain;
    let updates = &mut out.update_chain;
    for context in out
        .device
        .context
        .iter_mut()
        .chain(policy.observations.iter_mut().map(|o| &mut o.context))
        .chain(
            updates
                .unkeyed_observations
                .iter_mut()
                .map(|o| &mut o.context),
        )
    {
        if context.provenance.source_artifact_id != context.evidence_ref.source_artifact_id {
            return Err(UnsafeExportReference);
        }
        citations(std::slice::from_mut(&mut context.evidence_ref))?;
        context
            .provenance
            .source_artifact_id
            .clone_from(&context.evidence_ref.source_artifact_id);
    }
    citations(&mut policy.evidence)?;
    citations(&mut policy.effective_source.configured_evidence)?;
    citations(&mut policy.effective_source.scanned_evidence)?;
    for conflict in &mut policy.conflicts {
        citations(&mut conflict.evidence)?;
    }
    citations(&mut updates.evidence)?;
    for transaction in &mut updates.transactions {
        citations(&mut transaction.evidence)?;
        citations(&mut transaction.corroborating_evidence)?;
        citations(&mut transaction.service_evidence)?;
        for phase in &mut transaction.phases {
            citations(std::slice::from_mut(&mut phase.evidence))?;
        }
    }
    citations(&mut out.linkage.evidence)?;
    citations(&mut out.input_coverage.evidence)?;
    citations(&mut out.input_coverage.unusable_evidence)?;
    let public_families = [
        "mdmDiagnostics",
        "registry",
        "serviceReport",
        "servicing",
        "suppliedFact",
        "windowsUpdateAgent",
        "windowsUpdateClient",
    ];
    for row in &mut out.coverage {
        row.artifact_id = artifact(&row.artifact_id)?;
        if !public_families
            .iter()
            .any(|family| row.family.eq_ignore_ascii_case(family))
        {
            row.family = REDACTED.to_owned();
        }
        citations(&mut row.evidence)?;
    }
    let prefix = format!("{}/coverage-gap/", super::rules::EVIDENCE_FINDING_PREFIX);
    for finding in &mut out.findings {
        citations(&mut finding.evidence)?;
        if let Some(raw) = finding.finding_id.strip_prefix(prefix.as_str()) {
            if finding.coverage_gap_ids.len() != 1 || finding.coverage_gap_ids[0] != raw {
                return Err(UnsafeExportReference);
            }
            let index = *rows.get(raw).ok_or(UnsafeExportReference)?;
            let original_row = &original.coverage[index];
            let projected_row = &out.coverage[index];
            if projected_row.artifact_id != raw || projected_row.family != original_row.family {
                if finding.summary != super::rules::coverage_gap_summary(original_row) {
                    return Err(UnsafeExportReference);
                }
                finding.summary = super::rules::coverage_gap_summary(projected_row);
                finding.finding_id = format!("{prefix}{}", projected_row.artifact_id);
            }
        }
        for id in &mut finding.coverage_gap_ids {
            *id = artifact(id)?;
        }
    }
    Ok(())
}

/// Mask one value outright, leaving the field present.
fn mask_present(value: &mut Option<String>) {
    if value.is_some() {
        *value = Some(REDACTED.to_owned());
    }
}

/// Mask every entry of a list of identifiers.
fn mask_all(values: &mut [String]) {
    for value in values {
        *value = REDACTED.to_owned();
    }
}

/// Scrub text a capture supplied instead of trusting the field it arrived in.
fn scrub_text_option(value: &mut Option<String>) {
    if let Some(text) = value {
        *text = redact_text(text);
    }
}

/// Mask a vocabulary value this build did not recognize.
///
/// "Unrecognized" is a statement about this build's vocabulary, so the value is
/// not a validated term at all: it is text from the capture sitting in a field
/// that expects one of a known few. The same default-deny this leaf applies to
/// named values applies here, and the field still says a value was there.
fn mask_unknown_source(source: &mut Option<UpdateSource>) {
    if let Some(UpdateSource::Unknown(_)) = source {
        *source = Some(UpdateSource::Unknown(REDACTED.to_owned()));
    }
}

fn mask_unknown_owner(owner: &mut UpdateWorkloadOwner, context: Option<&IntuneObservationContext>) {
    let restricted = context.is_some_and(|ctx| ctx.sensitivity == IntuneSensitivity::Restricted);
    if matches!(owner, UpdateWorkloadOwner::Unknown(_)) && (restricted || !owner.is_unestablished())
    {
        *owner = UpdateWorkloadOwner::Unknown(REDACTED.to_owned());
    }
}

fn mask_unknown_service_state(state: &mut Option<ServiceReportedState>) {
    if let Some(ServiceReportedState::Unknown(_)) = state {
        *state = Some(ServiceReportedState::Unknown(REDACTED.to_owned()));
    }
}

/// Mask an error token that is not the code's own rendering.
///
/// A readable code keeps its place and its value: `0x80240017` is diagnostic
/// grammar. The `raw` field is kept only when it *is* that code's rendering in
/// one of the forms this build produces. Anything else in it -- including a
/// string sitting next to a perfectly readable decimal -- is text from the
/// capture, and it is masked rather than published on the strength of the field
/// it occupies.
fn mask_unreadable_error(error: &mut Option<IntuneErrorCode>) {
    if let Some(code) = error {
        if super::sources::checked_error_hex(code).is_none() {
            code.hex = None;
        }
        code.decimal = code
            .decimal
            .filter(|value| (i64::from(i32::MIN)..=i64::from(u32::MAX)).contains(value));
        let raw = code.raw.trim();
        let renders_this_code = code
            .hex
            .as_deref()
            .is_some_and(|hex| raw.eq_ignore_ascii_case(hex))
            || code
                .decimal
                .is_some_and(|decimal| raw == decimal.to_string());
        if !renders_this_code {
            code.raw = REDACTED.to_owned();
        }
    }
}

fn redact_device(device: &UpdateDeviceFacts) -> UpdateDeviceFacts {
    let mut redacted = device.clone();
    if let Some(context) = redacted.context.as_mut() {
        redact_context(context);
    }
    // The device record carries the same two vocabulary values the policy chain
    // does. Masking them there and not here published one value twice, in one
    // form masked and in the other in the clear.
    if let Some(owner) = redacted.update_workload_owner.as_mut() {
        mask_unknown_owner(owner, device.context.as_ref());
    }
    // The device fixtures establish only Enterprise as a known edition.
    // An arbitrary token here can be a serial even in a public record.
    if redacted.edition.as_deref() != Some("Enterprise") {
        mask_present(&mut redacted.edition);
    }
    if !redacted
        .windows_build
        .as_deref()
        .is_some_and(super::sources::valid_windows_build)
    {
        mask_present(&mut redacted.windows_build);
    }
    mask_unknown_source(&mut redacted.expected_update_source);
    redacted.named_data = redact_named(&device.named_data, device.context.as_ref());
    redacted
}

/// Strip the parts of an observation context that can carry identity.
///
/// The evidence reference, provenance kind, record and line numbers, event
/// coordinates, and states all survive: none of them names a person, a device,
/// or a tenant, and without them a finding could not be traced back to its
/// source at all.
fn redact_context(context: &mut IntuneObservationContext) {
    mask_untrusted_utc(&mut context.observed_at_utc);
    if let Some(stamp) = &mut context.source_timestamp {
        let valid = crate::intune::common::RecordedInstant::parse(&stamp.raw_text).is_some();
        if !valid {
            stamp.raw_text = REDACTED.to_owned();
        }
        if let Some(offset) = &mut stamp.original_offset {
            let recognized = matches!(offset.as_str(), "Z" | "z")
                || (offset.len() == 6 && offset.starts_with(['+', '-']))
                || (offset.len() == 8 && offset.starts_with('−'));
            if !valid || !recognized || !stamp.raw_text.ends_with(offset.as_str()) {
                *offset = REDACTED.to_owned();
            }
        }
        if let Some(utc) = &mut stamp.normalized_utc {
            mask_untrusted_utc(utc);
        }
    }
    context.provenance.file_path = None;
    // Nested provenance is supplied independently of the classified event.
    // Preserve Windows coordinates, never arbitrary provider or channel text.
    if let Some(event) = context.provenance.event.as_mut() {
        use super::sources::{MDM_DIAGNOSTICS_PROVIDER, WINDOWS_UPDATE_CLIENT_PROVIDER};

        if ![MDM_DIAGNOSTICS_PROVIDER, WINDOWS_UPDATE_CLIENT_PROVIDER]
            .iter()
            .any(|name| event.provider.eq_ignore_ascii_case(name))
        {
            event.provider = REDACTED.to_owned();
        }
        if ![
            "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin",
            "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Operational",
            "Microsoft-Windows-WindowsUpdateClient/Operational",
            "System",
        ]
        .iter()
        .any(|name| event.channel.eq_ignore_ascii_case(name))
        {
            event.channel = REDACTED.to_owned();
        }
    }
    if super::sources::machine_registry(context)
        .is_none_or(|registry| !update_policy_key(&registry.key))
    {
        context.provenance.registry = None;
    } else if let Some(registry) = context.provenance.registry.as_mut() {
        if registry
            .value_name
            .as_deref()
            .is_some_and(|name| !known_update_value(name))
        {
            mask_present(&mut registry.value_name);
        }
    }
}

/// Keep every name, drop every value that is not classified public.
///
/// The names are what make an export diagnosable ("this record carried a
/// serviceGuid"); the values are what can leak.
/// Whether a name is one this build reads, or one the capture itself uses for an
/// unnamed field.
///
/// A list rather than a shape test, because no shape separates a field name from a
/// value: `ABC123XYZ` is as alphanumeric as `updateGuid`, and a serial is exactly
/// the kind of tenant data this projection promises not to carry. The cost is that
/// a field this build does not know is masked, which is the safe direction — and
/// it is why the corpus names below are short and spelled out as they appear,
/// rather than patterned.
fn is_known_named_value_name(name: &str) -> bool {
    use super::sources as names;

    // Field names the capture carries and this build does not define: two vendor
    // fields from the corpus, and the positional forms Windows uses for `<Data>`
    // elements that arrive without a `Name`.
    if ["updatelist", "tenantDisplayName"]
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known))
    {
        return true;
    }
    // Bounded, because an unbounded suffix is a hole in the allowlist: Windows
    // numbers these positionally and a real event carries a handful of `<Data>`
    // elements, so three digits is generous — while `Message12345678901234567890`
    // is a name slot carrying a serial-shaped identifier past the check that masks
    // values.
    if ["Message", "HexInt"].iter().any(|prefix| {
        name.strip_prefix(prefix).is_some_and(|rest| {
            // The suffix is the positional number, so it has to be there: the
            // bare prefix is not a form Windows emits, and `all()` over an empty
            // rest would accept it.
            !rest.is_empty() && rest.len() <= 3 && rest.bytes().all(|byte| byte.is_ascii_digit())
        })
    }) {
        return true;
    }

    [
        names::NAMED_UPDATE_GUID,
        names::NAMED_UPDATE_REVISION,
        names::NAMED_UPDATE_TITLE,
        names::NAMED_ERROR_CODE,
        names::NAMED_SERVICE_GUID,
        names::NAMED_UPDATE_COUNT,
        names::NAMED_KB_ARTICLE_IDS,
        names::NAMED_ADAPTER_PHASE,
        names::NAMED_ADAPTER_OUTCOME,
        names::NAMED_DEFERRAL_REASON,
        names::NAMED_UNSUPPORTED_VALUE,
        names::NAMED_WINNING_POLICY_ID,
        names::NAMED_NODE_URI,
    ]
    .iter()
    .any(|known| name.eq_ignore_ascii_case(known))
}

fn redact_named(
    values: &[IntuneNamedValue],
    context: Option<&IntuneObservationContext>,
) -> Vec<IntuneNamedValue> {
    if context.is_some_and(|ctx| ctx.sensitivity == IntuneSensitivity::Restricted) {
        return Vec::new();
    }
    values
        .iter()
        .map(|entry| IntuneNamedValue {
            name: if is_known_named_value_name(&entry.name) {
                entry.name.clone()
            } else {
                REDACTED.to_owned()
            },
            value: if is_public_named_value(&entry.name, &entry.value) {
                entry.value.clone()
            } else {
                REDACTED.to_owned()
            },
        })
        .collect()
}

/// Named values whose content is a Microsoft-defined identifier rather than
/// tenant data, and which are therefore safe to export verbatim.
/// Whether a named value may be exported verbatim.
///
/// The name alone cannot decide it. These values come from the capture, so a
/// record may carry `errorCode = "jdoe@contoso.com"` under a public name, and
/// copying that because of the name publishes an identity the field was never
/// meant to hold. Each public name states a shape, and a value without it is
/// masked exactly like [`mask_unreadable_error`] masks an unreadable code.
fn is_public_named_value(name: &str, value: &str) -> bool {
    let value = value.trim();
    if value.is_empty() {
        // Nothing to publish is nothing to leak.
        return true;
    }
    if name.eq_ignore_ascii_case(super::sources::NAMED_UPDATE_GUID) {
        return reads_as_guid(value);
    }
    if name.eq_ignore_ascii_case(super::sources::NAMED_SERVICE_GUID) {
        return super::sources::source_for_service_id(value)
            .is_some_and(|source| !matches!(source, UpdateSource::Unknown(_)));
    }
    if name.eq_ignore_ascii_case(super::sources::NAMED_UPDATE_REVISION)
        || name.eq_ignore_ascii_case(super::sources::NAMED_UPDATE_COUNT)
    {
        return value.parse::<u32>().is_ok();
    }
    if name.eq_ignore_ascii_case(super::sources::NAMED_ERROR_CODE) {
        return reads_as_error_code(value);
    }
    false
}

/// Whether a value reads as a GUID, in either of the spellings Windows uses.
fn reads_as_guid(value: &str) -> bool {
    super::sources::guid_body(value).is_some()
}

/// Whether a value reads as an error code: a hex literal or a decimal number.
fn reads_as_error_code(value: &str) -> bool {
    match value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        Some(hex) => {
            (1..=8).contains(&hex.len()) && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
        }
        None => {
            (1..=10).contains(&value.len())
                && value.bytes().all(|byte| byte.is_ascii_digit())
                && value.parse::<u32>().is_ok()
        }
    }
}

/// Whether a context is classified as safe to export without redaction.
///
/// Exposed so a caller can assert its own inputs before handing them over.
pub fn is_public(context: &IntuneObservationContext) -> bool {
    context.sensitivity == IntuneSensitivity::Public
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_that_is_not_a_field_name_is_masked() {
        // The value check cannot see any of these: the identity is in the name slot.
        let masked = [
            "adam.admin@contoso.example.com",
            r"contosodam.admin",
            "adam.admin",
            "./Device/Vendor/MSFT/Policy/Config/Update/UpdateServiceUrl",
            // A serial is alphanumeric, so a shape test cannot see it, and the
            // charter names serials as tenant data an export must not carry.
            "ABC123XYZ",
            "SERIAL0123456789",
            // The same trick through the positional allowlist: a bounded prefix
            // with an unbounded numeric tail.
            "Message12345678901234567890",
            "HexInt9999999",
            // The bare prefixes are not positional forms and carry no number.
            "Message",
            "HexInt",
        ];
        // Names the corpus carries, which must survive or the export stops
        // describing the capture.
        let kept = [
            "updateGuid",
            "Message5",
            "Message10",
            "Message999",
            "HexInt1",
            "updatelist",
            "tenantDisplayName",
        ];

        for name in masked {
            let values = vec![IntuneNamedValue {
                name: name.to_owned(),
                value: "1".to_owned(),
            }];
            assert_eq!(
                redact_named(&values, None)[0].name,
                REDACTED,
                "{name} is not a field name"
            );
        }
        for name in kept {
            let values = vec![IntuneNamedValue {
                name: name.to_owned(),
                value: "1".to_owned(),
            }];
            assert_eq!(
                redact_named(&values, None)[0].name,
                name,
                "{name} is a field the capture carries"
            );
        }
    }

    use crate::intune::evidence::{
        IntuneAccessState, IntuneEvidenceRef, IntuneParseState, IntuneProvenance, IntuneSourceKind,
    };

    fn context() -> IntuneObservationContext {
        IntuneObservationContext {
            evidence_ref: IntuneEvidenceRef {
                evidence_id: "e1".to_owned(),
                source_artifact_id: "a1".to_owned(),
            },
            provenance: IntuneProvenance {
                source_kind: IntuneSourceKind::EventLog,
                source_artifact_id: "a1".to_owned(),
                file_path: Some("SYNTHETIC://wu/events.evtx".to_owned()),
                line_number: None,
                record_number: Some(3),
                registry: None,
                event: None,
            },
            source_timestamp: None,
            observed_at_utc: "2026-07-31T00:00:00Z".to_owned(),
            sensitivity: IntuneSensitivity::Sensitive,
            parse_state: IntuneParseState::Parsed,
            access_state: IntuneAccessState::Available,
        }
    }

    /// The reviewer's trigger: a public name is not a promise about the value.
    #[test]
    fn a_public_name_holding_a_non_conforming_value_is_masked() {
        assert!(!is_public_named_value("errorCode", "jdoe@contoso.com"));
        assert!(!is_public_named_value(
            "updateGuid",
            r"C:\Users\jdoe\AppData"
        ));
        assert!(!is_public_named_value("updateRevisionNumber", "alpha"));
    }

    /// Values that do have the shape their name states are kept.
    #[test]
    fn a_public_name_holding_a_conforming_value_is_kept() {
        assert!(is_public_named_value(
            "updateGuid",
            "aaaaaaaa-0000-0000-0000-000000000001"
        ));
        assert!(is_public_named_value(
            "updateGuid",
            "{AAAAAAAA-0000-0000-0000-000000000001}"
        ));
        assert!(is_public_named_value("errorCode", "0x80070005"));
        assert!(is_public_named_value("errorCode", "2147942405"));
        assert!(is_public_named_value("updateRevisionNumber", "1"));
        assert!(is_public_named_value("serviceGuid", ""));
    }

    fn snapshot_with_context_source() -> UpdateSnapshot {
        use crate::intune::evidence::{IntuneArtifactCoverage, IntuneArtifactStatus};
        UpdateSnapshot {
            coverage: vec![IntuneArtifactCoverage {
                artifact_id: "a1".into(),
                family: "mdmDiagnostics".into(),
                status: IntuneArtifactStatus::Available,
                detail: None,
                observed_at_utc: "2026-07-31T00:00:00Z".into(),
                evidence: Vec::new(),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn a_policy_value_never_survives_the_export() {
        let mut snapshot = snapshot_with_context_source();
        snapshot.policy_chain.observations.push(PolicyObservation {
            context: context(),
            signal: PolicySignal::Applied,
            setting_uri: Some(
                "./Device/Vendor/MSFT/Policy/Config/Update/UpdateServiceUrl".to_owned(),
            ),
            setting_id: None,
            policy_id: None,
            value: Some("http://wsus.example.invalid:8530".to_owned()),
            error: None,
            event_id: None,
            source: None,
            named_data: vec![IntuneNamedValue {
                name: "Message5".to_owned(),
                value: "http://wsus.example.invalid:8530".to_owned(),
            }],
        });

        let exported = redacted_export_projection(&snapshot).expect("safe fixture references");
        let observation = &exported.policy_chain.observations[0];
        assert_eq!(observation.value.as_deref(), Some(REDACTED));
        assert_eq!(observation.named_data[0].value, REDACTED);
        assert_eq!(observation.named_data[0].name, "Message5");
        assert!(observation.context.provenance.file_path.is_none());
        // Provenance that cannot identify anyone must survive, or the export
        // stops being traceable.
        assert_eq!(observation.context.provenance.record_number, Some(3));
    }

    #[test]
    fn microsoft_defined_identifiers_survive_the_export() {
        let mut snapshot = snapshot_with_context_source();
        snapshot
            .update_chain
            .unkeyed_observations
            .push(UpdateObservation {
                context: context(),
                phase: UpdatePhase::Scan,
                outcome: UpdateOutcome::Failed,
                key: UpdateKey::default(),
                error: None,
                activity_id: None,
                event_id: Some(25),
                source: None,
                title: None,
                supplemental: None,
                named_data: vec![
                    IntuneNamedValue {
                        name: "errorCode".to_owned(),
                        value: "0x8024402C".to_owned(),
                    },
                    IntuneNamedValue {
                        name: "Message2".to_owned(),
                        value: "tenant specific".to_owned(),
                    },
                ],
            });

        let exported = redacted_export_projection(&snapshot).expect("safe fixture references");
        let named = &exported.update_chain.unkeyed_observations[0].named_data;
        assert_eq!(named[0].value, "0x8024402C");
        assert_eq!(named[1].value, REDACTED);
    }

    #[test]
    fn the_projection_is_deterministic() {
        let snapshot = UpdateSnapshot::default();
        let first = serde_json::to_string(
            &redacted_export_projection(&snapshot).expect("safe fixture references"),
        )
        .unwrap();
        let second = serde_json::to_string(
            &redacted_export_projection(&snapshot).expect("safe fixture references"),
        )
        .unwrap();
        assert_eq!(first, second);
    }
}
