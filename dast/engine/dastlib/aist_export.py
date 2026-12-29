"""Validate and assemble Generic Findings Import artifacts for AIST."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass
from enum import StrEnum

from dastlib import (
    finding_sidecar,
    kernel as kernel_mod,
    ledger_view as ledger_view_mod,
    report_tree,
    run_folder,
    secret_scrub as secret_scrub_mod,
    stand_selection as stand_selection_mod,
)
from dastlib.domain import (
    aist_envelope as aist_envelope_mod,
    analysis_models as analysis_models_mod,
    finding_models as finding_models_mod,
    plan_models as plan_models_mod,
    spend_models as spend_models_mod,
)
from dastlib.domain.check_result_models import VerdictStatus
from dastlib.domain.report_models import FindingDisplayStatus
from dastlib.domain.workflow_models import DerivedQueueName
from dastlib.findings import (
    aist_validation as aist_validation_mod,
    authored_artifact_store as artifact_store_mod,
    check_publication as check_publication_mod,
    report_lookup as report_lookup_mod,
)
from dastlib.findings.aist_models import (
    GENERIC_FINDING_FIELDS as GENERIC_FINDING_FIELDS,
    GenericFinding,
    ReportValidation as ReportValidation,
    RunMetadata,
)
from dastlib.findings.aist_validation import (
    AUDIT_STATES as AUDIT_STATES,
    DELIVERY_QUALITIES as DELIVERY_QUALITIES,
    SEVERITY_CHOICES as SEVERITY_CHOICES,
    envelope_findings as envelope_findings,
    validate_generic_finding,
    validate_report,
    with_terminal_metadata as with_terminal_metadata,
)
from dastlib.observability import token_usage as token_usage_mod
from dastlib.registry import targets as targets_mod
from dastlib.workflow import queue_updates as queue_updates_mod, result_identity as result_identity_mod
from dastlib.workflow.retest_answers import RetestAnswers
from dastlib.workflow.retested_finding import RetestedFindings

#: Every status a re-test answer may carry.
RETEST_STATUSES = frozenset(
    str(FindingDisplayStatus.of(status, fixed_part=part)) for status in VerdictStatus for part in ("", "part")
)

REPORT_FILENAME = run_folder.AIST_REPORT_FILENAME

# Projection-only keys are not copied into the Generic Findings Import envelope.
_INTERNAL_PROJECTION_KEYS = {
    "item",
    "target",
    "check_id",
    "prod_status",
}
_PRIMARY_REPAIR_CODES = frozenset(
    {
        "CURATED_REPORT_INVALID",
        "CURATED_REPORT_MISSING",
        "INVALID_FIELD_VALUE",
        "MISSING_REQUIRED_FIELD",
        "UNDECLARED_FIELD",
    }
)


def unique_id_from_tool(check_id, item, target):
    """Return stable item identity, with target only separating a real cross-asset collision."""
    if not str(check_id or "").strip():
        raise ValueError("finding check_id must be nonblank")
    exact_item = str(item or "")
    if not exact_item.strip():
        raise ValueError("finding item must be nonblank")
    exact_target = str(target or "")
    if not exact_target.strip():
        raise ValueError("finding target must be nonblank")
    digest = hashlib.sha256(f"{exact_item}\0{exact_target}".encode()).hexdigest()[:16]
    return f"dast-{report_tree.report_slug(exact_item)}-{digest}"


def repairable_primary_finding_destinations(runs_dir, run_id, reports_dir=""):
    """The reports a Phase-8 repair may rewrite: those this delivery excluded for a defect repair answers.

    Each destination is a report that EXISTS — the published sidecar, or the report-writer input staged
    for one publication never completed — named by the owner that named the file rather than predicted
    from the verdict. Predicted, the name disagreed with the publisher's wherever a finding's asset is
    not its verdict's target, and the repair was authorized for a path nobody wrote while the real
    report stayed unrepairable.
    """
    report = kernel_mod.jload(run_folder.aist_report_file(runs_dir, run_id), {})
    metadata = report.get("dast_run_metadata") if isinstance(report, dict) else None
    exclusions = metadata.get("excluded_findings") if isinstance(metadata, dict) else None
    excluded_check_ids = {
        str(row.get("check_id") or "")
        for row in (exclusions or ())
        if (
            isinstance(row, dict)
            and str(row.get("check_id") or "")
            and _PRIMARY_REPAIR_CODES.intersection(row.get("validation_codes") or ())
        )
    }
    if not excluded_check_ids:
        return ()
    # `default=""` keeps repair authority bounded to a run whose program actually resolves: a run with
    # no frozen family authorizes no destination rather than authorizing one under the fallback folder.
    program = targets_mod.program_for_run(run_id, runs_dir=runs_dir, default="")
    if not program:
        return ()
    # The projecting half: this settles a failed stage, so one unreadable verdict file costs the scan
    # its answer rather than ending the dispatch, as the two source readers beside it already do.
    results = check_publication_mod.projected_recorded_results(runs_dir, run_id)
    bases = set()
    for found in (*_published_reports(reports_dir, run_id), *_staged_reports(runs_dir, run_id)):
        if found.program != program or not found.readable:
            continue
        source = artifact_store_mod.projected_source_verdict(
            results,
            source_verdict_id=found.source_verdict_id,
            source_item=found.source_item,
            asset=found.asset,
            target=found.target_name,
        )
        if source is not None and source.check_id in excluded_check_ids:
            bases.add(found.base)
    return tuple(f"finding-reports/{program}/{base}.json" for base in sorted(bases))


def _published_reports(reports_dir, run_id):
    """What this run already published, or nothing when no tree was named."""
    return finding_sidecar.for_run(reports_dir, run_id) if reports_dir else ()


def _staged_reports(runs_dir, run_id):
    """What a report writer staged for this run, or nothing when the run folder answers neither.

    This settles a failed stage, so a torn armed spec and an unlistable run folder each leave the
    staged half empty rather than ending the dispatch: the published half still authorizes its repairs.
    """
    try:
        return artifact_store_mod.staged_findings(runs_dir, run_id)
    except (OSError, ValueError):
        return ()


def write_report(runs_dir, run_id, payload):
    """Validate and atomically store the run's one Generic Findings Import envelope."""
    validation = validate_report(payload)
    if not validation.valid:
        raise ValueError(f"AIST report is invalid: {list(validation.errors)}")
    path = run_folder.aist_report_file(runs_dir, run_id)
    kernel_mod.atomic_jdump(path, payload)
    return path


def _render_impact(impact):
    """Render impact bullets into the import schema's text field."""
    return "\n".join(f"- {line}" for line in impact)


def _render_steps(steps):
    """Render structured reproduction steps as Markdown."""
    lines = []
    for index, step in enumerate(steps, start=1):
        if isinstance(step, dict):
            action = step.get("action", "")
            request = step.get("request", "")
            expect = step.get("expect", "")
            lines.append(f"{index}. {action}")
            if request:
                lines.append(f"   Request: `{request}`")
            if expect:
                lines.append(f"   Expected: {expect}")
        else:
            lines.append(f"{index}. {step}")
    return "\n".join(lines)


def curated_finding_to_generic(finding, verdict):
    """Project authored finding content and verdict identity into the existing GFI shape.

    What each authored field becomes in the envelope is declared on the field itself, so this adds only what the
    engine owns: the verdict's identity and the production verdict, which travels as a tag rather than as an
    envelope field.
    """
    payload = aist_envelope_mod.project(finding)
    # The three keys the envelope requires are present even when blank, so a blank one is refused by
    # name rather than raising a validator dump of the whole projected payload — which is both a worse
    # diagnosis and one assembled before the redactor runs. The grade is not re-normalised: its own
    # validator kept what the vocabulary recognises and left everything else as written.
    for required in ("title", "description", "severity"):
        payload.setdefault(required, "")
    payload.update(
        {
            "item": verdict.item,
            "target": verdict.target,
            "check_id": verdict.check_id,
            "prod_status": finding.prod_status or None,
        }
    )
    return GenericFinding.model_validate({key: value for key, value in payload.items() if value is not None})


def assemble_finding(
    generic_finding,
    *,
    inconclusive=False,
    finding_key="",
):
    """Validate and resolve one projected finding into the import schema."""
    errors = validate_generic_finding(generic_finding)
    if errors:
        return None, errors

    finding = GenericFinding.model_validate(generic_finding)
    item = finding.item or finding.title

    assembled = {k: v for k, v in generic_finding.items() if k not in _INTERNAL_PROJECTION_KEYS and v is not None}

    if finding.impact is not None:
        assembled["impact"] = _render_impact(finding.impact)
    if finding.steps_to_reproduce is not None:
        assembled["steps_to_reproduce"] = _render_steps(finding.steps_to_reproduce)

    # The engine's own report is not linked: the finding's reader is outside the network that serves it.
    assembled["references"] = "\n".join(str(reference) for reference in finding.references or [])

    if finding.cvssv3_score is not None:
        assembled["cvssv3_score"] = float(finding.cvssv3_score)

    dedup_id = finding_key or unique_id_from_tool(finding.check_id, item, finding.target)
    assembled["unique_id_from_tool"] = dedup_id
    # AIST uses both fields for canonical and re-import deduplication.
    assembled["vuln_id_from_tool"] = dedup_id
    assembled["dynamic_finding"] = True

    tags = ["dast"]
    if inconclusive:
        tags.append("inconclusive")
    if finding.prod_status:
        tags.append(finding.prod_status)
    assembled["tags"] = tags

    return assembled, []


def declared_repository_keys(runs_dir, run_id):
    """The repository identities this run's target is triggered by and published under, primary first.

    Read from the run's own frozen target rather than from the spec, so a report describes the keys the
    run was armed with — which also keeps a run resolved before the keys existed on the shape it was
    armed for. These are the only names a section or a published revision may carry, because the
    consuming platform refuses a report naming a key its own binding was not given.
    """
    resolved = kernel_mod.jload(run_folder.resolved_target_file(runs_dir, run_id), {})
    keys = resolved.get("repository_keys") if isinstance(resolved, dict) else None
    return tuple(str(key) for key in keys or () if str(key).strip())


def _finding_repository(provenance, *, repository_keys):
    """Which repository a finding is published under: the work it came from names it, else the primary key.

    The work is whatever registered the verdict — a plan row or check work an agent proposed. A
    repository the target does not declare is published under the primary key rather than under a key
    the consuming platform would refuse, which would cost the whole report.
    """
    if not repository_keys:
        return ""
    return provenance.repository if provenance.repository in repository_keys else repository_keys[0]


def _repository_sections(findings, *, repository_keys, run_metadata):
    """One section per repository that carries findings, in the target's declaration order."""
    by_repository = {}
    for repository, finding in findings:
        by_repository.setdefault(repository, []).append(finding)
    sections = []
    for repository in repository_keys:
        rows = by_repository.get(repository)
        if not rows:
            continue
        section = {"repository": repository, "findings": rows}
        version = run_metadata.repository_version(repository)
        if version:
            section["version"] = version
        sections.append(section)
    return sections


def _first_last_activity_ts(runs_dir, run_id):
    """The first and last timestamps the run's command trail carries, for the envelope's scan window.

    Only rows that state one: an untimestamped row says nothing about when the scan ran, and taking
    its absent `ts` would publish a null boundary for a trail that has one.
    """
    activity_path = run_folder.activity_log_file(runs_dir, run_id)
    if not os.path.exists(activity_path):
        return None, None
    stamps = [
        row["ts"]
        for row, _line in kernel_mod.jsonl_rows(activity_path)
        if row is not None and row.get("ts")
    ]
    return (stamps[0], stamps[-1]) if stamps else (None, None)


def _published_coverage(coverage, redactor):
    """The coverage section this envelope carries, redacted, or `{}` when the run recorded none."""
    if not coverage.recorded():
        return {}
    written = coverage.model_dump(by_alias=True, exclude_unset=True)
    return redactor.payload(written) if redactor else written


#: Shape admitted for externally supplied spend keys and phase labels.
_SPEND_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ,.:_-]{0,63}")


def publishable_label(value):
    """Whether `value` may be published as a key or label by a process that cannot redact."""
    return isinstance(value, str) and bool(_SPEND_LABEL.fullmatch(value))


def published_token_usage(runs_dir, run_id, *, run_over=None):
    """Collect current spend and admit externally supplied labels by shape. `run_over` is the finalizer's: it
    files the run as over before the lifecycle says so."""
    report = token_usage_mod.collect(runs_dir, run_id, run_over=run_over)
    if not report.total.calls:
        return {}
    published = {
        "total": report.total.model_dump(mode="json"),
        "by_phase": {
            phase: {**usage.model_dump(mode="json"), **(
                {"name": report.phase_label(phase)} if publishable_label(report.phase_label(phase)) else {}
            )}
            for phase, usage in report.by_phase.items()
            if publishable_label(phase)
        },
        "by_agent_type": {
            agent_type: {**usage.model_dump(mode="json"), "agents": report.agents_of_type(agent_type)}
            for agent_type, usage in report.by_agent_type.items()
            if publishable_label(agent_type)
        },
        "by_job": {job_id: _published_job_spend(spend) for job_id, spend in report.by_job.items()
                   if publishable_label(job_id)},
    }
    # Counted integers the engine authored, so no label admission applies. Which measures travel is
    # `PUBLISHED_MEASURES`; neither `by_*` breakdown is among them, and the run's own audit names those.
    economy = report.economy
    if economy.measured():
        published["economy"] = {measure: getattr(economy, measure) for measure in spend_models_mod.PUBLISHED_MEASURES}
    return published


def _published_job_spend(spend):
    """One job's spend as it travels: counts as authored, and every text admitted by shape like any other key."""
    published = spend.model_dump(mode="json")
    return {
        **{name: value for name, value in published.items() if not isinstance(value, str) or publishable_label(value)},
        "checks": [check for check in spend.checks if publishable_label(check)],
    }


def compute_run_metadata(run_id, *, runs_dir, redactor=None):
    """Build metadata, redacting coverage values and shape-validating spend keys."""
    resolved_target = kernel_mod.json_if_present(run_folder.resolved_target_file(runs_dir, run_id), {}) or {}
    source_heads = kernel_mod.json_if_present(run_folder.source_heads_file(runs_dir, run_id), {}) or {}
    launch = kernel_mod.json_if_present(run_folder.workflow_launch_file(runs_dir, run_id), {}) or {}
    scan_started, scan_finished = _first_last_activity_ts(runs_dir, run_id)
    run_state = kernel_mod.json_if_present(run_folder.run_state_file(runs_dir, run_id), {}) or {}
    if scan_finished is None:
        scan_finished = run_state.get("updated_at")
    coverage = plan_models_mod.SurfaceCoverage.of(run_state.get("coverage"))

    return RunMetadata(
        run_id=run_id,
        target=resolved_target.get("target_name"),
        product_family=resolved_target.get("product_family"),
        tier=resolved_target.get("tier"),
        run_type=resolved_target.get("run_type"),
        stand=resolved_target.get("stand"),
        target_host=resolved_target.get("target_host"),
        source_commits=source_heads,
        stand_selection=_ranked_stand_selection(launch),
        scan_started=scan_started,
        scan_finished=scan_finished,
        coverage=_published_coverage(coverage, redactor),
        token_usage=published_token_usage(runs_dir, run_id),
    )


def _ranked_stand_selection(launch):
    """The run's own stand ranking from its launch record, or None when it ranked no stand. Where the
    record sits is this reader's only concern; `ranked_selection` owns what travels."""
    resolution = launch.get("host_resolution") if isinstance(launch, dict) else None
    selected = resolution.get("selected_stand") if isinstance(resolution, dict) else None
    return stand_selection_mod.ranked_selection(selected) or None


def _validation_code(error):
    """A stable machine code for an excluded finding without publishing diagnostic prose."""
    if error.startswith("missing required"):
        return "MISSING_REQUIRED_FIELD"
    if error.startswith("undeclared field"):
        return "UNDECLARED_FIELD"
    if error.startswith("no curated report"):
        return "CURATED_REPORT_MISSING"
    # A NUL is a conclusion a repair may not rewrite — it can sit in the finding's own prose, and the
    # repair path rewrites only the structured integration fields. Mapped here rather than left to the
    # fallback, which publishes `FINDING_INVALID` beside any second code and that name is not in the
    # exclusion vocabulary the integration declares.
    if error.startswith("field holds a NUL"):
        return "CURATED_REPORT_INVALID"
    # A value the platform cannot store is a defect in how the finding was generated, and the code is
    # the one `_PRIMARY_REPAIR_CODES` admits, so the run's own repair job is handed the exact sidecar
    # rather than the finding being dropped.
    if error.startswith("field too long"):
        return "INVALID_FIELD_VALUE"
    if "must be" in error or "not in" in error or "not numeric" in error:
        return "INVALID_FIELD_VALUE"
    return "FINDING_INVALID"


def _curated_sources(reports_dir, run_id):
    """Load the existing curated sidecars through their one domain reader."""
    return finding_sidecar.for_run(reports_dir, run_id)


def _source_for_verdict(sources, verdict, *, run_id, results=None):
    matches = finding_sidecar.for_result_identity(
        sources,
        item=verdict.item,
        target=verdict.target,
        verdict_id=verdict.identity,
        results=results,
    )
    if len(matches) == 1:
        return matches[0], None
    if len(matches) > 1:
        return None, "CURATED_REPORT_AMBIGUOUS"
    expected_prefix = report_tree.finding_base_prefix(run_id, verdict.item)
    malformed = [source for source in sources if not source.readable and source.base.startswith(expected_prefix)]
    if len(malformed) == 1:
        return None, "CURATED_REPORT_INVALID"
    if len(malformed) > 1:
        return None, "CURATED_REPORT_AMBIGUOUS"
    return None, "CURATED_REPORT_MISSING"


def _excluded_verdict(verdict, *codes):
    return {
        **({"finding_ref": str(verdict.check_id), "check_id": str(verdict.check_id)} if verdict.check_id else {}),
        "validation_codes": sorted(set(codes)),
    }


@dataclass(frozen=True, slots=True)
class CuratedAssembly:
    #: `(repository, finding)` pairs. The repository is the section the finding is published in and is
    #: blank for a target declaring no repository keys; it is never a field of the finding itself,
    #: because the consuming platform stores no column for it.
    findings: tuple[tuple[str, dict], ...]
    exclusions: tuple[dict, ...]
    errors: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class CuratedVerdictResult:
    finding: dict | None = None
    exclusion: dict | None = None
    errors: tuple[str, ...] = ()


def _invalid_curated_verdict(verdict, *codes, errors):
    return CuratedVerdictResult(
        exclusion=_excluded_verdict(verdict, *codes),
        errors=tuple(f"{verdict.check_id or verdict.item}: {error}" for error in errors),
    )


def _load_curated_finding(source, verdict):
    with open(source.path, encoding="utf-8") as handle:
        source_payload = json.load(handle)
    if not isinstance(source_payload, dict):
        raise ValueError("curated report is not a JSON object")
    if verdict.status == VerdictStatus.INCONCLUSIVE:
        if "severity_estimate" not in source_payload:
            raise ValueError("inconclusive sidecar has no severity_estimate")
        return finding_models_mod.InconclusiveFinding.model_validate(source_payload)
    if not isinstance(source_payload.get("severity"), dict):
        raise ValueError("confirmed sidecar has no severity object")
    return finding_models_mod.CuratedFinding.model_validate(source_payload)


def _project_curated_finding(finding, verdict, source, *, redactor):
    finding_errors = finding_models_mod.integration_signal_errors(finding)
    if finding_errors:
        raise ValueError("; ".join(finding_errors))
    generic = curated_finding_to_generic(
        finding,
        verdict,
    ).model_dump(by_alias=True, exclude_unset=True)
    if redactor is not None:
        public = redactor.payload(generic)
        for identity in _INTERNAL_PROJECTION_KEYS:
            if identity in generic:
                public[identity] = generic[identity]
        generic = public
    return assemble_finding(
        generic,
        inconclusive=isinstance(finding, finding_models_mod.InconclusiveFinding),
        finding_key=verdict.finding_key,
    )


def _assemble_curated_verdict(
    verdict, provenance, *, sources, run_id, reports_dir, redactor, results
):
    """One qualifying verdict as a published finding, given the registered work it came from."""
    provenance_error = result_identity_mod.registered_check_mismatch(
        provenance,
        asset=verdict.target,
    )
    if provenance is None or provenance_error:
        return _invalid_curated_verdict(
            verdict,
            "CHECK_PROVENANCE_INVALID",
            errors=("check provenance is missing or does not match the exact verdict item/target",),
        )
    source, source_error = _source_for_verdict(sources, verdict, run_id=run_id, results=results)
    if source_error:
        return _invalid_curated_verdict(verdict, source_error, errors=(source_error.lower(),))
    html_path = report_tree.finding_report(reports_dir, source.program, source.base)
    if not os.path.isfile(html_path):
        return _invalid_curated_verdict(
            verdict,
            "CURATED_REPORT_MISSING",
            errors=("curated report HTML is missing",),
        )
    try:
        finding = _load_curated_finding(source, verdict)
        assembled, finding_errors = _project_curated_finding(
            finding,
            verdict,
            source,
            redactor=redactor,
        )
    except (AttributeError, TypeError, ValueError) as error:
        assembled = None
        finding_errors = [f"curated report is invalid: {error}"]
    if finding_errors:
        codes = sorted({_validation_code(error) for error in finding_errors} or {"CURATED_REPORT_INVALID"})
        if codes == ["FINDING_INVALID"]:
            codes = ["CURATED_REPORT_INVALID"]
        return _invalid_curated_verdict(verdict, *codes, errors=finding_errors)
    return CuratedVerdictResult(finding=assembled)


def _assemble_curated_findings(
    run_id,
    *,
    runs_dir,
    reports_dir,
    redactor,
    repository_keys,
) -> CuratedAssembly:
    sources = _curated_sources(reports_dir, run_id)
    findings = []
    exclusions = []
    errors = []
    # The refusing reader, once: the envelope this feeds is what the integrator receives, so a verdict file
    # present and unreadable stops the export by name rather than shipping it as a run that found none.
    results = check_publication_mod.recorded_results(runs_dir, run_id)
    read = result_identity_mod.memoizing_json_reader()
    jobs = ledger_view_mod.projected_ledger(runs_dir, run_id).jobs
    with_a_job = {
        results.identity_of(result_identity_mod.job_result_address(job)) for job in jobs
        if job.queue_name == DerivedQueueName.REPORT
    }
    outdated = with_a_job - queue_updates_mod.current_reports(jobs, results)
    for verdict in results.rows:
        told_by = {row.identity for row in report_lookup_mod.told_by(sources, results, verdict)}
        if verdict.identity not in told_by:
            if told_by & outdated:
                # The report that is to tell it was not written with it, and it has none of its own.
                unwritten = _invalid_curated_verdict(
                    verdict, "CURATED_REPORT_MISSING", errors=("the report this finding was left to does not hold it",))
                exclusions.append(unwritten.exclusion)
                errors.extend(unwritten.errors)
            continue
        provenance = result_identity_mod.registered_check_source(runs_dir, run_id, verdict.check_id, load_json=read)
        result = _assemble_curated_verdict(
            verdict,
            provenance,
            sources=sources,
            run_id=run_id,
            reports_dir=reports_dir,
            redactor=redactor,
            results=results,
        )
        if result.finding is not None:
            findings.append((_finding_repository(provenance, repository_keys=repository_keys), result.finding))
        if result.exclusion is not None:
            exclusions.append(result.exclusion)
        errors.extend(result.errors)
    return CuratedAssembly(tuple(findings), tuple(exclusions), tuple(errors))


#: How the consuming platform recognises this engine's report.
_ENVELOPE_IDENTITY = {"name": "DAST", "type": "DAST Autonomous Scan"}


def assemble_curated_envelope(
    run_id,
    *,
    runs_dir,
    reports_dir,
    redactor=None,
):
    """Build the production envelope from curated reports plus engine-owned verdict facts."""
    retested = tuple(RetestedFindings(runs_dir, run_id))
    if retested:
        return _retest_envelope(run_id, retested, runs_dir=runs_dir, redactor=redactor), []
    repository_keys = declared_repository_keys(runs_dir, run_id)
    assembly = _assemble_curated_findings(
        run_id,
        runs_dir=runs_dir,
        reports_dir=reports_dir,
        redactor=redactor,
        repository_keys=repository_keys,
    )
    assembled_findings = list(assembly.findings)
    excluded = list(assembly.exclusions)
    errors = list(assembly.errors)
    run_metadata = _published_metadata(run_id, repository_keys, runs_dir=runs_dir, redactor=redactor)
    if excluded:
        run_metadata.delivery_quality = plan_models_mod.DeliveryQuality.PARTIAL
        run_metadata.audit_state = plan_models_mod.AuditState.INCOMPLETE
        run_metadata.findings_complete = False
        run_metadata.excluded_findings = excluded
        run_metadata.excluded_findings_total = len(excluded)
        run_metadata.excluded_findings_truncated = False
    envelope = dict(_ENVELOPE_IDENTITY)
    # The consuming platform files each section against its own project, so a target published under
    # several repositories states which one each finding belongs to. One published under a single
    # repository has nothing to split, and that platform reads the flat list as one section — so the
    # sectioned shape is what a split actually requires, not what every target carries.
    sections = (
        _repository_sections(assembled_findings, repository_keys=repository_keys, run_metadata=run_metadata)
        if len(repository_keys) > 1
        else []
    )
    if sections and all(section.get("version") for section in sections):
        envelope["results"] = sections
    else:
        # A section whose repository resolved no revision is refused by the platform, and it refuses
        # the WHOLE report — every other repository's findings with it. An unread head is an ordinary
        # state of an unsynced clone, so the run delivers the flat list instead and loses the split
        # rather than the findings.
        #
        # Named in the quality group, which holds ONE value and already holds `partial` when this run
        # also excluded a finding. The stronger shortfall wins and the lost split is then not
        # separately visible; terminal finalization keeps whichever of the two is weaker.
        if sections and run_metadata.delivery_quality is None:
            # The quality fields travel as one group, so naming the degradation means answering all
            # three. `unavailable` is what this boundary knows about the audit, which runs after it.
            run_metadata.delivery_quality = plan_models_mod.DeliveryQuality.DEGRADED
            run_metadata.audit_state = plan_models_mod.AuditState.UNAVAILABLE
            run_metadata.findings_complete = True
        envelope["findings"] = [finding for _repository, finding in assembled_findings]
        version = run_metadata.version_string()
        if version:
            envelope["version"] = version
    envelope["dast_run_metadata"] = run_metadata.model_dump(exclude_none=True)
    return envelope, errors


def _retest_envelope(run_id, retested, *, runs_dir, redactor):
    """The envelope of a re-test run: what it says about a finding is an answer, never a finding of its own."""
    metadata = _published_metadata(
        run_id, declared_repository_keys(runs_dir, run_id), runs_dir=runs_dir, redactor=redactor)
    answers = RetestAnswers.of_run(runs_dir, run_id).to_wire(retested)
    version = metadata.version_string()
    return {
        **_ENVELOPE_IDENTITY,
        "findings": [],
        **({"version": version} if version else {}),
        "dast_run_metadata": metadata.model_dump(exclude_none=True),
        "retests": [redactor.payload(answer) for answer in answers] if redactor else answers,
    }


def _published_metadata(run_id, repository_keys, *, runs_dir, redactor):
    """The run's metadata, naming the commits of the repositories the target publishes under."""
    metadata = compute_run_metadata(run_id, runs_dir=runs_dir, redactor=redactor)
    if repository_keys:
        metadata.source_commits = metadata.published_source_commits(repository_keys)
    return metadata


def export_findings(run_id, *, settings):
    """Publish the run's Generic Findings Import envelope through the production path."""
    layout = settings.layout
    envelope, errors = assemble_curated_envelope(
        run_id,
        runs_dir=layout.runs_dir,
        reports_dir=layout.reports_dir,
        # This is the boundary that publishes, so this is where the redactor is supplied.
        redactor=secret_scrub_mod.project_redactor(layout.project_root, layout.database_path),
    )
    report_path = write_report(layout.runs_dir, run_id, envelope)
    return report_path, envelope, errors


def report_format():
    """The envelope contract, assembled from the one declaration of each part.

    What a reader asks this for is which fields travel, what belongs in each, and what the consuming
    platform can store. Every answer is read from the fields themselves, so this cannot describe a
    contract the export does not apply.
    """
    return {
        "envelope": {
            "name": "DAST",
            "type": "DAST Autonomous Scan",
            "findings_in": (
                "A target whose `integration.repository_keys` names more than one repository publishes "
                "`results`: one section per key, each with `repository`, `findings`, and an optional "
                f"`version` of at most {aist_validation_mod.SECTION_VERSION_WIDTH} characters. One "
                "naming a single key, or none, publishes the flat `findings` list, which the platform "
                "reads as one section. A finding never carries a repository field of its own — the "
                "section is where that fact lives."
            ),
            "retests_in": (
                "A run launched to re-test findings publishes `retests` beside an empty `findings`: one row per "
                "finding and address, with the caller's `finding_id`, `status` "
                f"({', '.join(sorted(RETEST_STATUSES))}), the `reasoning`, what a partial fix closed (`fixed_part`), "
                "where the finding was found, and whether it was found on production and re-tested elsewhere "
                "(`awaits_production`)."
            ),
        },
        "vocabularies": {
            "severity": list(finding_models_mod.GRADES),
            "prod_status": list(analysis_models_mod.PROD_STATUSES),
        },
        "vocabulary_notes": {
            "prod_status": "Published as a tag rather than as an envelope field. The engine sets it from the run's "
            "recorded production verdict; a stated one is kept only by a run that names no production address.",
        },
        "fields": aist_envelope_mod.contract(
            {
                finding_models_mod.ReportKind.CURATED: finding_models_mod.CuratedFinding,
                finding_models_mod.ReportKind.INCONCLUSIVE: finding_models_mod.InconclusiveFinding,
            }
        ),
    }


def cmd_report_format(args, *, settings):
    """Print the envelope contract, which is what an agent asks the engine for on demand."""
    del args, settings
    print(json.dumps(report_format(), indent=2, sort_keys=True))
    return 0


class ExportFormat(StrEnum):
    """The envelope formats `export-findings` writes."""

    GENERIC_AIST = "generic-aist"


def cmd_export_findings(args, *, settings):
    if args.format not in set(ExportFormat):
        print(f"unknown export format {args.format!r}", file=sys.stderr)
        sys.exit(2)

    try:
        report_path, envelope, errors = export_findings(
            args.run_id,
            settings=settings,
        )
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 2
    if errors:
        print(
            f"export-findings {args.run_id}: PARTIAL ({len(errors)} validation error(s)); "
            "schema-valid findings will be delivered with excluded_findings metadata",
            file=sys.stderr,
        )
    print(f"exported {len(envelope_findings(envelope))} finding(s) -> {report_path}")
    # A partial envelope is durable diagnostics, not successful publication. The existing phase-8
    # reduced-delivery path records the shortfall without asking an agent to rewrite derived data.
    return 1 if errors else 0
