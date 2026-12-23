"""Pure row projections from durable run artifacts."""

import glob
import json
import os
from collections.abc import Iterator
from dataclasses import dataclass

from dastlib import kernel as kernel_mod, prepared_runbook, run_folder
from dastlib.domain import (
    analysis_models as analysis_models_mod,
    artifact_models as artifact_models_mod,
    plan_models as plan_models_mod,
    verify_artifact_models as verify_artifact_models_mod,
    workflow_models as workflow_models_mod,
)


@dataclass(frozen=True, slots=True)
class PlanProjectionRow:
    run_id: str
    section: str
    row_id: str
    check_id: str
    item: str
    skill: str
    scope: str
    rationale: str
    status: str
    source_run: str
    source_date: str
    last_tested: str
    origin: str


@dataclass(frozen=True, slots=True)
class QueueProjectionRow:
    run_id: str
    queue: str
    item: str


@dataclass(frozen=True, slots=True)
class ArtifactProjectionRow:
    run_id: str
    artifact_type: str
    item: str
    status: str
    detail: str


@dataclass(frozen=True, slots=True)
class DecisionProjectionRow:
    run_id: str
    decision_key: str
    verdict: str
    summary: str
    conclusion: str
    step_count: int


def json_text(v) -> str:
    if v in (None, "", [], {}):
        return ""
    if isinstance(v, str):
        return v
    try:
        return json.dumps(v, sort_keys=True)
    except Exception:
        return str(v)


def iter_plan_rows(run_id, plan) -> Iterator[PlanProjectionRow]:
    for section in plan_models_mod.PLAN_SECTIONS:
        for row in plan.get(section) or []:
            if not isinstance(row, dict) or not row.get("id"):
                continue
            yield PlanProjectionRow(
                run_id=run_id,
                section=section,
                row_id=row.get("id", ""),
                check_id=row.get("check_id", ""),
                item=row.get("item", ""),
                skill=row.get("skill", ""),
                scope=row.get("scope", ""),
                rationale=row.get("rationale", ""),
                status=row.get("status", ""),
                source_run=row.get("source_run", ""),
                source_date=row.get("source_date", ""),
                last_tested=row.get("last_tested", ""),
                origin=row.get("from", ""),
            )


def iter_queue_items(runs_dir, run_id) -> Iterator[QueueProjectionRow]:
    """A run's OUTSTANDING queue work. The ledger keeps a settled job as a row, so openness is the
    status rather than presence — a projection of every row would carry work already done."""
    ledger = workflow_models_mod.JobLedger.model_validate(
        kernel_mod.json_file_or_default(run_folder.workflow_jobs_file(runs_dir, run_id), {}) or {}
    )
    for job in ledger.jobs:
        if job.queue_name and job.queue_item and job.status in workflow_models_mod.OPEN_JOB_STATUSES:
            yield QueueProjectionRow(run_id=run_id, queue=job.queue_name, item=job.queue_item)


def _cited_seqs(row):
    """What a discovery row cites from the run's activity log, for its index detail; `""` when it cites
    nothing. One rendering, because every evidenced row type now carries the field in one shape."""
    return f"evidence seqs: {','.join(str(seq) for seq in row.evidence_seqs)}" if row.evidence_seqs else ""


def _runbook_records(runs_dir, rid) -> list[ArtifactProjectionRow]:
    """What the run prepared, one index row per resource, value, spec edit and note."""
    runbook = prepared_runbook.read(runs_dir, rid)
    if not runbook.says_anything():
        return []
    out = [ArtifactProjectionRow(
        run_id=rid, artifact_type="runbook", item="__file__", status="present",
        detail=run_folder.runbook_file(runs_dir, rid),
    )]
    for row in runbook.resources:
        detail = row.model_dump(mode="json", exclude_defaults=True, exclude={"resource", "kind", "status"})
        out.append(
            ArtifactProjectionRow(
                run_id=rid,
                artifact_type=f"runbook-{row.kind}",
                item=row.resource,
                status=row.status,
                detail=json_text(detail),
            )
        )
    for name, value in runbook.values.items():
        out.append(
            ArtifactProjectionRow(
                run_id=rid, artifact_type="runbook-value", item=name, status="recorded", detail=value,
            )
        )
    for artifact_type, entries in (("runbook-spec-edit", runbook.spec_edits), ("runbook-note", runbook.notes)):
        for index, entry in enumerate(entries, 1):
            out.append(
                ArtifactProjectionRow(
                    run_id=rid, artifact_type=artifact_type, item=f"item-{index:02d}", status="noted", detail=entry,
                )
            )
    return out


def _version_rows(rid, fingerprints) -> list[ArtifactProjectionRow]:
    """One row per version reading, each under an item of its own."""
    out: list[ArtifactProjectionRow] = []
    seen_versions = set()
    for index, row in enumerate(fingerprints, 1):
        # Keyed by asset and component together: `artifact_records` is keyed on the item, and a pool
        # scenario establishes the same component on several assets.
        item = f"{row.asset}/{row.component}" if row.asset else row.component
        # Two readings of one component on one asset are two rows, not one: the item is the index's key.
        item = f"{item}#{index}" if item in seen_versions else item
        seen_versions.add(item)
        out.append(
            ArtifactProjectionRow(
                run_id=rid,
                artifact_type="discovery-version",
                item=item,
                status="observed",
                detail=json_text(row.model_dump(by_alias=True, exclude_unset=True)),
            )
        )
    return out


def _discovery_records(runs_dir, rid) -> list[ArtifactProjectionRow]:
    """What discovery recorded, one index row per lead, signal and version it named."""
    discovery_path = run_folder.discovery_file(runs_dir, rid)
    discovery = artifact_models_mod.DiscoveryArtifact.model_validate(kernel_mod.jload(discovery_path, {}))
    if not discovery.says_anything():
        return []
    out: list[ArtifactProjectionRow] = []
    out.append(
        ArtifactProjectionRow(
            run_id=rid,
            artifact_type="discovery",
            item="__file__",
            status="present",
            detail=discovery_path,
        )
    )
    out.extend(_version_rows(rid, discovery.version_fingerprints))
    for row in discovery.cves_checked:
        out.append(
            ArtifactProjectionRow(
                run_id=rid,
                artifact_type="discovery-cve",
                item=row.identifier,
                status=row.status,
                detail=" | ".join(value for value in (row.reason, _cited_seqs(row)) if value),
            )
        )
    for row in discovery.new_checks:
        detail = " | ".join(
            value for value in (row.check_id, row.skill, row.scope, row.reason, _cited_seqs(row)) if value
        )
        out.append(
            ArtifactProjectionRow(
                run_id=rid,
                artifact_type="discovery-check",
                item=row.item,
                status=row.status,
                detail=detail,
            )
        )
    for row in discovery.candidate_findings:
        out.append(
            ArtifactProjectionRow(
                run_id=rid,
                artifact_type="discovery-candidate",
                item=row.item,
                status=row.status,
                detail=row.detail,
            )
        )
    for row in discovery.security_signals:
        detail = " | ".join(
            value
            for value in (
                row.provider,
                row.severity,
                row.mapped_target_surface,
                row.correlation_type,
                row.known_version,
            )
            if value
        )
        out.append(
            ArtifactProjectionRow(
                run_id=rid,
                artifact_type="discovery-signal",
                item=row.identifier,
                status=row.validation_status or "pending-validation",
                detail=detail,
            )
        )
    for row in discovery.signal_correlations:
        out.append(
            ArtifactProjectionRow(
                run_id=rid,
                artifact_type="discovery-signal-correlation",
                item=row.signal_key,
                status=row.validation_status or row.correlation_type,
                detail=row.rationale or row.target_surface,
            )
        )
    for row in discovery.advisory_correlations:
        detail = " | ".join(value for value in (row.advisory_source, row.subject, row.detail) if value)
        out.append(
            ArtifactProjectionRow(
                run_id=rid,
                artifact_type="discovery-advisory-correlation",
                item=row.advisory_id,
                status=row.applicability or row.severity,
                detail=detail,
            )
        )
    for row in discovery.validation_candidates:
        detail = " | ".join(value for value in ([row.target_surface] + row.source_signals + [row.reason]) if value)
        out.append(
            ArtifactProjectionRow(
                run_id=rid,
                artifact_type="discovery-validation-candidate",
                item=row.item,
                status=row.status or artifact_models_mod.LeadStatus.PENDING,
                detail=detail,
            )
        )
    for row in discovery.skill_growth:
        out.append(
            ArtifactProjectionRow(
                run_id=rid,
                artifact_type="discovery-skill-growth",
                item=row.item,
                status="proposed",
                detail=json_text(row.payload),
            )
        )
    return out


def _verification_records(runs_dir, rid) -> list[ArtifactProjectionRow]:
    """Each finding's independent verdict."""
    out: list[ArtifactProjectionRow] = []
    for vp in glob.glob(os.path.join(run_folder.verify_dir(runs_dir, rid), "*.json")):
        artifact = verify_artifact_models_mod.VerificationArtifact.model_validate(kernel_mod.jload(vp, {}))
        item = artifact.item or os.path.basename(vp)
        verdict = artifact.verdict or "recorded"
        detail = artifact.prod_scope_hypothesis or vp
        out.append(
            ArtifactProjectionRow(
                run_id=rid,
                artifact_type="verify",
                item=item,
                status=verdict,
                detail=detail,
            )
        )
    return out


def artifact_records_for_run(runs_dir, rid) -> list[ArtifactProjectionRow]:
    return [*_runbook_records(runs_dir, rid), *_discovery_records(runs_dir, rid), *_verification_records(runs_dir, rid)]


def decision_rows_for_run(runs_dir, rid) -> list[DecisionProjectionRow]:
    from dastlib.findings import check_publication

    traces = analysis_models_mod.DecisionTraceSet.from_dict(
        check_publication.load_decisions(runs_dir, rid)
    )
    out: list[DecisionProjectionRow] = []
    for key, trace in traces.items():
        out.append(
            DecisionProjectionRow(
                run_id=rid,
                decision_key=str(key),
                verdict=trace.verdict,
                summary=trace.summary,
                conclusion=trace.conclusion,
                step_count=len(trace.flow),
            )
        )
    return out
