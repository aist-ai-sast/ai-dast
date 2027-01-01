"""Prepares and writes the domain records of an accepted agent result."""

from __future__ import annotations

import sqlite3

from dastlib import (
    kernel as kernel_mod,
    run_folder,
)
from dastlib.domain import (
    agent_execution_models,
    artifact_models,
    check_result_models,
)
from dastlib.domain.artifact_models import LeadStatus
from dastlib.domain.check_result_models import VerdictStatus
from dastlib.findings import (
    authored_artifact_store as artifact_store_mod,
    check_publication as check_publication_mod,
)
from dastlib.registry import targets as targets_mod
from dastlib.reporting import findings as finding_reports_mod
from dastlib.store import history_store as history_store_mod
from dastlib.workflow import (
    agent_check_admission as agent_check_admission_mod,
)
from dastlib.workflow.agent_input_models import VerifyContext
from dastlib.workflow.agent_result_models import (
    AgentResultInvalid,
    AgentResultRejected,
    PreparedDiscovery,
    PreparedVerification,
)


def reserved_revisions(packet):
    """The revision each assigned verdict replaces, from the slots the job's own packet reserved."""
    return {(slot.check_id, slot.target): slot.expected_revision for slot in packet.assignment.result_slots}


def apply_checks(runs_dir, run_id, job, entries, redactor, *, expected_revisions):
    """Publish a job's verdicts against the exact result revisions its packet reserved."""
    return check_publication_mod.record_checks(
        runs_dir, run_id, tuple(entry.verdict for entry in entries), redactor=redactor,
        decisions={(entry.verdict.check_id, entry.verdict.target): entry.decision for entry in entries},
        author=job.job_id, attempt=job.attempt,
        expected_revisions=expected_revisions,
    )


def prepare_discovery(store, layout, run_id, job, discovery, redactor, *, additional_scope=()):
    from dastlib.domain.workflow_models import RejectedProposal

    payload = discovery.model_dump(by_alias=True, exclude_unset=True)
    leads = []
    jobs = []
    rejected = []
    # Each lead is kept as the agent authored it, with what the host decided of it written onto it.
    for lead in discovery.new_checks:
        if lead.status != LeadStatus.PENDING:
            leads.append(lead)
            continue
        child = agent_check_admission_mod.proposed_check(
            store,
            parent_job_id=job.job_id,
            objective=lead.reason or f"Investigate discovery lead {lead.item}",
            skill=lead.skill,
            scope=[lead.scope],
            inputs=[lead.item],
            asset=lead.asset,
            repository=lead.repository,
        )
        admitted_child = store.prepare_proposal(run_id, child, additional_scope=additional_scope)
        if isinstance(admitted_child, RejectedProposal):
            rejected.append(admitted_child)
            leads.append(lead.model_copy(update={"check_id": child.job_id, "status": LeadStatus.ADMISSION_REJECTED}))
            continue
        jobs.append(admitted_child)
        leads.append(lead.model_copy(update={"check_id": admitted_child.job_id}))
    payload["new_checks"] = leads
    return PreparedDiscovery(
        artifact_models.DiscoveryArtifact.model_validate(payload), tuple(jobs), tuple(rejected)
    )


def apply_discovery(layout, run_id, prepared, redactor):
    kernel_mod.store_redacted_json(
        run_folder.discovery_file(layout.runs_dir, run_id),
        prepared.artifact.model_dump(by_alias=True, exclude_unset=True),
        redactor,
    )



def _source_verdict(runs_dir, run_id, job):
    """The one recorded verdict a verify or report job was assigned, or `None` when there is none."""
    try:
        return check_publication_mod.recorded_results(runs_dir, run_id).select(
            verdict_id=job.source_verdict_id, item=job.queue_item, target=job.scope[0] if job.scope else "",
        )
    except ValueError as error:
        raise AgentResultInvalid(str(error)) from error


def prepare_verification(runs_dir, run_id, job, payload, redactor, packet):
    source = _source_verdict(runs_dir, run_id, job)
    if source is None or check_result_models.is_production_validation(source.check_id):
        raise AgentResultInvalid("verify needs one exact source verdict")
    try:
        assigned = VerifyContext.handed(packet, "candidate")
    except ValueError as error:
        raise AgentResultInvalid("verify needs its immutable prepared source verdict") from error
    if assigned is None:
        raise AgentResultInvalid("verify needs its immutable prepared source verdict")
    if assigned.identity != source.identity:
        raise AgentResultRejected("verify source identity changed after the assignment")
    expected_revision = assigned.result_revision
    ruling = agent_execution_models.VerifyRuling(payload.ruling)
    updated = source.model_copy(update={
        "status": ruling.verdict_status, "blocking_precondition": payload.blocking_precondition,
        "severity": payload.severity if ruling.verdict_status != VerdictStatus.SAFE else None,
    })
    check_publication_mod.validate_check(runs_dir, run_id, updated, redactor=redactor)
    return PreparedVerification(
        artifact_path=run_folder.verification_file(runs_dir, run_id, job.job_id),
        artifact=payload.verification.model_copy(update={
            "source_verdict_id": source.identity, "item": source.item, "target": source.target,
            "verdict": ruling.value,
        }),
        updated_verdict=updated,
        expected_revision=expected_revision,
    )


def apply_verification(runs_dir, run_id, job, payload, prepared, redactor):
    try:
        check_publication_mod.record_check(
            runs_dir, run_id, prepared.updated_verdict, redactor=redactor, decision=payload.decision,
            expected_revision=prepared.expected_revision, author=job.job_id, attempt=job.attempt,
        )
    except check_result_models.CheckResultRevisionConflict as error:
        raise AgentResultRejected(str(error)) from error
    kernel_mod.store_redacted_json(
        prepared.artifact_path,
        prepared.artifact.model_dump(by_alias=True, exclude_unset=True),
        redactor,
    )


def _history_db(layout):
    return history_store_mod.HistoryDatabase(layout.database_path, lambda: sqlite3.connect(layout.database_path))


def _finding_publication(layout):
    """What publishing a finding needs beyond the finding and its run."""
    return {
        "layout": layout,
        "history_db": _history_db(layout),
        "load_spec": lambda name: targets_mod.load_target_spec(layout.target_specs_dir, name),
        "render_finding": lambda c, rid, value, out: finding_reports_mod.render_finding(
            c, rid, value, out, layout=layout
        ),
        "render_inconclusive_finding": lambda c, rid, value, out: finding_reports_mod.render_inconclusive_finding(
            c, rid, value, out, layout=layout
        ),
    }


def refresh_production_status(layout, run_id, check_record, redactor):
    """Bring a report published before this production re-test up to its answer."""
    return artifact_store_mod.republish_production_status(
        run_id, check_record, redactor=redactor, **_finding_publication(layout)
    )


def apply_report(layout, run_id, job, payload, redactor):
    """Store one authored report and return what was published, with the engine-owned fields settled.

    The caller publishes the tracker issue and the operator's line from the returned object rather than
    from the payload: a field the engine settles — the production verdict, the triage key — would otherwise
    be announced and filed with the author's value while the sidecar and the export carry the engine's.
    """
    # The run and the source verdict answer these; the contract withholds them from the session.
    settled = {"source_verdict_id": job.source_verdict_id, "prod_status": ""}
    finding = payload.finding.model_copy(update=settled)

    # No board: a run's board is rebuilt at publication, not between agent results, so the duplicate-overlap
    # note has no row to attach to while the run is still working.
    published = artifact_store_mod.store_finding(
        finding, run_id=run_id, redactor=redactor, **_finding_publication(layout)
    )
    return published
