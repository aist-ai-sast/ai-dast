"""Evidence validation and durable domain writes for agent results."""

from __future__ import annotations

import os
import sqlite3

from pydantic import ValidationError

from dastlib import (
    authored_files,
    kernel as kernel_mod,
    oob as oob_mod,
    run_folder,
)
from dastlib.domain import (
    agent_execution_models,
    artifact_models,
    check_result_models,
    finding_models as finding_models_mod,
)
from dastlib.domain.artifact_models import LeadStatus
from dastlib.domain.check_result_models import VerdictStatus
from dastlib.findings import (
    aist_validation as aist_validation_mod,
    authored_artifact_store as artifact_store_mod,
    check_publication as check_publication_mod,
)
from dastlib.registry import targets as targets_mod
from dastlib.reporting import findings as finding_reports_mod
from dastlib.run import (
    activity_evidence as activity_evidence_mod,
)
from dastlib.store import history_store as history_store_mod
from dastlib.workflow import (
    agent_check_admission as agent_check_admission_mod,
    result_identity as result_identity_mod,
    store as workflow_store_mod,
)
from dastlib.workflow.agent_input_models import VerifyContext
from dastlib.workflow.agent_result_models import (
    AgentResultInvalid,
    AgentResultRejected,
    PreparedDiscovery,
    PreparedVerification,
)


def _verdict_seqs(verdict):
    return set(check_result_models.cited_evidence_seqs(verdict.evidence_seqs))


def _refuse_asset_outside_registered_work(runs_dir, run_id, results):
    """Refuse a verdict whose asset is not the registered work's own.

    Asked before any write, so the rejection is typed and the settle counts it against the retry cap
    rather than requeuing the job unbounded.
    """
    for entry in results:
        source = result_identity_mod.registered_check_source(runs_dir, run_id, entry.verdict.check_id)
        mismatch = result_identity_mod.registered_check_mismatch(source, asset=entry.verdict.target)
        if mismatch:
            raise AgentResultRejected(
                f"verdict {entry.verdict.check_id!r} {mismatch} does not match registered work"
            )


def _refuse_address_outside_production_validation(job, results):
    """A production-validation verdict names the asset AND the item the engine assigned it.

    Both coordinates, because the row that answers the gate is addressed by `(check_id, item, target)`
    — `check_result_models.production_answer_address`. A verdict that relabels its item satisfies the
    asset check, is accepted, and then cannot complete its job for a required output nothing in the run
    satisfies, with no refusal naming the field that was wrong.

    `AgentResultInvalid`, not the `AgentResultRejected` its neighbour raises, and the difference is the
    one those two types carry: a verdict naming work this run never registered cannot be corrected, so
    it settles and counts against the bound, while a relabelled item is the settling session's own to
    fix from the refusal text. The attended route leaves the claim with that session for exactly this,
    and the unattended runner corrects once in-session and then settles the attempt futile.
    """
    assigned = set(job.inputs)
    for entry in results:
        if entry.verdict.target != job.validation_asset:
            raise AgentResultInvalid("prodval verdict does not name the exact validation_asset")
        if assigned and entry.verdict.item not in assigned:
            raise AgentResultInvalid("prodval verdict does not name the exact item it was assigned")


def validate_check_payload(runs_dir, run_id, job, results, *, graded):
    """Refuse an answer that is not the assigned work's; `graded` are the statuses whose verdicts its author grades."""
    expected_ids = workflow_store_mod.expected_result_check_ids(runs_dir, run_id, job)
    actual_ids = [entry.verdict.check_id for entry in results]
    identities = [(entry.verdict.target, entry.verdict.check_id) for entry in results]
    if sorted(actual_ids) != sorted(expected_ids) or len(actual_ids) != len(set(actual_ids)):
        raise AgentResultRejected(f"result check ids {actual_ids!r} do not exactly cover assignment {expected_ids!r}")
    if len(identities) != len(set(identities)):
        raise AgentResultRejected("a grouped result may publish each assigned verdict only once")
    if result_identity_mod.validates_production(job):
        _refuse_address_outside_production_validation(job, results)
    else:
        _refuse_asset_outside_registered_work(runs_dir, run_id, results)
    available = activity_evidence_mod.citable(runs_dir, run_id)
    for entry in results:
        verdict = entry.verdict
        cited = _verdict_seqs(verdict)
        fault = activity_evidence_mod.fault(cited, available)
        if fault and verdict.status in check_result_models.VERDICT_STATUSES:
            raise AgentResultInvalid(
                f"verdict {verdict.check_id!r} is '{verdict.status}', so its `evidence_seqs` must cite the "
                f"activity sequences that back it, and it {fault}"
            )
        _refuse_unfinished_verdict(verdict, entry.decision, graded=graded)
        _refuse_safe_from_an_unusable_channel(runs_dir, run_id, job, verdict)


def _refuse_unfinished_verdict(verdict, decision, *, graded):
    """Refuse a verdict that lacks what its status needs, naming everything at once: its author gets one correction."""
    inconclusive, vulnerable = (verdict.status == status for status in (VerdictStatus.INCONCLUSIVE, VerdictStatus.VULN))
    faults = _trace_faults(decision) if vulnerable else []
    stated = any(line.strip() for line in verdict.blocking_precondition)
    if stated and not inconclusive:
        faults.append("with a `blocking_precondition`, which only an `inconclusive` verdict states")
    if inconclusive and not stated:
        faults.append("without a `blocking_precondition` naming what was missing to settle it")
    if verdict.status in graded and not verdict.grade:
        faults.append(f"without a `severity.label` from {list(finding_models_mod.GRADES)}")
    if vulnerable and verdict.status in graded:
        faults += _vector_faults(verdict)
    _refuse_faults(verdict, faults)


def refuse_incomplete_regrade(verdict):
    """Refuse a production grade without its vector: the report would publish it in place of a complete one."""
    if verdict.status == VerdictStatus.VULN and verdict.grade:
        _refuse_faults(verdict, _vector_faults(verdict))


def _vector_faults(verdict):
    if verdict.severity and verdict.severity.cvss_vector.strip():
        return []
    return ["without the CVSS 3.1 vector in `severity.cvss_vector`"]


def _trace_faults(decision):
    """What the audit would reject about a settled verdict's decision trace."""
    if decision is None:
        return ["with no decision trace, and this answer carries one"]
    unmet = decision.inadequacy_reasons()
    return ["with a decision trace the audit rejects: " + "; ".join(unmet)] if unmet else []


def _refuse_faults(verdict, faults):
    if faults:
        raise AgentResultInvalid(f"check {verdict.check_id} settles `{verdict.status}` " + "; and ".join(faults))


def refuse_unproven_retest(verdict, decision):
    """Refuse a "fixed" nothing demonstrates, an answer its own addresses contradict, and a partial fix stated on a
    verdict that leaves nothing open."""
    _refuse_contradicted_retest(verdict)
    if verdict.status == VerdictStatus.SAFE:
        _refuse_faults(verdict, _trace_faults(decision))
    if verdict.fixed_part.strip() and verdict.status != VerdictStatus.VULN:
        raise AgentResultInvalid(
            f"check {verdict.check_id} states `fixed_part` on a `{verdict.status}` verdict; a partial fix leaves the "
            "defect `vuln`, and a complete one is `safe` with `fixed_part` blank"
        )


def _refuse_contradicted_retest(verdict):
    checked = [row.address.strip() for row in verdict.retested_addresses]
    if not all(checked) or len(set(checked)) != len(checked):
        raise AgentResultInvalid(f"check {verdict.check_id} must name each address in `retested_addresses`, each once")
    together = check_result_models.RetestedAddress.together(verdict.retested_addresses)
    if together is None and verdict.status != VerdictStatus.INCONCLUSIVE:
        raise AgentResultInvalid(
            f"check {verdict.check_id} settles `{verdict.status}` and names no address it checked in "
            "`retested_addresses`")
    if together is not None and together != verdict.status:
        raise AgentResultInvalid(
            f"check {verdict.check_id} settles `{verdict.status}` while its `retested_addresses` say `{together}`: "
            "the finding is `vuln` while one address has it, and `safe` only when every one is")


def _refuse_safe_from_an_unusable_channel(runs_dir, run_id, job, verdict):
    """A `safe` may not rest on a callback that could not have arrived.

    A blind claim concludes from the target NOT calling back. When this job's channel was never usable, an
    absent callback says nothing about the target — so `safe` is a verdict the run's own record contradicts,
    and `inconclusive` naming the channel is the honest one. Stated in `oob-callback.md`; enforced here
    because a rule that only skill prose carries has exactly the force the hardcoded callback domains had.

    Conditioned on evidence rather than applied to every check: most checks are not blind, and refusing
    their `safe` because a run has no channel would reject work that never needed one. The condition is
    that this job went to its channel — which the `oob` command records as it happens, so the answer does
    not depend on how a command was spelled.

    Two ways the channel can have failed this job, and both are read. The channel record answers "was one
    ever registered"; the reach record answers "did a poll refuse". They differ: a channel that bound at
    packet build and then could not be polled still reads `bound`, so the first alone would take the
    `safe` the poll had just told the job it could not have.
    """
    if verdict.status != VerdictStatus.SAFE:
        return
    address = oob_mod.ChannelAddress(runs_dir, run_id, job.job_id)
    try:
        if not oob_mod.reached(address):
            return
    except oob_mod.OobError as error:
        raise AgentResultInvalid(
            f"check {verdict.check_id} settles `safe`, but {error} — record `inconclusive` naming the channel"
        ) from error
    channel = oob_mod.read_channel(address)
    if oob_mod.refused(address):
        raise AgentResultInvalid(
            f"check {verdict.check_id} settles `safe` from an absent callback, but this job's channel "
            f"refused its poll — nothing was tested; record `inconclusive` naming the channel"
        )
    if channel.usable:
        return
    raise AgentResultInvalid(
        f"check {verdict.check_id} settles `safe` from an absent callback, but this job's channel "
        f"is {channel.status} ({channel.detail}) — record `inconclusive` naming the channel"
    )


def store_redacted_json(path, payload, redactor):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    kernel_mod.atomic_jdump(path, redactor.payload(payload), ensure_ascii=False)


def reserved_revisions(prepared_input, entries):
    """The revision each verdict replaces, from the slots its own packet reserved.

    Read before any write: a verdict naming no reserved slot, or a packet reserving none, is a
    deterministic rejection rather than a publication this host could retry into working.
    """
    try:
        packet = agent_execution_models.AgentExecutionInput.model_validate_json(prepared_input)
    except ValidationError as error:
        raise AgentResultRejected(f"this job's handout cannot be read back: {error}") from error
    slots = {(slot.check_id, slot.target): slot.expected_revision for slot in packet.assignment.result_slots}
    if not slots:
        raise AgentResultRejected("this check packet reserved no result slot to publish against")
    reserved = {}
    for entry in entries:
        key = (entry.verdict.check_id, entry.verdict.target)
        if key not in slots:
            raise AgentResultRejected("verdict does not name an assigned result slot")
        reserved[key] = slots[key]
    return reserved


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
    store_redacted_json(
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


def prepare_verification(runs_dir, run_id, job, payload, redactor, prepared_input):
    artifact = payload.verification
    if artifact.item != job.queue_item or (job.scope and artifact.target != job.scope[0]):
        raise AgentResultInvalid("verification identity differs from its exact source verdict")
    source = _source_verdict(runs_dir, run_id, job)
    if source is None or check_result_models.is_production_validation(source.check_id):
        raise AgentResultInvalid("verify needs one exact source verdict")
    packet = agent_execution_models.AgentExecutionInput.model_validate_json(prepared_input)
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
    # The trace replaces the verdict's own, so it is held to the bar the audit holds a vuln to.
    _refuse_unfinished_verdict(
        updated, payload.decision, graded=(VerdictStatus.VULN, VerdictStatus.INCONCLUSIVE))
    check_publication_mod.validate_check(runs_dir, run_id, updated, redactor=redactor)
    return PreparedVerification(
        artifact_path=run_folder.verification_file(runs_dir, run_id, job.job_id),
        artifact=artifact,
        updated_verdict=updated,
        expected_revision=expected_revision,
        source_verdict_id=source.identity,
    )


def apply_verification(runs_dir, run_id, job, payload, prepared, redactor):
    try:
        check_publication_mod.record_check(
            runs_dir, run_id, prepared.updated_verdict, redactor=redactor, decision=payload.decision,
            expected_revision=prepared.expected_revision, author=job.job_id, attempt=job.attempt,
        )
    except check_result_models.CheckResultRevisionConflict as error:
        raise AgentResultRejected(str(error)) from error
    store_redacted_json(
        prepared.artifact_path,
        {**prepared.artifact.model_dump(by_alias=True, exclude_unset=True),
         "source_verdict_id": prepared.source_verdict_id},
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
    if finding.source_item != job.queue_item:
        raise AgentResultInvalid("report finding does not name the exact source item")
    if payload.tracker_record is not None:
        raise AgentResultInvalid("tracker publication belongs to the host, not the report session")

    # No board: a run's board is rebuilt at publication, not between agent results, so the duplicate-overlap
    # note has no row to attach to while the run is still working.
    published = artifact_store_mod.store_finding(
        finding, run_id=run_id, redactor=redactor, **_finding_publication(layout)
    )
    return published


def validate_report(job, payload, redactor):
    finding = payload.finding
    if finding.source_item != job.queue_item:
        raise AgentResultInvalid("report finding does not name the exact source item")
    if payload.tracker_record is not None:
        raise AgentResultInvalid("tracker publication belongs to the host, not the report session")
    # As it will be stored: a redaction marker can be longer than what it replaces.
    errors = aist_validation_mod.authoring_errors(
        type(finding).model_validate(redactor.payload(finding.model_dump(by_alias=True, exclude_unset=True))))
    if errors:
        raise AgentResultInvalid("invalid report finding: " + "; ".join(errors))


def validate_research_evidence(runs_dir, run_id, payload):
    if not payload.evidence_seqs and not payload.evidence_files:
        raise AgentResultInvalid("completed research needs evidence sequences or evidence files")
    available = activity_evidence_mod.citable(runs_dir, run_id)
    if payload.evidence_seqs and (fault := activity_evidence_mod.fault(payload.evidence_seqs, available)):
        raise AgentResultInvalid(f"the research result {fault}")
    run_dir = os.path.realpath(run_folder.run_dir(runs_dir, run_id))
    for reference in payload.evidence_files:
        try:
            authored_files.regular_file_inside(run_dir, os.path.realpath(os.path.join(run_dir, reference)))
        except ValueError as error:
            raise AgentResultInvalid(f"research evidence file is absent or outside the run: {reference!r}") from error
