"""Validate and apply one named agent contract result through existing domain owners."""

from __future__ import annotations

from dastlib import (
    prepared_runbook,
    run_folder,
    secret_scrub as secret_scrub_mod,
)
from dastlib.domain.accepted_result_legacy import current_result
from dastlib.domain.runbook_artifact_models import ResourceKind
from dastlib.domain.workflow_models import JobStatus
from dastlib.workflow import (
    agent_result_evidence as result_evidence_mod,
    agent_result_publication as result_publication_mod,
    engine as workflow_engine_mod,
    facts as facts_mod,
)
from dastlib.workflow.agent_result_application import (
    AgentResultApplication,
    AgentResultApplicationServices,
)
from dastlib.workflow.agent_result_models import (
    AgentResultApplicator,
    AgentResultInvalid,
    AgentResultRejected,
    AppliedContractResult,
    HeldAgentDecision,
    PreparedDiscovery,
    PreparedRunbookPublication,
    PreparedToolGrowth,
    PreparedToolHistory,
    PreparedVerification,
    ResultApplicationContext,
)
from dastlib.workflow.agent_result_policy import AGENT_CHECK_PHASE
from dastlib.workflow.agent_result_validation import (
    validate_agent_result,
    without_runbook_surplus as _without_runbook_surplus,
    without_withheld_fields as _without_withheld_fields,
)
from dastlib.workflow.agent_tool_growth import (
    close_tool_estate as _close_tool_estate,
    prepare_tool_growth as _prepare_tool_growth,
)

__all__ = (
    "AgentResultApplicator",
    "AgentResultInvalid",
    "AgentResultRejected",
    "AGENT_CHECK_PHASE",
    "AppliedContractResult",
    "HeldAgentDecision",
    "PreparedDiscovery",
    "PreparedRunbookPublication",
    "PreparedToolGrowth",
    "PreparedToolHistory",
    "PreparedVerification",
    "ResultApplicationContext",
    "apply_agent_result",
    "held_decision_for",
    "replay_agent_result",
    "validate_agent_result",
)

for _public_type in (
    AgentResultApplicator,
    AgentResultInvalid,
    AgentResultRejected,
    AppliedContractResult,
    HeldAgentDecision,
    PreparedDiscovery,
    PreparedRunbookPublication,
    PreparedToolGrowth,
    PreparedToolHistory,
    PreparedVerification,
    ResultApplicationContext,
):
    _public_type.__module__ = __name__


def held_decision_for(row, *, runs_dir, run_id, claim_token):
    """The decision one held job's settle is judged against, read from durable state.

    Assembled here rather than by a caller so every settle receives the complete durable ledger work
    order, including its validation requirements. `HeldAgentDecision` rejects an absent or malformed
    work order rather than supplying a permissive default. The claim token is the caller's, because it
    authorizes which job may be settled rather than stating what the settle owes.
    """
    snapshot = run_folder.agent_input_file(runs_dir, run_id, row.job_id, row.attempt)
    with open(snapshot, encoding="utf-8") as handle:
        agent_input = handle.read()
    return HeldAgentDecision(
        run_id=run_id,
        job_id=row.job_id,
        attempt=row.attempt,
        claim_token=claim_token,
        agent_contract=row.agent_contract,
        agent_input=agent_input,
        work_order=workflow_engine_mod.work_order(row),
    )


def _read_job(store, run_id, job_id):
    matches = [job for job in store.ledger(run_id).jobs if job.job_id == job_id]
    if len(matches) != 1:
        raise AgentResultInvalid(f"held job {job_id!r} is not unique in the ledger")
    return matches[0]


def replay_agent_result(*, layout, run_id, job_id):
    """Finish the exact accepted publication with the same applicator, without a model session."""
    from dastlib.workflow.store import JobConflict, JobInvalid, WorkflowStore

    store = WorkflowStore(
        layout.runs_dir, layout=layout, project_root=layout.project_root, reports_dir=layout.reports_dir,
        redactor=secret_scrub_mod.project_redactor(layout.project_root, layout.database_path),
    )
    job = _read_job(store, run_id, job_id)
    accepted = store.accepted_agent_result(run_id, job_id)
    if accepted is None or job.status != JobStatus.PUBLICATION_PENDING:
        raise AgentResultInvalid("no pending accepted result to replay")
    try:
        decision = held_decision_for(job, runs_dir=layout.runs_dir, run_id=run_id, claim_token=job.claim_token)
        if decision.input_digest != accepted["input_digest"]:
            raise AgentResultInvalid("accepted result input changed before replay")
        # Written to the schema of the engine that accepted it, which an update may since have changed.
        recorded = prepared_runbook.read(layout.runs_dir, run_id).of_kind(ResourceKind.DEPENDENCY)
        stated = current_result(job.agent_contract, accepted["result"], unrecorded_dependencies=[
            row.target for row in facts_mod.declared_dependencies(layout.runs_dir, run_id)
            if row.target not in {held.resource for held in recorded}
        ])
        return apply_agent_result(layout=layout, decision=decision, raw_result=stated, replayed=True)
    except (OSError, ValueError, JobConflict, JobInvalid) as error:
        return store.defer_agent_publication(run_id, job_id, error=str(error))


def apply_agent_result(*, layout, decision, raw_result, replayed=False):
    """Apply a fully validated terminal result and settle the exact held claim last.

    `replayed` says the result is the one already on record for this attempt, read back to be published.
    """
    services = AgentResultApplicationServices(
        project_redactor=secret_scrub_mod.project_redactor,
        normalize_runbook=_without_runbook_surplus,
        normalize_withheld=_without_withheld_fields,
        validate_result=validate_agent_result,
        read_job=_read_job,
        prepare_tool_growth=_prepare_tool_growth,
        close_tool_estate=_close_tool_estate,
        prepare_scope_and_jobs=result_publication_mod.prepare_scope_and_jobs,
        apply_scope_and_jobs=result_publication_mod.apply_scope_and_jobs,
        store_json=result_evidence_mod.store_redacted_json,
    )
    return AgentResultApplication(layout, services, replayed=replayed).apply(decision, raw_result)
