"""Validate and apply one named agent contract result through existing domain owners."""

from __future__ import annotations

from dastlib import kernel as kernel_mod, run_folder, secret_scrub as secret_scrub_mod
from dastlib.domain.workflow_models import JobStatus
from dastlib.workflow import (
    agent_result_publication as result_publication_mod,
    engine as workflow_engine_mod,
)
from dastlib.workflow.agent_result_application import (
    AgentResultApplication,
    AgentResultApplicationServices,
)
from dastlib.workflow.agent_result_models import (
    AgentProposalsReturned,
    AgentResultApplicator,
    AgentResultInvalid,
    AgentResultRejected,
    AppliedContractResult,
    HeldAgentDecision,
    PreparedDiscovery,
    PreparedRunbookPublication,
    PreparedToolGrowth,
    PreparedVerification,
    ResultApplicationContext,
)
from dastlib.workflow.agent_result_policy import AGENT_CHECK_PHASE
from dastlib.workflow.agent_result_validation import (
    validate_agent_result,
    without_withheld_fields as _without_withheld_fields,
)
from dastlib.workflow.agent_tool_growth import (
    close_tool_estate as _close_tool_estate,
    prepare_tool_growth as _prepare_tool_growth,
)

__all__ = (
    "AgentResultApplicator",
    "AgentProposalsReturned",
    "AgentResultInvalid",
    "AgentResultRejected",
    "AGENT_CHECK_PHASE",
    "AppliedContractResult",
    "HeldAgentDecision",
    "PreparedDiscovery",
    "PreparedRunbookPublication",
    "PreparedToolGrowth",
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
        return apply_agent_result(layout=layout, decision=decision, raw_result=accepted["result"], replayed=True)
    except (OSError, ValueError, JobConflict, JobInvalid) as error:
        return store.defer_agent_publication(run_id, job_id, error=str(error))


def apply_agent_result(*, layout, decision, raw_result, replayed=False, returns_proposals=False):
    """Apply a fully validated terminal result and settle the exact held claim last.

    `replayed` says the result is the one already on record for this attempt, read back to be published.
    `returns_proposals` says the session can still correct a check it proposed: one refused for a field its author
    could restate raises `AgentProposalsReturned` before anything is written, and is otherwise kept for a person.
    """
    services = AgentResultApplicationServices(
        project_redactor=secret_scrub_mod.project_redactor,
        normalize_withheld=_without_withheld_fields,
        validate_result=validate_agent_result,
        read_job=_read_job,
        prepare_tool_growth=_prepare_tool_growth,
        close_tool_estate=_close_tool_estate,
        prepare_scope_and_jobs=result_publication_mod.prepare_scope_and_jobs,
        apply_scope_and_jobs=result_publication_mod.apply_scope_and_jobs,
        store_json=kernel_mod.store_redacted_json,
    )
    application = AgentResultApplication(layout, services, replayed=replayed, returns_proposals=returns_proposals)
    return application.apply(decision, raw_result)
