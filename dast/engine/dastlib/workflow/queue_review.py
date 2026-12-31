"""The queue review: one reading of a run's open questions and verdicts before its next checks are chosen.

Proposed checks wait in the ledger's retained leads. When a phase has no work left, one agent session reads
the questions and verdicts no review has covered. This module decides when that session is due and admits the
questions left after it, in the order of `JobLedger.waiting_questions`.
"""

from __future__ import annotations

import hashlib
import json

from dastlib import run_folder
from dastlib.domain import run_phases, workflow_models as workflow_models_mod
from dastlib.domain.queue_review_models import reviewable
from dastlib.domain.workflow_models import AgentContractName, JobOrigin, JobPurpose, WorkflowJob
from dastlib.findings import check_publication as check_publication_mod


def advance(store, run_id, phase):
    """Add the work a finished phase still owes its open questions; whether anything was added.

    Every question and verdict is covered by one review, whatever that review came to, so the loop ends. When
    it failed, questions are admitted by `RejectedProposal.admission_order`: new ones in the order they arrived,
    and one carried from an earlier run by that run's review and the runs that left it.
    """
    if not run_phases.admits_research(phase):
        return False
    if run_folder.stop_requested(store.runs_dir, run_id):
        return False
    results = check_publication_mod.recorded_results(store.runs_dir, run_id)
    questions, verdicts = unreviewed(store.ledger(run_id), results)
    if questions or verdicts:
        store.add_job(run_id, _review_job(phase, [*questions, *verdicts]))
        return True
    return bool(store.admit_waiting_questions(run_id))


def unreviewed(ledger, results):
    """The ids of the waiting questions and of the verdicts no review of this run was handed.

    Verdicts alone are worth a review only when another verdict could answer one of their findings.
    """
    covered = {
        name for job in ledger.jobs if job.agent_contract == AgentContractName.QUEUE_REVIEW for name in job.inputs
    }
    questions = tuple(row.proposal.job_id for row in ledger.waiting_questions if row.proposal.job_id not in covered)
    recorded = reviewable(results)
    verdicts = tuple(row.identity for row in recorded if row.identity not in covered)
    if not questions and (len(recorded) < 2 or not any(row.states_a_finding for row in recorded)):
        return (), ()
    return questions, verdicts


def _review_job(phase, inputs):
    digest = hashlib.sha256(json.dumps(sorted(inputs)).encode()).hexdigest()[:12]
    return WorkflowJob(
        job_id=f"queue-review-{digest}",
        agent_contract=AgentContractName.QUEUE_REVIEW,
        agent_execution_version=workflow_models_mod.AGENT_EXECUTION_VERSION,
        purpose=JobPurpose.VALIDATE,
        objective="Review the proposed checks and compare the findings so far",
        inputs=inputs,
        # Its result model refuses an answer that leaves an input out.
        required_outputs=[],
        origin=JobOrigin.ENGINE,
        # A run without it still checks and reports everything, so a review that cannot settle holds nothing.
        required=False,
        phase=phase,
    )
