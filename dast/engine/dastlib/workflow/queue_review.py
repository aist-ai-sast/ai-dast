"""The queue review: one reading of a run's open questions and verdicts before its next checks are chosen.

Proposed checks wait in the ledger's retained leads. When a phase has no work left, one agent session reads
the questions and verdicts no review has covered, and this module applies its answer: repeats are resolved,
subjects are ceded between verdicts, and the rest is admitted in the order of `JobLedger.waiting_questions`.
"""

from __future__ import annotations

import hashlib
import json
import os

from dastlib import run_folder
from dastlib.domain import plan_models as plan_models_mod, workflow_models as workflow_models_mod
from dastlib.domain.check_result_models import VERDICT_STATUSES, CededSubject, VerdictStatus
from dastlib.domain.queue_review_models import QuestionDecision
from dastlib.domain.workflow_models import AgentContractName, JobOrigin, JobPurpose, WorkflowJob
from dastlib.findings import check_publication as check_publication_mod


def advance(store, run_id, phase):
    """Add the work a finished phase still owes its open questions; whether anything was added.

    Every question and verdict is covered by one review, whatever that review came to, so the loop ends. When
    it failed, questions are admitted by `RejectedProposal.admission_order`: new ones in the order they arrived,
    and one carried from an earlier run by that run's review and the runs that left it.
    """
    phases = plan_models_mod.PHASES
    if not phases.index(plan_models_mod.RunPhase.DEPTH) <= phases.index(phase) < len(phases) - 1:
        return False
    if os.path.exists(run_folder.stop_sentinel_file(store.runs_dir, run_id)):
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


def reviewable(results):
    """The checks' own verdicts that claim something, which are the ones a review may relate."""
    return tuple(row for row in results.source_verdicts().rows if row.status in VERDICT_STATUSES and row.check_id)


def _review_job(phase, inputs):
    digest = hashlib.sha256(json.dumps(sorted(inputs)).encode()).hexdigest()[:12]
    return WorkflowJob(
        job_id=f"queue-review-{digest}",
        agent_contract=AgentContractName.QUEUE_REVIEW,
        agent_execution_version=workflow_models_mod.AGENT_EXECUTION_VERSION,
        purpose=JobPurpose.VALIDATE,
        objective="Review the proposed checks and compare the findings so far",
        inputs=inputs,
        # What it produces is judged by its applicator, which refuses an answer that leaves an input out.
        required_outputs=[],
        origin=JobOrigin.ENGINE,
        # A run without it still checks and reports everything, so a review that cannot settle holds nothing.
        required=False,
        phase=phase,
    )


def _earlier_relations(results, job_id):
    """The pairs of a verdict and the one it left a subject to that a review before `job_id` recorded."""
    return {
        (row.identity, ceded.owner_verdict_id) for row in results.rows for ceded in row.ceded
        if ceded.related_by and ceded.related_by != job_id
    }


def faults(payload, results, *, questions, verdicts, job_id):
    """What makes one answer unusable, each stated so the same session can correct it.

    What it owes is `questions` and `verdicts`, the ids its packet held: an operator may have admitted a
    question since. What an earlier review left from one verdict to another stays as it stated it: the same subject
    in other words would have the work on both done again.
    """
    related = _earlier_relations(results, job_id)
    recorded = {row.identity: row for row in reviewable(results)}
    owed_verdicts = [name for name in verdicts if name in recorded]
    found = [
        *_coverage_faults("question", [row.question for row in payload.questions], questions, questions),
        *_coverage_faults("verdict", [row.verdict_id for row in payload.verdicts], owed_verdicts, recorded),
    ]
    kept = {row.question for row in payload.questions if row.decision == QuestionDecision.NEW}
    for row in payload.questions:
        found.extend(_question_faults(row, kept, recorded))
    left = {}
    for row in payload.verdicts:
        for relation in row.relations:
            other = recorded.get(relation.verdict_id)
            if other is None or relation.verdict_id == row.verdict_id:
                found.append(f"{row.verdict_id} relates to {relation.verdict_id!r}, which is no other recorded verdict")
            if (relation.verdict_id, row.verdict_id) in related:
                found.append(
                    f"an earlier review already left subjects of {relation.verdict_id} to {row.verdict_id}: leave this "
                    "relation out, and let `remaining` name whatever its `ceded` does not leave elsewhere")
            left.setdefault(relation.verdict_id, set()).add(not relation.remaining.strip())
    found.extend(
        f"the relations to {name} disagree on whether anything remains of it" for name, said in left.items()
        if len(said) > 1
    )
    return tuple(found)


def _coverage_faults(kind, answered, owed, accepted):
    """Each of `owed` is answered once, and nothing outside `accepted` at all."""
    return [
        *(f"{kind} {name} is answered {answered.count(name)} times, not once"
          for name in dict.fromkeys([*owed, *(name for name in answered if name in accepted)])
          if answered.count(name) != 1),
        *(f"{kind} {name!r} is not one this review was given"
          for name in dict.fromkeys(answered) if name not in accepted),
    ]


def _question_faults(row, kept, recorded):
    if not row.title.strip():
        yield f"{row.question} has no `title`"
    if row.decision == QuestionDecision.DUPLICATE and (
        len(row.refs) != 1 or row.refs[0] not in kept or row.refs[0] == row.question
    ):
        yield f"{row.question} is a duplicate, so `refs` names the one other question kept as `new`"
    if row.decision == QuestionDecision.ANSWERED and (
        len(row.refs) != 1 or row.refs[0] not in recorded or not row.settled_by.strip()
        or recorded[row.refs[0]].status == VerdictStatus.INCONCLUSIVE
    ):
        yield (f"{row.question} is answered, so `refs` names the one `vuln` or `safe` verdict that settles it and "
               "`settled_by` its sentence")
    if row.decision == QuestionDecision.NEW and any(name not in recorded for name in row.refs):
        yield f"{row.question} is new, so `refs` names recorded verdicts only"


def ceded_verdicts(payload, results, *, job_id):
    """The verdicts whose subjects the review `job_id` found answered elsewhere, as they are to be recorded."""
    subjects, left = {}, {}
    for row in payload.verdicts:
        for relation in row.relations:
            subjects.setdefault(relation.verdict_id, []).append(CededSubject(
                subject=relation.subject, owner_verdict_id=row.verdict_id, refuted=relation.refuted,
                shown_by=relation.reason, related_by=job_id,
            ))
            left[relation.verdict_id] = relation.remaining.strip()
    return tuple(
        # One already recorded is kept as it is, so publishing the same answer again changes nothing.
        verdict.model_copy(update={
            "ceded": [*verdict.ceded, *(row for row in ceded if row not in verdict.ceded)],
            "left_to_report": left[name],
        })
        for name, ceded in subjects.items()
        # A verdict that states no finding has nothing to leave to another report.
        if (verdict := results.select(verdict_id=name)) is not None and verdict.states_a_finding
    )
