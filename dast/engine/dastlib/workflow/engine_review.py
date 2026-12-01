"""Bounded reviewer/author loops driven by the workflow engine."""

from __future__ import annotations

import dataclasses
import os
from typing import Any

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import workflow_models as workflow_models_mod
from dastlib.domain.workflow_models import (
    AgentContractName,
    JobOrigin,
    JobPurpose,
    JobStatus,
    WorkflowJob,
)
from dastlib.run import skill_updates as skill_updates_mod
from dastlib.workflow.engine_jobs import SKILL_AUDIT_PHASE, SKILL_GROWTH_JOB


@dataclasses.dataclass(frozen=True)
class ReviewLoop:
    """Declarative bounded reviewer/author loop for one kind of subject."""

    #: The phase whose work this loop is.
    phase: str
    #: `(store, run_id) -> tuple of subjects`, each a value the callables below address.
    subjects: Any
    #: Each side's own output, as `(runs_dir, run_id, subject, answerable_attempts) -> list, oldest
    #: first`. The step compares their lengths rather than the jobs' statuses, so it reads the same at
    #: any bound; `answerable_attempts` is the ledger's answer to how often that job was handed out, so
    #: a file naming anything else does not move the loop.
    rulings: Any
    answers: Any
    #: `(ruling) -> bool`: whether the subject may pass.
    accepted: Any
    #: How many rulings one subject may receive before the last one stands.
    rounds: int
    #: `(subject) -> WorkflowJob` for each side. The reviewer is minted first and reopened to judge the
    #: answer; the author is minted when a ruling rejects and reopened when a later one does.
    reviewer: Any
    author: Any


def mint_review_loop_jobs(store, run_id, phase):
    """Advance every declared review loop by one step for each of its subjects.

    One step per pass, so a loop never outruns the work it is waiting on, and idempotent by each job's own
    id. `_phase_work` hands out this phase's agent work before its stages run, which is what puts every
    round ahead of the stage that acts on the result.
    """
    for loop in REVIEW_LOOPS:
        if loop.phase != phase:
            continue
        rows = {job.job_id: job for job in store.ledger(run_id).jobs}
        for subject in loop.subjects(store, run_id):
            _advance_review_loop(store, run_id, loop, subject, rows)


def _advance_review_loop(store, run_id, loop, subject, rows):
    """Move one subject one step, or leave it where it rests.

    The bound counts rulings ANSWERED, never handouts: a round interrupted before it judged anything is
    one the run still owes. `reopen` is the store's own name for returning a completed job whose answer
    went stale, which is what a ruling on a replaced subject is.
    """
    reviewer = rows.get(loop.reviewer(subject).job_id)
    if reviewer is None:
        store.add_job(run_id, loop.reviewer(subject))
        return
    author = rows.get(loop.author(subject).job_id)
    answered = loop.rulings(store.runs_dir, run_id, subject, _attempts_of(reviewer))
    revised = loop.answers(store.runs_dir, run_id, subject, _attempts_of(author))
    if not answered or reviewer.status != JobStatus.COMPLETED:
        return
    if loop.accepted(answered[-1]) or len(answered) >= loop.rounds:
        return
    # Each side owes a turn when the other is ahead of it, and both are counted by what they produced
    # rather than by their job's status — so the step reads the same at any bound and neither side is
    # asked to work on material that has not moved.
    if len(revised) < len(answered):
        if author is None:
            store.add_job(run_id, loop.author(subject))
        elif author.status == JobStatus.COMPLETED:
            _reopen_for_another_round(store, run_id, author)
        return
    _reopen_for_another_round(store, run_id, reviewer)


def _reopen_for_another_round(store, run_id, job):
    """Reopen a loop side using the contract's session-continuation policy."""
    from dastlib.workflow.agent_contracts import contract_for

    store.reopen(run_id, job.job_id, continues_session=not contract_for(job.agent_contract).methodology_invoked)


def _attempts_of(job):
    """Every attempt the ledger says one job has been handed out for; none for a job it has not minted."""
    return workflow_models_mod.answerable_attempts(job.attempt if job is not None else 0)


def _skill_growth_subjects(store, run_id):
    """Return validated proposals once their closing job will not be handed out again.

    Whatever its cleanup came to: a failed close stores its proposal through the same validation as a
    completed one, and the proposal is backed by the run's findings, not by its cleanup. Waiting for a
    retry that is still owed keeps the audit off a body that attempt may replace.
    """
    if os.path.exists(run_folder.stop_sentinel_file(store.runs_dir, run_id)):
        return ()
    closer = next((job for job in store.ledger(run_id).jobs if job.job_id == SKILL_GROWTH_JOB), None)
    if closer is None or closer.handed_out_again:
        return ()
    try:
        proposals = skill_updates_mod.validate_proposals(
            runs_dir=store.runs_dir,
            project_root=store.project_root,
            run_id=run_id,
            payload=kernel_mod.json_file_or_default(run_folder.skill_growth_file(store.runs_dir, run_id), None),
        )
    except ValueError:
        # The closer's own required-output gate refuses the same artifact by the same rule, so the run
        # already carries that failure by name; reviewing it would add a second, vaguer one.
        return ()
    return tuple(proposal.path for proposal in proposals)


#: What every side of this loop contends for: one artifact holding every proposal. A revision is a
#: read-modify-write of the whole file, so two of them settling at once lose one body — and the loop
#: then re-audits a body nobody revised and spends a round on it. The key serializes the loop's own
#: sessions without touching what runs beside them, which is what the ceiling is for.
SKILL_GROWTH_KEY = "skill-growth-artifact"


def _skill_audit_job(path):
    job_id = skill_updates_mod.audit_job_id(path)
    return WorkflowJob(
        job_id=job_id,
        concurrency_key=SKILL_GROWTH_KEY,
        agent_contract=AgentContractName.SKILL_AUDIT,
        agent_execution_version=workflow_models_mod.AGENT_EXECUTION_VERSION,
        purpose=JobPurpose.VALIDATE,
        objective=f"Audit the replacement body this run proposes for {path}",
        inputs=[path],
        # Neither side of the loop declares an output. What each produces is judged by its applicator —
        # a ruling that names another proposal, or a body that is empty, is refused there — and a path
        # check would hold for the file the round before it wrote.
        required_outputs=[],
        origin=JobOrigin.ENGINE,
        # Skill growth is work the run offers, not work it owes: a review that cannot settle holds its
        # subject back rather than holding the run open.
        required=False,
        phase=SKILL_AUDIT_PHASE,
    )


def _skill_revision_job(path):
    return WorkflowJob(
        job_id=skill_updates_mod.revision_job_id(path),
        concurrency_key=SKILL_GROWTH_KEY,
        agent_contract=AgentContractName.SKILL_REVISION,
        agent_execution_version=workflow_models_mod.AGENT_EXECUTION_VERSION,
        purpose=JobPurpose.CUSTOM,
        objective=f"Answer the audit's defects in the body this run proposes for {path}",
        inputs=[path],
        required_outputs=[],
        origin=JobOrigin.ENGINE,
        required=False,
        phase=SKILL_AUDIT_PHASE,
    )


#: The review loops this run drives. One row per loop; where each answer lives is stated on `ReviewLoop`.
REVIEW_LOOPS = (
    ReviewLoop(
        phase=SKILL_AUDIT_PHASE,
        subjects=_skill_growth_subjects,
        rulings=skill_updates_mod.rulings_for,
        answers=skill_updates_mod.revisions_for,
        accepted=skill_updates_mod.ruling_accepts,
        rounds=skill_updates_mod.AUDIT_ROUNDS,
        reviewer=_skill_audit_job,
        author=_skill_revision_job,
    ),
)
