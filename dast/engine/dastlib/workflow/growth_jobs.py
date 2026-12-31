"""Teach the shared checks what a run's findings showed, in the run's last phase.

`exchange` is the body of the phase's library stage: it opens a record for every lesson the closing job handed in and
every check whose branches conflict, and publishes what the auditor accepted. `mint` derives the next author's or
auditor's job from those records, as the other queues derive theirs from verdicts.
"""

from __future__ import annotations

from dastlib.domain import workflow_models as workflow_models_mod
from dastlib.domain.workflow_models import (
    AgentContractName,
    EventLevel,
    JobOrigin,
    JobPurpose,
    JobStatus,
    WorkflowJob,
    WorkflowOperation,
)
from dastlib.run.check_growth import CheckGrowth, GrowthStore, Turn
from dastlib.run.check_library import CheckGone, Published, Revision
from dastlib.workflow import check_namespace as check_namespace_mod
from dastlib.workflow.engine_jobs import SKILL_AUDIT_PHASE

_SIDES = {
    Turn.AUTHOR: ("check-author", AgentContractName.SKILL_REVISION, JobPurpose.CUSTOM, "Write this run's lesson into"),
    Turn.AUDITOR: ("check-audit", AgentContractName.SKILL_AUDIT, JobPurpose.VALIDATE, "Audit the new text of"),
}


def job_id(turn: Turn, skill: str) -> str:
    """The one job each side of a check's growth is handed out as, reopened for every further round."""
    return f"{_SIDES[turn][0]}-{skill}"


def mint(store, run_id):
    """Leave the next author's or auditor's job of every check under growth pending."""
    growths = GrowthStore(store.runs_dir, run_id)
    for growth in growths.records():
        _hand_out(store, run_id, growths, growth.skill)


def exchange(growths, library, *, announce):
    """Start every lesson from the library's latest version and publish what the auditor accepted.

    An instance that shares no library, and a check the library no longer holds, end the growth they concern. Any
    other fault is raised, for the stage's next attempt.
    """
    if library is None:
        for lesson in growths.lessons():
            _give_up(growths, lesson.skill)
        return
    head = library.head()
    for skill in _taught(growths, head):
        if growths.begun(skill) is None:
            try:
                _begin(growths, library, head, skill)
            except CheckGone as error:
                announce(WorkflowOperation.STAGE_DEGRADED, f"check growth: {error}", level=EventLevel.WARN)
                _give_up(growths, skill)
    for accepted in growths.publishable():
        try:
            _publish(growths, library, accepted)
        except CheckGone as error:
            announce(WorkflowOperation.STAGE_DEGRADED, f"check growth: {error}", level=EventLevel.WARN)
            for growth in accepted:
                _give_up(growths, growth.skill)


def _give_up(growths, skill):
    growth = growths.begun(skill) or CheckGrowth(skill=skill, origin=Revision("", ""))
    growth.abandon()
    growths.save(growth)


def _taught(growths, head):
    """Every check with a lesson, and every one whose two versions only an author can bring together."""
    conflicting = (check_namespace_mod.skill_of_filename(filename) for filename in sorted(head.conflicts))
    return dict.fromkeys([*(lesson.skill for lesson in growths.lessons()), *filter(None, conflicting)])


def _begin(growths, library, head, skill):
    origin = library.revision(head, check_namespace_mod.skill_filename(skill))
    growths.save(CheckGrowth(skill=skill, origin=origin))


def _publish(growths, library, accepted):
    named = ", ".join(growth.skill for growth in accepted)
    answer = library.publish(
        {growth.filename: Revision(growth.text, growth.origin.base) for growth in accepted},
        f"Teach {named} what a confirmed finding showed")
    if isinstance(answer, Published):
        # Before the record says it is done: publishing the same text again is answered the same way.
        library.request_review()
    for growth in accepted:
        # A publication one of them holds back leaves the others accepted, for the next one.
        if isinstance(answer, Published) or growth.filename in answer.bodies:
            growth.answered(answer)
            growths.save(growth)


def _hand_out(store, run_id, growths, skill):
    # The job before the record: an answer moves the record first, so a job seen completed has moved it already.
    ledger = store.ledger(run_id)
    growth = growths.begun(skill)
    turn = growth.turn()
    if turn not in _SIDES:
        return
    job = ledger.job(job_id(turn, skill))
    if job is None:
        store.add_job(run_id, _job(turn, skill))
    elif job.status == JobStatus.COMPLETED:
        # Its session holds the text it wrote or judged, so the next round continues it.
        store.reopen(run_id, job.job_id, asked_again=workflow_models_mod.AskedAgain(
            reason="The other side of this check's revision has answered since you did."))
    elif job.status == JobStatus.FAILED and not job.handed_out_again:
        _give_up(growths, skill)


def _job(turn: Turn, skill: str) -> WorkflowJob:
    _prefix, contract, purpose, objective = _SIDES[turn]
    return WorkflowJob(
        job_id=job_id(turn, skill),
        agent_contract=contract,
        agent_execution_version=workflow_models_mod.AGENT_EXECUTION_VERSION,
        purpose=purpose,
        objective=f"{objective} the {skill} check",
        skill=skill,
        required_outputs=[],
        origin=JobOrigin.ENGINE,
        # The run completes without it. A job that spends its retries still leaves an operator action, as any does.
        required=False,
        phase=SKILL_AUDIT_PHASE,
    )
