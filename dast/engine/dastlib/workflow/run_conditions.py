"""What has to hold before a run hands out more work on its target, and what the run does when it does not.

One class per condition and one table of them. The dispatcher asks the table once per handout and knows none of
the conditions; what follows from one that does not hold is the target's declared `UnavailablePolicy`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from dastlib import prepared_runbook, run_folder
from dastlib.domain.queue_control_models import HoldKind, QueueHold
from dastlib.domain.run_phases import RunPhase
from dastlib.domain.runbook_artifact_models import PreparedResource
from dastlib.domain.target_context_models import DependencyReference
from dastlib.domain.workflow_models import (
    AskedAgain,
    CoreJob,
    EventLevel,
    JobStatus,
    WorkflowOperation,
    holds_research_reservation,
)
from dastlib.registry.targets import TargetSpec
from dastlib.run import liveness, snapshot_http
from dastlib.workflow import facts
from dastlib.workflow.store_transitions import execution_compatible

#: The events that end a handout.
_ENDED = (WorkflowOperation.COMPLETED, WorkflowOperation.FAILED)


class RunCondition(Protocol):
    """One thing the remaining work needs."""

    def settle(self, store, run_id, awaited) -> QueueHold | None:
        """Act on the condition for the `awaited` jobs. Returns the pause it placed, or None when work goes on."""


class TargetAnswers:
    """The addresses the pending work would test answer over HTTP.

    A preparation that failed while they were silent is asked once more when a person lifts the pause.
    """

    def settle(self, store, run_id, awaited):
        spec = TargetSpec.from_mapping(run_folder.armed_target_spec(store.runs_dir, run_id) or {})
        if not spec.check_settings.on_target_unavailable.traits.holds_the_run:
            return None
        silent = snapshot_http.unanswered_addresses(
            {address for job in awaited for address in facts.work_addresses(store.runs_dir, run_id, job)})
        if not silent:
            self._prepare_what_was_silent(store, run_id)
            return None
        return store.hold_for_condition(
            run_id, HoldKind.TARGET_UNAVAILABLE, f"the target does not answer: {', '.join(silent)}")

    def _prepare_what_was_silent(self, store, run_id):
        ledger = store.ledger(run_id)
        preparation = ledger.job(CoreJob.ENVIRONMENT_PREPARATION)
        if preparation is None or preparation.status != JobStatus.FAILED:
            return
        if _pause_lifted(ledger, _events_since(ledger, preparation), HoldKind.TARGET_UNAVAILABLE):
            store.reopen(run_id, preparation.job_id, asked_again=AskedAgain(
                reason="The target did not answer after the last attempt. It answers now, and a person let the run go "
                       "on: prepare it."))


class DependenciesServe:
    """Every dependency the target requires serves, by the command its preparation recorded.

    Asked once the preparation is over. One that serves no more goes back to the job that prepared it, in the session
    that did, when work was handed out since: that work is what the session does not know about. Without such work
    another try would meet what the last one left, so the target's declared policy applies. A person who lifts the
    pause has changed something, so the preparation is asked once more.
    """

    def settle(self, store, run_id, awaited):
        ledger = store.ledger(run_id)
        preparation = ledger.job(CoreJob.ENVIRONMENT_PREPARATION)
        if preparation is None or preparation.handed_out_again:
            return None
        # A job on a production asset works beside the prepared stand, not through its dependencies.
        if all(job.validation_asset for job in awaited):
            return None
        down = [_Down(row, resource) for row in facts.required_dependencies(store.runs_dir, run_id)
                for resource, serves in [self._asked(store, run_id, row)] if not serves]
        since = _events_since(ledger, preparation)
        worked, lifted = _work_began(ledger, since), _pause_lifted(ledger, since, HoldKind.DEPENDENCY_UNAVAILABLE)
        repairable = [row for row in down if row.declared.setup and (lifted or (worked and row.fell))]
        if repairable:
            store.reopen(run_id, preparation.job_id, asked_again=self._why(store, run_id, repairable))
        # Recorded after the job is given back: a restart in between finds the fall and the job that answers it.
        for row in down:
            if row.fell:
                store.record_resource_state(run_id, row.resource.fell(), "it stopped serving")
        if repairable:
            return None
        holding = [row.declared.target for row in down if row.declared.on_unavailable.traits.holds_the_run]
        if not holding:
            return None
        return store.hold_for_condition(
            run_id, HoldKind.DEPENDENCY_UNAVAILABLE, f"a required dependency does not serve: {', '.join(holding)}")

    def _asked(self, store, run_id, dependency):
        """The run's record of the dependency, or None, and whether it serves. One that serves again is recorded so.

        One the preparation recorded no command for was never brought up. One the host could not ask is taken to serve.
        """
        resource = next((row for row in prepared_runbook.read(store.runs_dir, run_id).in_use()
                         if row.resource == dependency.target and row.alive_command), None)
        if resource is None:
            return None, False
        serves = liveness.serves(resource.alive_command, layout=store.layout, run_id=run_id)
        if serves is None:
            store.record_event(
                run_id, WorkflowOperation.RUN_CONDITION,
                f"the host could not run the command that says whether {dependency.target} serves; work goes on",
                level=EventLevel.WARN, once=True)
            return resource, True
        if serves and not resource.usable:
            store.record_resource_state(run_id, resource.returned(), "it serves again")
        return resource, serves

    def _why(self, store, run_id, down):
        """What the session that prepared these dependencies does not know yet."""
        told = [f"`{row.declared.target}` stopped serving after you prepared it: `{row.resource.alive_command}` no "
                "longer exits 0." if row.fell else
                f"`{row.declared.target}` still does not serve. A person let the run go on, so bring it up again."
                for row in down]
        last = _ended_last(store.ledger(run_id))
        if last is not None:
            told.append(
                f"The work that ended last before that is job `{last.job_id}` ({last.objective}); it may or may not be "
                f"the cause. What it reported: {store.reported(run_id, last.job_id) or 'nothing'} Its full result is "
                f"in {run_folder.workflow_result_file(store.runs_dir, run_id, last.job_id)}.")
        return AskedAgain(reason="\n".join(told), is_all_that_is_new=True)


@dataclass(frozen=True)
class _Down:
    """A required dependency that does not serve, with the run's record of it where there is one."""

    declared: DependencyReference
    resource: PreparedResource | None

    @property
    def fell(self) -> bool:
        """It served when its preparation answered, and nobody has recorded yet that it stopped."""
        return self.resource is not None and self.resource.usable


#: In the order they are asked: a target that is gone needs a person, whatever its dependencies do.
CONDITIONS: tuple[RunCondition, ...] = (TargetAnswers(), DependenciesServe())


def settle(store, run_id) -> QueueHold | None:
    """Settle the conditions of the work that could be handed out now, in order, up to the first that pauses the run.

    Returns that pause, or None.
    """
    ledger = store.ledger(run_id)
    awaited = [
        job for job in ledger.jobs
        # Cleanup removes what the run made whether or not the target and its dependencies still answer.
        if job.status == JobStatus.PENDING and job.phase != RunPhase.TEARDOWN
        and job.job_id != CoreJob.ENVIRONMENT_PREPARATION
        and holds_research_reservation(job) and execution_compatible(ledger, job)
    ]
    if not awaited:
        return None
    return next((hold for condition in CONDITIONS if (hold := condition.settle(store, run_id, awaited))), None)


def _events_since(ledger, job):
    """What the ledger recorded after `job` last ended."""
    ended = [index for index, event in enumerate(ledger.events)
             if event.job_id == job.job_id and event.operation in _ENDED]
    return ledger.events[ended[-1] + 1:] if ended else ledger.events


def _research(ledger):
    """The jobs that work the target, by id, without the one that prepares it."""
    return {job.job_id: job for job in ledger.jobs
            if holds_research_reservation(job) and job.job_id != CoreJob.ENVIRONMENT_PREPARATION}


def _work_began(ledger, events):
    """Whether research was handed out in `events`."""
    research = _research(ledger)
    return any(event.operation == WorkflowOperation.CLAIMED and event.job_id in research for event in events)


def _pause_lifted(ledger, events, kind):
    """Whether a person let the run go on in `events` after a pause of this `kind`."""
    lifted = {hold.hold_id for hold in ledger.holds
              if hold.kind is kind and hold.released_at}
    return any(event.job_id in lifted for event in events)


def _ended_last(ledger):
    """The research that ended last, or None."""
    research = _research(ledger)
    return next((research[event.job_id] for event in reversed(ledger.events)
                 if event.operation in _ENDED and event.job_id in research), None)
