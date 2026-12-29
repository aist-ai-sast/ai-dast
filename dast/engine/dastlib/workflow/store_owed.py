"""What work a run still owes: jobs it has planned but not declared, and the phases more can arise in."""

from __future__ import annotations

from dastlib.domain.plan_models import SECTION_PHASE
from dastlib.domain.run_phases import shown_phase
from dastlib.run import plan_persistence as plan_persistence_mod
from dastlib.workflow import (
    engine_jobs,
    facts,
    queue_updates,
)


class WorkflowOwedWorkMixin:
    def planned_queue_jobs(self, run_id, queue_name, *, report_tracker_required=False, ledger=None, results=None):
        """Derived work this run owes but has not materialized, for one queue."""
        with self._ledger_lock(run_id):
            return self._queue_updater.planned(
                run_id, self._load_ledger(run_id) if ledger is None else ledger, queue_name,
                report_tracker_required=report_tracker_required, results=results,
            )

    def outdated_queue_jobs(self, run_id, queue_name):
        """The completed jobs a later relation put out of date — `QueueUpdater.outdated`'s answer."""
        return self._queue_updater.outdated(run_id, self.ledger(run_id), queue_name)

    def queue_settled(self, run_id, queue_name):
        """Whether one derived queue owes this run nothing more — `QueueUpdater.settled`'s answer."""
        return self._queue_updater.settled(run_id, self.ledger(run_id), queue_name)

    def _armed_target(self, run_id):
        """The target the run was armed for and its scenario; both None while no readable armed target spec exists."""
        from dastlib.registry.targets import TargetSpec
        from dastlib.scenarios import registry

        armed = self._armed_spec(run_id)
        spec = TargetSpec.from_mapping(armed) if armed else None
        return spec, registry.scenario_for(spec) if spec else None

    def _owed_jobs(self, run_id, ledger, *, results=None):
        from dastlib.workflow import handlers, scenario_steps, stage_execution

        plan = plan_persistence_mod.load_plan(self.runs_dir, run_id)
        declared = {row.job_id for row in ledger.jobs}
        authority = facts.authority(self.runs_dir, run_id)
        spec, scenario = self._armed_target(run_id)
        # Seeded through the one owner, so this projection answers every question the dispatcher
        # answers: a stage's `applies` may read any fact, and a half-filled structure does not fail —
        # the predicate reads a default, answers no, and the stage is simply missing from the queue.
        run_facts = facts.seeded(self.runs_dir, run_id, scenario, spec=spec)
        jobs = [*engine_jobs.planned_jobs(plan, authority), *engine_jobs.core_jobs(authority, run_facts)]
        jobs.extend(stage_execution.stage_job(handler) for handler in (*handlers.STAGES, *handlers.TERMINAL_HANDLERS)
                    if handler.applies_to(run_facts))
        if spec:
            jobs.extend(
                scenario_steps.agent_job_for_step(step, authority)
                for step in facts.owed_steps(self.runs_dir, run_id, scenario, spec=spec)
                if step.seed_agent_job
            )
            tracker_required = run_facts.report_tracker_required
            for queue in queue_updates.owed_queues(self.runs_dir, run_id, scenario, spec):
                jobs.extend(self.planned_queue_jobs(
                    run_id, queue, report_tracker_required=tracker_required, ledger=ledger, results=results,
                ))
        return tuple(
            row
            for row in jobs
            if row.job_id not in declared
        )

    def _phases_work_arises_in(self, run_id):
        """The shown phases whose work the run derives as it goes: checks from its plan, queues from its verdicts."""
        spec, scenario = self._armed_target(run_id)
        owed = queue_updates.owed_queues(self.runs_dir, run_id, scenario, spec)
        queues = (phase for phase, queue in queue_updates.QUEUE_PHASES.items() if queue in owed)
        return frozenset(shown_phase(phase) for phase in (*SECTION_PHASE.values(), *queues))
