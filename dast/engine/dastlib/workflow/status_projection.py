"""Project a read-only workflow status from one consistent run snapshot."""

from __future__ import annotations

import os

from dastlib import finding_sidecar, run_folder
from dastlib.domain import check_result_models, plan_models as plan_models_mod, queue_control_models
from dastlib.domain.workflow_models import (
    UNCOVERED_JOB_STATUSES,
    FindingSummary,
    GateOutcome,
    JobStatus,
    PlanSummary,
    TokenSummary,
    VerdictSummary,
    WorkflowStatus,
)
from dastlib.findings import check_publication
from dastlib.observability import token_usage as token_usage_mod
from dastlib.run import lifecycle as lifecycle_mod
from dastlib.scenarios import registry as scenarios_registry_mod
from dastlib.workflow import completion as completion_mod, facts as facts_mod, queue_projection
from dastlib.workflow.errors import WorkflowRunInvalid

_SETTLED = frozenset(("done", *plan_models_mod.SETTLED_PLAN_ROW_STATUSES))
_OPEN_GATE_OUTCOMES = frozenset(("open", "pending", "requested", "waiting"))


class StatusProjector:
    """Read the artifacts that jointly define a run's public workflow status."""

    def __init__(
        self,
        runs_dir,
        *,
        reports_dir,
        load_spec,
        require_run,
        armed_spec,
        ledger_from_payload,
        required_jobs_open,
        required_jobs_failed,
        blocked_recoveries,
    ):
        self.runs_dir = runs_dir
        self.reports_dir = reports_dir
        self.load_spec = load_spec
        self.require_run = require_run
        self.armed_spec = armed_spec
        self.ledger_from_payload = ledger_from_payload
        self.required_jobs_open = required_jobs_open
        self.required_jobs_failed = required_jobs_failed
        self.blocked_recoveries = blocked_recoveries

    def status(self, run_id):
        """Return the status derived from one lifecycle-consistent artifact snapshot."""
        self.require_run(run_id)
        consistent = self._snapshot(run_id)
        raw_state = consistent.get("state")
        raw_plan = consistent.get("plan")
        raw_verdicts = consistent.get("verdicts")
        armed_spec = self.armed_spec(run_id)
        if not isinstance(raw_state, dict) or not isinstance(raw_plan, dict):
            raise WorkflowRunInvalid(f"state for {run_id!r} must be a JSON object")

        state = plan_models_mod.RunState.model_validate(raw_state)
        plan = plan_models_mod.CheckPlan.model_validate(raw_plan)
        plan_summary = _plan_summary(plan)
        verdicts = _verdict_summary(raw_verdicts)
        gates = _gate_outcomes(state)
        ledger = self.ledger_from_payload(run_id, consistent.get("ledger"))
        scenario_type, target_name = self._run_identity(
            armed_spec,
            state,
            plan,
            consistent.get("baseline"),
        )
        completion = completion_mod.evaluate_completion(
            handlers_complete=bool(state.audit_done),
            required_jobs_open=self.required_jobs_open(ledger),
            scenario_postconditions_complete=(
                bool(raw_plan)
                and plan_summary.total == plan_summary.settled
                and self._scenario_steps_settled(
                    run_id,
                    scenario_type,
                    raw_verdicts,
                    state,
                    ledger,
                )
            ),
            open_applicable_gates=sum(row.outcome in _OPEN_GATE_OUTCOMES for row in gates),
            checkpoint_recorded=state.phase == plan_models_mod.PHASES[-1],
            required_jobs_failed=self.required_jobs_failed(ledger),
            blocked_recoveries=self.blocked_recoveries(run_id, ledger),
            required_jobs_uncovered=sum(job.required and job.status in UNCOVERED_JOB_STATUSES for job in ledger.jobs),
            # Only an operator pause is an undischarged obligation: the engine mints no holds of
            # its own any more, and one left in an older ledger is released by `queue resume` like
            # any other, so counting it here would block a run on an obligation already met.
            active_holds=sum(
                hold.kind == queue_control_models.HoldKind.OPERATOR and not hold.released_at
                for hold in ledger.holds
            ),
        )
        outcome = "complete" if completion.complete else ("blocked" if plan_summary.blocked else "running")
        # Asked of the queue's own answer rather than of the hold count: completion counts every
        # undischarged hold, including one that belongs to a single job, while what an operator reads
        # as the run's state must mean only that an operator stopped it.
        paused = queue_projection.queue_state(ledger)
        if paused != "active":
            outcome = paused
        return WorkflowStatus(
            version=1,
            run_id=run_id,
            target_name=target_name,
            scenario_type=scenario_type,
            phase=state.phase,
            phase_name=plan_models_mod.phase_name(state.phase),
            outcome=outcome,
            plan=plan_summary,
            verdicts=verdicts,
            findings=_finding_summary(self.reports_dir, run_id),
            gates=gates,
            coverage=state.coverage,
            tokens=_token_summary(consistent.get("tokens")),
            artifacts=_artifacts(self.runs_dir, run_id),
            completion=completion,
        )

    def _snapshot(self, run_id):
        try:
            snapshot = lifecycle_mod.snapshot(
                self.runs_dir,
                run_id,
                {
                    "state": (run_folder.run_state_file(self.runs_dir, run_id), {}),
                    "plan": (run_folder.check_plan_file(self.runs_dir, run_id), {}),
                    "verdicts": (run_folder.check_results_file(self.runs_dir, run_id), []),
                    "decisions": (run_folder.decisions_file(self.runs_dir, run_id), {}),
                    "gates": (run_folder.gate_answers_file(self.runs_dir, run_id), {}),
                    "tokens": (run_folder.token_usage_file(self.runs_dir, run_id), {}),
                    "ledger": (run_folder.workflow_jobs_file(self.runs_dir, run_id), {}),
                    "baseline": (
                        run_folder.run_file(
                            self.runs_dir,
                            run_id,
                            "snapshot",
                            "baseline.json",
                        ),
                        {},
                    ),
                },
            )
            snapshot.documents["decisions"] = check_publication.decision_view(
                snapshot.get("verdicts", []), snapshot.get("decisions", {}),
            )
            return snapshot
        except lifecycle_mod.LifecycleArtifactInvalid as error:
            raise WorkflowRunInvalid(str(error)) from error

    def _run_identity(self, armed_spec, state, plan, baseline):
        scenario_type = (
            scenarios_registry_mod.scenario_type_for(armed_spec) if isinstance(armed_spec, dict) and armed_spec else ""
        )
        target_name = state.target_name or plan.target_name or str(baseline.get("target") or "")
        if not scenario_type and self.load_spec is not None and target_name:
            target_spec = self.load_spec(target_name)
            if target_spec is not None:
                scenario_type = scenarios_registry_mod.scenario_type_for(target_spec.to_dict())
        return scenario_type, target_name

    def _scenario_steps_settled(self, run_id, scenario_type, raw_verdicts, state, ledger):
        if not scenario_type:
            return True
        try:
            scenario = scenarios_registry_mod.resolve(scenario_type)
        except Exception:
            return False
        spec = self.load_spec(state.target_name) if self.load_spec and state.target_name else None
        recorded = check_result_models.RecordedCheckResults.from_list(raw_verdicts)
        for step in scenario.steps():
            try:
                if not facts_mod.step_applies(scenario, step, spec=spec):
                    continue
                settled = self._step_settled(run_id, step, state, raw_verdicts, recorded, ledger)
            except ValueError as error:
                raise WorkflowRunInvalid(f"{run_id}: scenario {scenario_type}: {error}") from error
            if not settled:
                return False
        return True

    def _step_settled(self, run_id, step, state, raw_verdicts, recorded, ledger):
        if not step.requests_queue:
            return facts_mod.step_settled(
                self.runs_dir,
                run_id,
                step,
                state=state,
                verdicts=raw_verdicts,
            )
        candidates = set(
            facts_mod.queue_candidates_for_run(
                self.runs_dir,
                run_id,
                step.requests_queue,
                recorded,
            )
        )
        queue_jobs = [job for job in ledger.jobs if job.queue_name == step.requests_queue]
        represented = {
            (job.queue_item, job.scope[0] if len(job.scope) == 1 else "") for job in queue_jobs if job.queue_item
        }
        represented_unscoped = {item for item, target in represented if not target}
        return all(
            candidate.item in represented_unscoped or (candidate.item, candidate.target) in represented
            for candidate in candidates
        ) and all(job.status in (JobStatus.COMPLETED, JobStatus.CANCELLED, JobStatus.DELAYED) for job in queue_jobs)


def _plan_summary(plan):
    rows = plan.all_rows()
    statuses = [row.status for row in rows]
    return PlanSummary(
        total=len(rows),
        settled=sum(status in _SETTLED for status in statuses),
        **{status: statuses.count(status) for status in plan_models_mod.SETTABLE_PLAN_ROW_STATUSES},
    )


def _verdict_summary(payload):
    counts = check_result_models.RecordedCheckResults.from_list(
        payload if isinstance(payload, list) else []
    ).counts_by_status()
    return VerdictSummary(
        total=sum(counts.values()),
        **{status.replace("-", "_"): counts.get(status, 0) for status in plan_models_mod.CHECK_STATUSES},
    )


def _gate_outcomes(state):
    return [GateOutcome(gate=row.gate, outcome="degraded", detail=row.detail) for row in state.degradations]


def _token_summary(payload):
    payload = payload if isinstance(payload, dict) else {}
    total = payload.get("total") if isinstance(payload.get("total"), dict) else {}
    figures = {kind: int(total.get(kind) or 0) for kind in token_usage_mod.TOKEN_KINDS}
    return TokenSummary(
        sessions=len(payload.get("agents") or []),
        calls=total.get("calls") or 0,
        thinking=total.get("thinking") or 0,
        total=token_usage_mod.total_tokens(figures),
        **figures,
    )


def _artifacts(runs_dir, run_id):
    return [entry.name for entry in run_folder.RUN_ARTIFACTS if os.path.exists(entry.path(runs_dir, run_id))]


def _finding_summary(reports_dir, run_id):
    if not reports_dir:
        return FindingSummary()
    stored = finding_sidecar.for_run(reports_dir, run_id)
    return FindingSummary(
        confirmed=sum(not row.inconclusive for row in stored),
        inconclusive=sum(bool(row.inconclusive) for row in stored),
    )
