"""Apply queue state sets to first-class workflow jobs."""

from __future__ import annotations

import dataclasses
import hashlib

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import check_result_models, workflow_models as workflow_models_mod
from dastlib.domain.workflow_models import (
    OPEN_JOB_STATUSES,
    AgentContractName,
    DerivedQueueName,
    JobStatus,
    ValidationRequirement,
    WorkflowJob,
)
from dastlib.registry import targets as targets_mod
from dastlib.workflow import facts as facts_mod, result_identity
from dastlib.workflow.errors import JobConflict, JobInvalid


@dataclasses.dataclass(frozen=True, slots=True)
class _DerivedQueue:
    """One queue a verdict's follow-up work is minted into, and what decides whether a run owes it."""

    purpose: str
    phase: str
    objective: str
    agent_contract: str
    #: The audit requirement that must hold for this run to owe the queue at all. Empty means always,
    #: which is the answer for every queue a scenario does not gate.
    gated_by: str = ""


_QUEUE_JOBS = {
    DerivedQueueName.VERIFY: _DerivedQueue(
        "validate", "7", "Independently validate queued check {item}", AgentContractName.VERIFY),
    DerivedQueueName.PRODVAL: _DerivedQueue(
        "validate", "7b", "Validate production applicability for {item}", AgentContractName.PRODVAL,
        gated_by="prod_validation"),
    DerivedQueueName.REPORT: _DerivedQueue(
        "report", "8", "Author the queued report for {item}", AgentContractName.REPORT),
}
#: Every derived queue, from the vocabulary that declares them — not from the table above, which is
#: hand-written. Derived from the table, a member added to `DerivedQueueName` and not to it was absent
#: from `validate_queue_names` and from `owed_queues` while `job_validation` and `facts` compared
#: against it, so the engine refused a queue its own vocabulary declared. Reconciled here, where both
#: are visible, the way `queue_descriptor` reconciles its affordances with their addresses.
QUEUE_NAMES = tuple(DerivedQueueName)

#: Which queue each phase mints, inverted from the table above rather than stated again. Written out
#: separately it carried no fact of its own, and the dispatcher drove a phase's gate and scenario steps
#: from the copy while the jobs it minted took their phase from this table — so a queue's phase changed
#: in one place settles a gate at one phase and stamps the work with another, and nothing refuses.
QUEUE_PHASES = {queue.phase: name for name, queue in _QUEUE_JOBS.items()}

if set(_QUEUE_JOBS) != set(DerivedQueueName):
    raise RuntimeError(
        "every derived queue needs one declared job shape: "
        f"{sorted(str(name) for name in set(_QUEUE_JOBS) ^ set(DerivedQueueName))}"
    )


def owed_queues(scenario, spec):
    """The derived queues this run owes, in the order they are minted.

    The one answer for every surface that asks: the engine that mints the work, the operator queue
    that offers it before it is handed out, and anything that counts what the run still owes. Asking
    the scenario's steps instead answers a different question — steps name only the queues a scenario
    gates, so `verify` and `report`, which no scenario gates, vanish from the answer.
    """
    if spec is None:
        # The target's capabilities are what narrow a gated queue, and they are unavailable here.
        # Minting work the run may not owe is recoverable — it settles as not applicable — while
        # dropping work it does owe is silent, so the unknown resolves toward owing it.
        return QUEUE_NAMES
    return tuple(
        name for name, queue in _QUEUE_JOBS.items()
        if not queue.gated_by or facts_mod.requirement_met(scenario, queue.gated_by, spec=spec)
    )


@dataclasses.dataclass(frozen=True, slots=True)
class QueueDelta:
    """One queue's exact additions and removals from a state-set request."""

    add: tuple[str, ...]
    remove: frozenset[str]


def validate_queue_names(updates):
    """Refuse queue names outside the engine's closed queue vocabulary."""
    unknown = sorted(set(updates) - set(QUEUE_NAMES))
    if unknown:
        raise JobInvalid(f"unknown workflow queues: {unknown}")


def parse_queue_updates(updates):
    """Parse raw queue state sets once while preserving item strings verbatim."""
    validate_queue_names(updates)
    deltas = {}
    for queue_name in QUEUE_NAMES:
        update = updates.get(queue_name) or {}
        removed = frozenset(_values_verbatim(update.get("remove", ())))
        added = tuple(value for value in _values_verbatim(update.get("add", ())) if value not in removed)
        deltas[queue_name] = QueueDelta(add=added, remove=removed)
    return deltas


def _values_verbatim(values):
    result = []
    seen = set()
    for value in values or ():
        if value is None:
            continue
        exact = str(value)
        if not exact or exact in seen:
            continue
        seen.add(exact)
        result.append(exact)
    return result


class QueueUpdater:
    """Translate queue state sets into ledger jobs inside the caller's transaction."""

    def __init__(
        self,
        runs_dir,
        *,
        write_result,
        validate_job,
        record_transition,
        cancel_unclaimed,
        now,
    ):
        self.runs_dir = runs_dir
        self.write_result = write_result
        self.validate_job = validate_job
        self.record_transition = record_transition
        self.cancel_unclaimed = cancel_unclaimed
        self.now = now

    def recorded_results(self, run_id):
        """This run's canonical verdicts, parsed once for a caller that asks about several queues."""
        return check_result_models.RecordedCheckResults.from_list(
            kernel_mod.json_file_or_default(run_folder.check_results_file(self.runs_dir, run_id), [])
        )

    def planned(self, run_id, ledger, queue_name, *, report_tracker_required=False, results=None):
        """Unmaterialized derived obligations, using the same constructor as explicit admission."""
        results = self.recorded_results(run_id) if results is None else results
        seen = set()
        for job in ledger.jobs:
            if job.queue_name != queue_name:
                continue
            identity = results.identity_of(result_identity.job_result_address(job))
            if identity:
                seen.add(identity)
        planned = []
        for candidate in facts_mod.queue_candidates_for_run(self.runs_dir, run_id, queue_name, results):
            if candidate.verdict_id in seen:
                continue
            job = self._new_job(run_id, queue_name, candidate.item, (), origin="engine",
                                report_tracker_required=report_tracker_required,
                                target=candidate.target, source_verdict_id=candidate.verdict_id)
            if job is not None:
                planned.append(job)
        return tuple(planned)

    def apply(
        self,
        run_id,
        ledger,
        updates,
        *,
        origin="agent",
        report_tracker_required=False,
        target="",
        source_verdict_id="",
    ):
        """Mutate ``ledger`` with one validated state-set request and return changed jobs."""
        deltas = parse_queue_updates(updates)
        self._refuse_claimed_removals(ledger, deltas)
        changed = []
        for queue_name in QUEUE_NAMES:
            delta = deltas[queue_name]
            changed.extend(self._settle_removed(run_id, ledger, queue_name, delta.remove))
            changed.extend(
                self._add_requested(
                    run_id,
                    ledger,
                    queue_name,
                    delta.add,
                    origin=origin,
                    report_tracker_required=report_tracker_required,
                    target=target,
                    source_verdict_id=source_verdict_id,
                )
            )
        return changed

    @staticmethod
    def _refuse_claimed_removals(ledger, deltas):
        claimed = [
            job.job_id
            for job in ledger.jobs
            if (
                job.status == JobStatus.RUNNING and job.queue_name in deltas
                and job.queue_item in deltas[job.queue_name].remove
            )
        ]
        if claimed:
            raise JobConflict(
                "a claimed queue job is settled by the holder of its claim, not by removal: " + ", ".join(claimed)
            )

    def _settle_removed(self, run_id, ledger, queue_name, removed):
        changed = []
        for job in ledger.jobs:
            if job.queue_name == queue_name and job.queue_item in removed and job.status in OPEN_JOB_STATUSES:
                self.cancel_unclaimed(ledger, job, reason=f"removed from {queue_name} by state-set")
                changed.append(job)
        return changed

    def _add_requested(
        self,
        run_id,
        ledger,
        queue_name,
        added,
        *,
        origin,
        report_tracker_required,
        target,
        source_verdict_id,
    ):
        changed = []
        results = check_result_models.RecordedCheckResults.from_list(
            kernel_mod.json_file_or_default(run_folder.check_results_file(self.runs_dir, run_id), [])
        )
        for value in added:
            try:
                source = results.select(verdict_id=source_verdict_id, target=target, item=value)
            except ValueError as error:
                raise JobInvalid(str(error)) from error
            if source_verdict_id and (source is None or source.item != value):
                raise JobInvalid("queue source must name the exact assigned verdict")
            identity = source.identity if source is not None else ""
            matching = self._matching_jobs(ledger, queue_name, value, target, identity)
            if any(job.status in OPEN_JOB_STATUSES or job.disposition for job in matching):
                continue
            job = self._new_job(
                run_id,
                queue_name,
                value,
                matching,
                origin=origin,
                report_tracker_required=report_tracker_required,
                target=target,
                source_verdict_id=identity,
            )
            if job is None:
                continue
            self.validate_job(job, ledger)
            ledger.jobs.append(job)
            self.record_transition(ledger, "added", job)
            changed.append(job)
        return changed

    @staticmethod
    def _matching_jobs(ledger, queue_name, value, target, source_verdict_id):
        return [
            job
            for job in ledger.jobs
            if (
                job.queue_name == queue_name
                and (job.source_verdict_id == source_verdict_id if source_verdict_id else job.queue_item == value)
                and (not target or not job.scope or job.scope == [target])
            )
        ]

    def _new_job(
        self,
        run_id,
        queue_name,
        value,
        matching,
        *,
        origin,
        report_tracker_required,
        target,
        source_verdict_id,
    ):
        base_id = _queue_job_id(queue_name, source_verdict_id or value, target)
        job_id = base_id if not matching else f"{base_id}-{len(matching) + 1}"
        queue = _QUEUE_JOBS[queue_name]
        purpose, phase = queue.purpose, queue.phase
        objective, agent_contract = queue.objective, queue.agent_contract
        required_outputs = _required_outputs(queue_name, report_tracker_required)
        validation_asset = self._validation_asset(run_id, queue_name, target)
        if validation_asset is None:
            return None
        return WorkflowJob(
            job_id=job_id,
            agent_contract=agent_contract,
            agent_execution_version=workflow_models_mod.AGENT_EXECUTION_VERSION,
            purpose=purpose,
            objective=objective.format(item=value),
            inputs=[value],
            required_outputs=required_outputs,
            validation_requirements=self._operator_requirements(run_id, queue_name),
            origin=origin,
            phase=phase,
            queue_name=queue_name,
            queue_item=value,
            source_verdict_id=source_verdict_id,
            scope=[target] if target else [],
            validation_asset=validation_asset,
            concurrency_key=value,
            updated_at=self.now(),
            **facts_mod.authority(self.runs_dir, run_id),
        )

    def _validation_asset(self, run_id, queue_name, target):
        """The production asset this prodval job validates against, refused rather than guessed.

        Minting stamps the asset into durable job state, so this reads the armed spec through the
        refusing owner: a spec nobody could read states nothing about production standing, and a job
        carrying that silence as "no production tier" is work no agent can settle.
        """
        if queue_name != DerivedQueueName.PRODVAL:
            return ""
        try:
            validation_asset = targets_mod.production_asset_for_run(self.runs_dir, run_id)
        except targets_mod.ArmedSpecUnreadable as error:
            raise JobInvalid(f"PRODVAL work cannot be addressed: {error}") from error
        if not validation_asset:
            raise JobInvalid("PRODVAL work needs a controlled-write production asset in the run's armed target spec")
        if target and target == validation_asset:
            return None
        return validation_asset

    def _operator_requirements(self, run_id, queue_name):
        if queue_name != DerivedQueueName.VERIFY:
            return []
        launch = kernel_mod.json_file_or_default(run_folder.workflow_launch_file(self.runs_dir, run_id), {})
        rows = launch.get("operator_validation_requirements", []) if isinstance(launch, dict) else []
        return [
            ValidationRequirement.model_validate(row)
            for row in rows
            if isinstance(row, dict) and row.get("id") and row.get("objective")
        ]


def _queue_job_id(queue, value, target=""):
    digest = hashlib.sha256(f"{queue}\0{value}\0{target}".encode()).hexdigest()[:16]
    return f"queue-{queue}-{digest}"


def _required_outputs(queue_name, report_tracker_required):
    outputs = {
        DerivedQueueName.VERIFY: ["verification:inputs"],
        DerivedQueueName.PRODVAL: ["prod-validation:inputs"],
        DerivedQueueName.REPORT: ["findings:inputs"],
    }[queue_name]
    if queue_name == DerivedQueueName.REPORT and report_tracker_required:
        outputs.append("tracker-record:inputs")
    return outputs
