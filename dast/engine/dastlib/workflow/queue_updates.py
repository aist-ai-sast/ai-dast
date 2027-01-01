"""Apply queue state sets to first-class workflow jobs."""

from __future__ import annotations

import dataclasses
import hashlib

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import workflow_models as workflow_models_mod
from dastlib.domain.check_result_models import PublishedCheckResult
from dastlib.domain.run_phases import RunPhase
from dastlib.domain.verdict_queues import may_owe, owes_work, related_subjects
from dastlib.domain.workflow_models import (
    OPEN_JOB_STATUSES,
    UNCOVERED_JOB_STATUSES,
    AgentContractName,
    DerivedQueueName,
    JobOrigin,
    JobPurpose,
    JobStatus,
    RequiredOutput,
    ValidationRequirement,
    WorkflowJob,
    WorkflowOperation,
)
from dastlib.findings import check_publication as check_publication_mod
from dastlib.registry import targets as targets_mod
from dastlib.run import production as production_mod
from dastlib.scenarios.base import AuditRequirement
from dastlib.workflow import facts as facts_mod, result_identity
from dastlib.workflow.errors import JobConflict, JobInvalid


def _answered(jobs, queue_name, results):
    """Each completed job of this queue whose verdict still owes the work, with that verdict and what the work takes
    from others now. It is up to date when that is what it was raised for. One that failed is among them
    once its verdict was given anew, which leaves it raised for nothing."""
    for job in jobs:
        ended = job.status == JobStatus.COMPLETED or job.status == JobStatus.FAILED and job.raised_for is None
        if job.queue_name != queue_name or not ended:
            continue
        identity = results.identity_of(result_identity.job_result_address(job))
        verdict = results.select(verdict_id=identity) if identity else None
        if verdict is not None and owes_work(queue_name, results, verdict):
            yield job, verdict, related_subjects(queue_name, results, verdict)


def _rests_on(verdict, related):
    """The verdicts whose rulings decide what the report on `verdict` states, and whether it is owed at all."""
    return {verdict.identity, *related, *(ceded.owner_verdict_id for ceded in verdict.ceded)}


def current_reports(jobs, results):
    """The verdicts whose reports are written from everything they now carry, by identity."""
    return frozenset(
        verdict.identity for job, verdict, related in _answered(jobs, DerivedQueueName.REPORT, results)
        if related == job.raised_for
    )


@dataclasses.dataclass(frozen=True, slots=True)
class _DerivedQueue:
    """One queue a verdict's follow-up work is minted into, and what decides whether a run owes it."""

    purpose: JobPurpose
    phase: RunPhase
    objective: str
    agent_contract: AgentContractName
    #: The outputs a job minted into this queue declares, read by their owners to settle it.
    required_outputs: tuple[RequiredOutput, ...]
    #: The audit requirement that must hold for this run to owe the queue at all. `None` means always,
    #: which is the answer for every queue a scenario does not gate.
    gated_by: AuditRequirement | None = None
    #: The other queues whose answers on a verdict this queue's work on it is written from.
    written_from: tuple[DerivedQueueName, ...] = ()


_QUEUE_JOBS = {
    DerivedQueueName.VERIFY: _DerivedQueue(
        JobPurpose.VALIDATE, RunPhase.VERIFY, "Independently validate queued check {item}",
        AgentContractName.VERIFY, (RequiredOutput.VERIFICATION_INPUTS,)),
    DerivedQueueName.PRODVAL: _DerivedQueue(
        JobPurpose.VALIDATE, RunPhase.PROD_VALIDATION, "Validate production applicability for {item}",
        AgentContractName.PRODVAL, (RequiredOutput.PROD_VALIDATION_INPUTS,),
        gated_by=AuditRequirement.PROD_VALIDATION),
    DerivedQueueName.REPORT: _DerivedQueue(
        JobPurpose.REPORT, RunPhase.AUDIT, "Author the queued report for {item}", AgentContractName.REPORT,
        (RequiredOutput.FINDINGS_INPUTS,),
        written_from=(DerivedQueueName.VERIFY, DerivedQueueName.PRODVAL)),
}
#: Every derived queue, from the vocabulary that declares them — not from the table above, which is
#: hand-written. Derived from the table, a member added to `DerivedQueueName` and not to it was absent
#: from `validate_queue_names` and from `owed_queues` while `job_validation` and `facts` compared
#: against it, so the engine refused a queue its own vocabulary declared. Reconciled here, where both
#: are visible, the way `queue_descriptor` reconciles its affordances with their addresses.
QUEUE_NAMES = tuple(DerivedQueueName)

#: A queue job in one of these needs nothing further from the run: answered, or settled by the operator.
SETTLED_QUEUE_JOB_STATUSES = (JobStatus.COMPLETED, *UNCOVERED_JOB_STATUSES)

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


def work_resting_on(jobs, answered_by, verdict_ids):
    """The derived jobs about these verdicts whose work rests on what `answered_by` says about them.

    All of them rest on the check that gave the verdict; on a derived job, only those written from its queue.
    """
    return [
        job for job in jobs if job.queue_name in _QUEUE_JOBS and job.source_verdict_id in verdict_ids
        and (answered_by.queue_name not in _QUEUE_JOBS
             or answered_by.queue_name in _QUEUE_JOBS[job.queue_name].written_from)
    ]


def owed_queues(runs_dir, run_id, scenario, spec):
    """The derived queues this run owes, in the order they are minted.

    The one answer for every surface that asks: the engine that mints the work, the operator queue
    that offers it before it is handed out, and anything that counts what the run still owes. Asking
    the scenario's steps instead answers a different question — steps name only the queues a scenario
    gates, so `verify` and `report`, which no scenario gates, vanish from the answer.
    """
    of_this_run = facts_mod.run_work(runs_dir, run_id).queues
    if scenario is None or spec is None:
        # The target's capabilities are what narrow a gated queue, and they are unavailable here.
        # Minting work the run may not owe is recoverable — it settles as not applicable — while
        # dropping work it does owe is silent, so the unknown resolves toward owing it.
        return tuple(name for name in QUEUE_NAMES if name in of_this_run)
    production = targets_mod.production_surface(
        spec, production_mod.tested_addresses(runs_dir, run_id), production_mod.dependency_production(runs_dir, run_id))
    return tuple(
        name for name, queue in _QUEUE_JOBS.items()
        if name in of_this_run and may_owe(name, production=production)
        and (not queue.gated_by or facts_mod.requirement_met(scenario, queue.gated_by, spec=spec))
    )


@dataclasses.dataclass(frozen=True, slots=True)
class QueueDelta:
    """One queue's exact additions and removals from a state-set request."""

    add: tuple[str, ...] = ()
    remove: frozenset[str] = frozenset()

    def __bool__(self) -> bool:
        return bool(self.add or self.remove)

    @classmethod
    def requested(cls, *, add=(), remove=()) -> QueueDelta:
        """The delta a caller asks for, its item strings kept verbatim; an item also removed is not added."""
        removed = frozenset(_values_verbatim(remove))
        return cls(tuple(value for value in _values_verbatim(add) if value not in removed), removed)


def validate_queue_names(updates):
    """Refuse queue names outside the engine's closed queue vocabulary."""
    unknown = sorted(set(updates) - set(QUEUE_NAMES))
    if unknown:
        raise JobInvalid(f"unknown workflow queues: {unknown}")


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


@dataclasses.dataclass(frozen=True, slots=True)
class _JobRequest:
    """What one request for derived work states besides the item: who asks, and about which verdict."""

    origin: JobOrigin
    report_tracker_required: bool
    target: str
    source_verdict_id: str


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

    def unmaterialized(self, run_id, ledger, queue_name, *, results):
        """The verdicts among `results` that owe this queue work no queue job yet answers for, by identity.

        The one statement of what a queue still owes. The caller states which verdicts it asks about: a
        status passes the ones it projected, and `settled` and `planned` read the refusing owner.
        """
        seen = set()
        for job in ledger.jobs:
            if job.queue_name != queue_name:
                continue
            identity = results.identity_of(result_identity.job_result_address(job))
            if identity:
                seen.add(identity)
        return tuple(
            candidate
            for candidate in facts_mod.queue_candidates_for_run(self.runs_dir, run_id, queue_name, results)
            if candidate.verdict_id not in seen
        )

    def _results(self, run_id, results):
        """`results` when the caller holds them, else the refusing read: what is asked here gates or mints."""
        return results if results is not None else check_publication_mod.recorded_results(self.runs_dir, run_id)

    def settled(self, run_id, ledger, queue_name, *, results=None):
        """Whether this queue owes the run nothing: every obligation is materialized and every job settled."""
        results = self._results(run_id, results)
        return (
            not self.unmaterialized(run_id, ledger, queue_name, results=results)
            and all(job.status in SETTLED_QUEUE_JOB_STATUSES for job in ledger.jobs if job.queue_name == queue_name)
            and not self.outdated(run_id, ledger, queue_name, results=results)
        )

    def outdated(self, run_id, ledger, queue_name, *, results=None):
        """The completed jobs of this queue raised for other related subjects than their verdict has now, each with
        the subjects to raise it for. One whose verdict no longer owes the work is left as it is."""
        results = self._results(run_id, results)
        unsettled = self._unsettled_before_report(ledger, results) if queue_name == DerivedQueueName.REPORT else set()
        return tuple(
            (job, related) for job, verdict, related in _answered(ledger.jobs, queue_name, results)
            if related != job.raised_for and not unsettled & _rests_on(verdict, related)
        )

    @staticmethod
    def _unsettled_before_report(ledger, results):
        """The verdicts whose verification or production re-test is still open, or which are being answered again.

        A report is written from both, as phase order gives the normal path; a verdict that verification
        refutes then owes no report at all.
        """
        return {
            results.identity_of(result_identity.job_result_address(job)) for job in ledger.jobs
            if job.queue_name in _QUEUE_JOBS[DerivedQueueName.REPORT].written_from and job.handed_out_again
        } | {verdict_id for job in ledger.jobs for verdict_id in job.answers_again}

    def planned(self, run_id, ledger, queue_name, *, report_tracker_required=False, results=None):
        """Unmaterialized derived obligations, using the same constructor as explicit admission."""
        results = self._results(run_id, results)
        planned = []
        unsettled = self._unsettled_before_report(ledger, results) if queue_name == DerivedQueueName.REPORT else set()
        for candidate in self.unmaterialized(run_id, ledger, queue_name, results=results):
            verdict = results.select(verdict_id=candidate.verdict_id)
            if unsettled & _rests_on(verdict, related_subjects(queue_name, results, verdict)):
                continue
            job = self._new_job(run_id, queue_name, candidate.item, (), _JobRequest(
                JobOrigin.ENGINE, report_tracker_required, candidate.target, candidate.verdict_id), results)
            if job is not None:
                planned.append(job)
        return tuple(planned)

    def apply(
        self,
        run_id,
        ledger,
        updates,
        *,
        origin=JobOrigin.AGENT,
        report_tracker_required=False,
        target="",
        source_verdict_id="",
    ):
        """Mutate ``ledger`` with one validated state-set request and return changed jobs."""
        validate_queue_names(updates)
        self._refuse_claimed_removals(ledger, updates)
        request = _JobRequest(origin, report_tracker_required, target, source_verdict_id)
        changed = []
        for queue_name in QUEUE_NAMES:
            delta = updates.get(queue_name, QueueDelta())
            changed.extend(self._settle_removed(run_id, ledger, queue_name, delta.remove))
            changed.extend(self._add_requested(run_id, ledger, queue_name, delta.add, request))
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

    def _add_requested(self, run_id, ledger, queue_name, added, request):
        changed = []
        # The refusing reader: what is minted here is written down, so a torn verdicts file stops it.
        results = check_publication_mod.recorded_results(self.runs_dir, run_id)
        for value in added:
            try:
                source = results.select(verdict_id=request.source_verdict_id, target=request.target, item=value)
            except ValueError as error:
                raise JobInvalid(str(error)) from error
            if request.source_verdict_id and (source is None or source.item != value):
                raise JobInvalid("queue source must name the exact assigned verdict")
            if queue_name == DerivedQueueName.REPORT and source is not None and not results.owes_report(source):
                elsewhere = ", ".join(row.item for row in results.reported_in(source))
                raise JobInvalid(f"{value!r} owes no report: " + (
                    f"its finding is written up in the report on {elsewhere}" if elsewhere else "it states no finding"))
            identity = source.identity if source is not None else ""
            matching = self._matching_jobs(ledger, queue_name, value, request.target, identity)
            if any(job.handed_out_again or job.disposition for job in matching):
                continue
            job = self._new_job(
                run_id, queue_name, value, matching, dataclasses.replace(request, source_verdict_id=identity), results)
            if job is None:
                continue
            self.validate_job(job, ledger)
            ledger.jobs.append(job)
            self.record_transition(ledger, WorkflowOperation.ADDED, job)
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

    def _new_job(self, run_id, queue_name, value, matching, request, results):
        target, source_verdict_id = request.target, request.source_verdict_id
        base_id = _queue_job_id(queue_name, source_verdict_id or value, target)
        job_id = base_id if not matching else f"{base_id}-{len(matching) + 1}"
        queue = _QUEUE_JOBS[queue_name]
        purpose, phase = queue.purpose, queue.phase
        objective, agent_contract = queue.objective, queue.agent_contract
        required_outputs = [*queue.required_outputs]
        if request.report_tracker_required and agent_contract == AgentContractName.REPORT:
            required_outputs.append(RequiredOutput.TRACKER_RECORD_INPUTS)
        verdict = results.select(verdict_id=source_verdict_id) if source_verdict_id else None
        validation_asset = self._validation_asset(
            # An operator may queue work by its name alone, which a target of one asset can still address.
            run_id, queue_name, verdict or PublishedCheckResult(target=target))
        if validation_asset is None:
            return None
        asset = verdict.asset if verdict else ""
        return WorkflowJob(
            job_id=job_id,
            agent_contract=agent_contract,
            agent_execution_version=workflow_models_mod.AGENT_EXECUTION_VERSION,
            purpose=purpose,
            objective=objective.format(item=value),
            inputs=[value],
            required_outputs=required_outputs,
            validation_requirements=self._operator_requirements(run_id, queue_name),
            origin=request.origin,
            phase=phase,
            queue_name=queue_name,
            queue_item=value,
            source_verdict_id=source_verdict_id,
            raised_for=related_subjects(queue_name, results, verdict) if verdict is not None else {},
            scope=[target] if target else [],
            asset=asset,
            validation_asset=validation_asset,
            concurrency_key=value,
            updated_at=self.now(),
            **facts_mod.authority(
                self.runs_dir, run_id, validation_asset=validation_asset, asset=asset,
            ).job_fields(),
        )

    def _validation_asset(self, run_id, queue_name, finding):
        """The production asset this prodval job validates against, refused rather than guessed.

        Minting stamps the asset into durable job state, so this reads the armed spec through the
        refusing owner: a spec nobody could read states nothing about production standing, and a job
        carrying that silence as "no production tier" is work no agent can settle.
        """
        if queue_name != DerivedQueueName.PRODVAL:
            return ""
        try:
            production = production_mod.production_surface_for_run(self.runs_dir, run_id)
        except production_mod.ArmedSpecUnreadable as error:
            raise JobInvalid(f"PRODVAL work cannot be addressed: {error}") from error
        if not production:
            raise JobInvalid("PRODVAL work needs a controlled-write production asset in the run's armed target spec")
        if production.holds(finding):
            return None
        validation_asset = production.counterpart(finding)
        if not validation_asset:
            raise JobInvalid(
                f"PRODVAL work for {finding.target!r} has no production counterpart: its asset has no address on the "
                "controlled-write tier"
            )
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
