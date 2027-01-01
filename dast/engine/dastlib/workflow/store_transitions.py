"""Atomic workflow job lifecycle transitions."""

import os
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import timedelta

from pydantic import ValidationError

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import (
    workflow_models as workflow_models_mod,
)
from dastlib.domain.agent_execution_models import AgentOutcome
from dastlib.domain.workflow_models import (
    HELD_JOB_STATUSES,
    AgentContractName,
    AttemptOutcome,
    DerivedQueueName,
    JobExecutor,
    JobFailure,
    JobOrigin,
    JobPurpose,
    JobSettlement,
    JobStatus,
    OperatorClassification,
    OperatorImpact,
    RestartPolicy,
    RetryBound,
    WorkflowJob,
    WorkflowOperation,
)
from dastlib.findings import check_publication as check_publication_mod
from dastlib.names import is_plain_name
from dastlib.run import operator_actions as operator_actions_mod
from dastlib.workflow import (
    facts as facts_mod,
    job_refusals as job_refusals_mod,
    result_identity as result_identity_mod,
)
from dastlib.workflow.engine_models import WaitReason
from dastlib.workflow.errors import (
    JobConflict as JobConflict,
    JobFieldInvalid,
    JobInvalid as JobInvalid,
    JobNotFound as JobNotFound,
    JobOutsideEngagement,
    WorkflowRunInvalid as WorkflowRunInvalid,
    WorkflowRunNotFound as WorkflowRunNotFound,
)
from dastlib.workflow.queue_updates import (
    QUEUE_NAMES as QUEUE_NAMES,
)
from dastlib.workflow.result_identity import (
    expected_result_check_ids as expected_result_check_ids,
    registered_check_mismatch as registered_check_mismatch,
    registered_check_source as registered_check_source,
)
from dastlib.workflow.store_core import (
    _elapsed_ms,
    _instant,
    _json_if_present,
)


@dataclass(frozen=True)
class _ExhaustionNotice:
    """What a person is told about a job abandoned at one retry bound."""

    spent: str
    classification: OperatorClassification
    action_summary: str
    error: str
    authority_boundary: str


#: One notice per `RetryBound`; a bound added there without one here fails at import, below.
_EXHAUSTION_NOTICES = {
    RetryBound.FUTILE: _ExhaustionNotice(
        spent="attempt(s) failed the same way",
        classification=OperatorClassification.CONTRACT_DEFECT,
        action_summary="Settle the work that failed the same way every time",
        error="every attempt failed the same way",
        authority_boundary=(
            "Re-emitting the same answer meets the same refusal, so the run stops paying for it and "
            "reconciles nothing on its own"
        ),
    ),
    RetryBound.FAILURES: _ExhaustionNotice(
        spent="attempt(s) ended without a result",
        classification=OperatorClassification.INFRASTRUCTURE,
        action_summary="Settle the work no attempt completed",
        error="no attempt produced a result",
        authority_boundary=(
            "Every attempt is a whole session paid in full, so the run stops paying for one that never "
            "completes and reconciles nothing on its own"
        ),
    ),
    RetryBound.PUBLICATION: _ExhaustionNotice(
        spent="local publication(s) of the accepted answer failed",
        classification=OperatorClassification.INFRASTRUCTURE,
        action_summary="Publish the accepted answer this job's result retains",
        error="every local publication of the accepted answer failed",
        authority_boundary=(
            "The accepted answer stays on the job's result; the run stops retrying a local write that "
            "keeps failing and reconciles nothing on its own"
        ),
    ),
}
if set(_EXHAUSTION_NOTICES) != set(RetryBound):
    raise RuntimeError("every RetryBound needs an exhaustion notice")


def grant_authority(candidate, granted):
    """Stamp the run's granted authority — tier rules and launch mode — onto a job being added.

    A job declaring any of them differently is refused rather than overwritten: the declaration is what
    its author believed it was permitted, and silently replacing it would hand an agent authority it did
    not ask for.
    """
    for field, value in granted.job_fields().items():
        declared = getattr(candidate, field, "")
        if declared and declared != value:
            raise JobInvalid(f"job {candidate.job_id!r} declares {field}={declared!r}; this run grants {value!r}")
        setattr(candidate, field, value)


def _next_action_at_bound(run_id, job):
    """What a person does about a job that spent its retry bound.

    An engine-run stage or step is one the run waits on, so it is released with `workflow-retry-stage` once
    its cause is resolved; agent work at its bound is settled by hand while the run continues without it.
    """
    if job.executor == JobExecutor.ENGINE:
        return (
            "the run waits on this stage; resolve its cause, then release it with "
            f"`{workflow_models_mod.retry_stage_command(run_id, job.job_id)}`"
        )
    return "settle this job by hand; the run continues without it"


def _is_repair(job):
    return getattr(job, "repair_scope", "") == workflow_models_mod.REPAIR_SCOPE


def _refuse_unauthorized_repair_publications(job, settlement):
    """A repair may publish only where the engine authorized it, and never its own commit marker."""
    if settlement.repair_commit is not None:
        raise JobInvalid("repair_commit is written only by the host publication owner")
    try:
        workflow_models_mod.authorized_repair(job, settlement.written())
    except workflow_models_mod.RepairResultInvalid as error:
        raise JobInvalid(str(error)) from error


def _refuse_unreported_repair_failure(failure):
    if failure.repair_terminal_issue is None:
        raise JobInvalid("failed repair must contain the closed repair_terminal_issue schema")
    if failure.model_fields_set != {"repair_terminal_issue"}:
        raise JobInvalid("failed repair result must contain only repair_terminal_issue")


def _as_result(model, result):
    """`result` as `model`: a mapping from a caller holding parsed JSON is validated into it here."""
    if isinstance(result, model):
        return result
    try:
        return model.model_validate(result)
    except ValidationError as error:
        raise JobInvalid(f"a job result is not a valid {model.__name__}: {error}") from error


#: A failure its settling site knows nothing more about: retried, after the backoff.
_ORDINARY_FAILURE = workflow_models_mod.FailureCause()


#: What the claim path says when it refuses, keyed by the obstacle the queue view names. One table
#: rather than two phrasings, so what an operator reads in the queue is what the refusal said.
CLAIM_REFUSALS = {
    WaitReason.OPERATOR_HOLD: "operator hold blocks new claims",
    WaitReason.RESEARCH_ENVIRONMENT: "shared research environment is held by another job",
    WaitReason.SESSION_CAPACITY: "model session capacity is occupied",
    WaitReason.CONCURRENCY_KEY: "job concurrency key is occupied",
    WaitReason.SOURCE_RERUN: "the check this work rests on is being run again",
}


def execution_compatible(ledger, candidate):
    """Whether the run's one research reservation is free for this candidate.

    Only a session that works a target takes the reservation, and only such a session is blocked
    by one. Report, repair and the skill contracts write up material the run already holds, so
    any number of them run beside each other and beside one investigating job. Closing starts when
    research is over, so a job that was due to resume then no longer keeps the environment from it.
    """
    if not workflow_models_mod.holds_research_reservation(candidate):
        return True
    closing = candidate.agent_contract == AgentContractName.CLOSE
    return not any(
        row.job_id != candidate.job_id
        and not (closing and row.status == JobStatus.PENDING)
        and workflow_models_mod.occupies_research_environment(row)
        for row in ledger.jobs
    )


def claim_obstacle(ledger, job, *, blocked, running, capacity):
    """Why this job cannot be handed out right now, or None when nothing stops it.

    One answer for the two surfaces that ask — the claim path, which refuses, and the queue view, which
    explains — so the view cannot miss a condition the claim path refuses on.
    """
    if blocked:
        return WaitReason.OPERATOR_HOLD
    if job.source_verdict_id and any(
        job.source_verdict_id in row.answers_again for row in ledger.jobs if row.job_id != job.job_id
    ):
        return WaitReason.SOURCE_RERUN
    if not execution_compatible(ledger, job):
        return WaitReason.RESEARCH_ENVIRONMENT
    if job.executor != JobExecutor.AGENT:
        return None
    if len(running) >= capacity:
        return WaitReason.SESSION_CAPACITY
    if workflow_models_mod.concurrency_key_held(job, running):
        return WaitReason.CONCURRENCY_KEY
    return None


def _running_agent_jobs(ledger):
    """The model sessions this run currently has in flight."""
    return workflow_models_mod.running_agent_jobs(ledger.jobs)


class WorkflowTransitionsMixin:
    def prepare_proposal(self, run_id, candidate, *, additional_scope=()):
        """Retain an inadmissible lead independently of its parent's valid result."""
        try:
            return self.validate_job_addition(
                run_id, candidate, additional_scope=additional_scope, enforce_budget=False
            )
        except (JobInvalid, JobConflict) as error:
            return workflow_models_mod.RejectedProposal(
                proposal=candidate,
                reason=str(error),
                correctable=isinstance(error, JobFieldInvalid) and not isinstance(error, JobOutsideEngagement),
                recorded_at=self.now(),
            )

    def add_job(self, run_id, job, *, expected_revision=None):
        """Add idempotent work while deriving all authority fields from the run."""
        candidate = job if isinstance(job, WorkflowJob) else WorkflowJob.model_validate(job)
        # Preserve the public refusal contract: an absent run is absent, not an authority-drift report
        # caused by consulting its launch record before its ledger.
        self.require_run(run_id)
        if self._authority_validator is not None:
            self._authority_validator(run_id)
        self._grant_run_authority(run_id, candidate)
        self._names_its_asset(run_id, candidate)
        self._within_engagement(run_id, candidate)
        if not candidate.phase:
            # A job with no phase is handed out at no phase and counted open for ever, so the run answers
            # DONE with an obligation nothing can settle. An agent adding work for a lead it found should
            # not have to know the phase vocabulary: the work belongs to the phase its parent belongs to,
            # or to the one the run is in.
            candidate.phase = self._phase_for(run_id, candidate.parent_job_id)
        try:
            with self._ledger_lock(run_id):
                ledger = self._load_ledger(run_id)
                if expected_revision is not None and ledger.revision != expected_revision:
                    raise JobConflict(f"ledger revision is {ledger.revision}, expected {expected_revision}")
                already = self._already_declared(ledger, candidate)
                if already is not None:
                    return already
                self._validate_job(candidate, ledger)
                candidate.updated_at = self.now()
                ledger.jobs.append(candidate)
                self._record_transition(ledger, WorkflowOperation.ADDED, candidate)
                self._write_ledger(run_id, ledger)
            return candidate.detached()
        except Exception as error:
            self._log_error(run_id, "add", error, job_id=candidate.job_id)
            raise

    def _grant_run_authority(self, run_id, candidate):
        """Stamp this run's granted authority onto the job, by `grant_authority`'s rule."""
        grant_authority(candidate, facts_mod.authority(
            self.runs_dir, run_id, validation_asset=candidate.validation_asset, asset=candidate.asset,
        ))

    def _already_declared(self, ledger, candidate):
        """The job this id already names, or `None`.

        Compared as complete states, not as the keys each object happens to have set: a job read
        back from the file carries every field, so a set-key comparison would refuse the re-add of
        identical work that a retrying agent depends on.
        """
        existing = ledger.job(candidate.job_id)
        if existing is None:
            return None
        if self._declared_state(existing) != self._declared_state(candidate):
            raise JobConflict(f"job id {candidate.job_id!r} already names different work")
        return existing.detached()

    def validate_job_addition(self, run_id, job, *, additional_scope=(), enforce_budget=True):
        """Validate one prospective child job without adding it to the ledger.

        Applicators use this before their first domain write. `add_job` repeats every check under
        its owner lock when publication begins.
        """
        candidate = job.detached() if isinstance(job, WorkflowJob) else WorkflowJob.model_validate(job)
        self.require_run(run_id)
        if self._authority_validator is not None:
            self._authority_validator(run_id)
        self._grant_run_authority(run_id, candidate)
        self._names_its_asset(run_id, candidate)
        self._within_engagement(run_id, candidate, additional_scope=additional_scope)
        if not candidate.phase:
            candidate.phase = self._phase_for(run_id, candidate.parent_job_id)
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            already = self._already_declared(ledger, candidate)
            if already is not None:
                return already
            self._validate_job(candidate, ledger, enforce_budget=enforce_budget)
        return candidate.detached()

    def claim(self, run_id, worker_id, *, job_id="", phase="", wave=0, expected_revision=None):
        """Atomically claim one pending job and return its unguessable claim token."""
        try:
            with self._ledger_lock(run_id):
                ledger = self._load_ledger(run_id)
                if expected_revision is not None and ledger.revision != expected_revision:
                    raise JobConflict(f"ledger revision is {ledger.revision}, expected {expected_revision}")
                if job_id:
                    candidate = self._job(ledger, job_id)
                    candidates = [candidate] if candidate.status == JobStatus.PENDING else []
                else:
                    candidates = [
                        row for row in ledger.jobs
                        if row.status == JobStatus.PENDING and (not phase or row.phase == phase)
                    ]
                if not candidates:
                    if job_id and any(row.job_id == job_id for row in ledger.jobs):
                        raise JobConflict(f"job {job_id!r} is not pending")
                    return None
                claimed = self._claim_in_ledger(run_id, ledger, candidates[0], worker_id, wave=wave)
                self._write_ledger(run_id, ledger)
            return claimed.detached()
        except Exception as error:
            self._log_error(run_id, "claim", error, job_id=job_id)
            raise

    def _claim_in_ledger(self, run_id, ledger, claimed, worker_id, *, wave=0):
        """Apply the one claim transition while the caller holds the ledger lock."""
        self._refuse_unclaimable(ledger, claimed)
        self._assign_wave(claimed, wave)
        claimed.status = JobStatus.RUNNING
        claimed.attempt += 1
        self._grant_production_rules(run_id, claimed)
        # The handout that finds no session is the one that opens it, and the session is named after it
        # from then on. A handout that finds one continues it, so the name does not move. Only an agent
        # job has a session, so a stage leaves the field at zero rather than carrying a name for a
        # session nobody opens.
        if claimed.executor == JobExecutor.AGENT:
            claimed.session_attempt = claimed.session_attempt or claimed.attempt
        claimed.claimed_by = str(worker_id or "")
        claimed.claim_token = uuid.uuid4().hex
        claimed.claimed_at = self.now()
        claimed.updated_at = claimed.claimed_at
        self._record_transition(ledger, WorkflowOperation.CLAIMED, claimed)
        return claimed

    def _grant_production_rules(self, run_id, claimed):
        """Give a job that works on production the rules in force there now.

        The stamp it was added with may be an earlier engine's, which granted the tested stand's wider rules.
        """
        if claimed.validation_asset:
            claimed.env_rules = facts_mod.authority(
                self.runs_dir, run_id, validation_asset=claimed.validation_asset, asset=claimed.asset,
            ).env_rules

    def _refuse_unclaimable(self, ledger, claimed):
        """Every reason this job may not be handed out now, raised before anything is mutated."""
        obstacle = claim_obstacle(
            ledger, claimed,
            blocked=self.queue_blocked(ledger.run_id, ledger=ledger),
            running=_running_agent_jobs(ledger),
            capacity=facts_mod.execution_capacity(self.runs_dir, ledger.run_id),
        )
        if obstacle is WaitReason.OPERATOR_HOLD:
            raise JobConflict(CLAIM_REFUSALS[obstacle])
        if claimed.disposition:
            raise JobConflict("job has an operator disposition")
        if obstacle is not None:
            raise JobConflict(CLAIM_REFUSALS[obstacle])
        if claimed.executor == JobExecutor.AGENT and (
            not claimed.agent_contract
            or claimed.agent_execution_version != workflow_models_mod.AGENT_EXECUTION_VERSION
        ):
            raise JobInvalid("execution_contract_mismatch")

    @staticmethod
    def _assign_wave(claimed, wave):
        requested = int(wave or 0)
        if not requested:
            return
        if claimed.wave and claimed.wave != requested:
            raise JobConflict(f"job {claimed.job_id!r} belongs to wave {claimed.wave}, not {requested}")
        claimed.wave = requested


    def claim_eligible(
        self,
        run_id,
        worker_id,
        *,
        candidate_job_ids,
        capacity,
        wave=0,
    ):
        """Choose and claim one capacity/key-eligible job in the same ledger transaction."""
        ordered = tuple(str(value) for value in candidate_job_ids)
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            running = _running_agent_jobs(ledger)
            effective = min(max(int(capacity), 1), facts_mod.execution_capacity(self.runs_dir, run_id))
            if len(running) >= effective:
                return None
            # Selection asks the same question the claim refuses on. Two expressions here meant a
            # candidate could be selected and then refused inside the same call, which the dispatcher
            # reads as an engine defect and ends the run on.
            obstacles = {
                "blocked": self.queue_blocked(run_id, ledger=ledger),
                "running": running,
                "capacity": effective,
            }
            by_id = {row.job_id: row for row in ledger.jobs}
            candidate = next(
                (
                    by_id[job_id]
                    for job_id in ordered
                    if job_id in by_id
                    and by_id[job_id].status == JobStatus.PENDING
                    and claim_obstacle(ledger, by_id[job_id], **obstacles) is None
                ),
                None,
            )
            if candidate is None:
                return None
            claimed = self._claim_in_ledger(run_id, ledger, candidate, worker_id, wave=wave)
            self._write_ledger(run_id, ledger)
            return claimed.detached()

    def claim_obstacle_for(self, run_id, job, *, ledger=None):
        """Why this job cannot be claimed right now, in the wait vocabulary, or None.

        The engine asks this to name a wait the operator can act on; the claim path raises on the
        same answer and the queue view prints it. One owner, three readers.
        """
        current = ledger if ledger is not None else self.ledger(run_id)
        return claim_obstacle(
            current, job,
            blocked=self.queue_blocked(run_id, ledger=current),
            running=_running_agent_jobs(current),
            capacity=facts_mod.execution_capacity(self.runs_dir, run_id),
        )

    @staticmethod
    def _claimed(job, claim_token):
        if (
            job.status not in HELD_JOB_STATUSES
            or not claim_token
            or job.claim_token != claim_token
        ):
            raise JobConflict(f"job {job.job_id!r} is not held by this claim")

    @contextmanager
    def held_claim(self, run_id, job_id, claim_token, *, attempt):
        """Fence local publication and settlement against concurrent claim transitions."""
        with self._ledger_lock(run_id):
            job = self._job(self._load_ledger(run_id), job_id)
            self._claimed(job, claim_token)
            if job.attempt != attempt:
                raise JobConflict(f"job {job_id!r} attempt changed before publication")
            if job.disposition:
                raise JobConflict("operator disposition fences result publication")
            yield job

    @staticmethod
    def _validation_outcomes(job, rows):
        by_id = {row.id: row for row in rows or () if row.id}
        declared = {row.id for row in job.validation_requirements}
        unknown = sorted(set(by_id) - declared)
        if unknown:
            raise JobInvalid(f"result names undeclared validation requirements: {unknown}")
        missing = [row.id for row in job.validation_requirements if row.required and row.id not in by_id]
        if missing:
            raise JobInvalid(f"required validation requirements have no outcome: {missing}")
        for requirement in job.validation_requirements:
            outcome = by_id.get(requirement.id)
            if outcome is not None:
                requirement.outcome = outcome.outcome
                requirement.detail = outcome.detail

    def _append_refusal(self, run_id, job, failure):
        """Keep the refusal this attempt was given, beside the result file the next attempt overwrites.

        Only attempts a repeat would reproduce reach here, so everything in the log is a constraint the
        next attempt has to satisfy. A lost session and a request the host acts on are neither.
        """
        if not failure.reason.strip():
            return
        job_refusals_mod.append(self.runs_dir, run_id, job.job_id, workflow_models_mod.JobRefusal(
            attempt=int(job.attempt), detail=self._short(self._redacted(failure.reason), 500),
        ))

    def refusals(self, run_id, job_id):
        """Each distinct refusal this job's attempts were given, oldest first.

        Raises `RefusalLogUnreadable` when the log exists and cannot be read whole.
        """
        return job_refusals_mod.read(self.runs_dir, run_id, job_id)

    def _write_result(self, run_id, job_id, result):
        """Store one job's `JobSettlement` or `JobFailure`, serialised here and nowhere else.

        Redacted at the write, because this file leaves the box with the run tree and a later scrub
        cannot repair what was already written.
        """
        # Re-checked on the way out: the id arrives from the ledger file, which validation does not re-run.
        if not workflow_models_mod.is_safe_job_id(job_id):
            raise JobInvalid(f"job id {job_id!r} is not a path-safe result name")
        path = run_folder.workflow_result_file(self.runs_dir, run_id, job_id)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        kernel_mod.atomic_jdump(path, self._redacted(result.written()))
        return run_folder.workflow_result_ref(self.runs_dir, run_id, job_id)

    def begin_agent_publication(self, run_id, job_id, claim_token, *, result, input_digest):
        """Retain an accepted result before the first domain write, under the publication fence."""
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            job = self._job(ledger, job_id)
            self._claimed(job, claim_token)
            if job.disposition or job.agent_contract == AgentContractName.REPAIR:
                raise JobConflict("this claim cannot begin ordinary result publication")
            accepted = self._redacted({"attempt": job.attempt, "input_digest": input_digest, "result": result})
            previous = self.accepted_agent_result(run_id, job_id)
            if previous is not None:
                if previous != accepted:
                    raise JobConflict("accepted result conflicts with this attempt's publication")
                if job.status == JobStatus.PUBLICATION_PENDING:
                    return
            job.result_ref = self._write_result(run_id, job_id, JobSettlement(agent_publication=accepted))
            job.status = JobStatus.PUBLICATION_PENDING
            job.updated_at = self.now()
            self._record_transition(ledger, WorkflowOperation.PUBLICATION_PENDING, job)
            self._write_ledger(run_id, ledger)

    def accepted_agent_result(self, run_id, job_id):
        with self._ledger_lock(run_id):
            job = self._job(self._load_ledger(run_id), job_id)
            payload = _json_if_present(run_folder.workflow_result_file(self.runs_dir, run_id, job_id), {})
            accepted = payload.get("agent_publication") if isinstance(payload, dict) else None
            if accepted is None:
                return None
            if (
                isinstance(accepted, dict)
                and isinstance(accepted.get("attempt"), int)
                and accepted["attempt"] < job.attempt
            ):
                return None
            if (not isinstance(accepted, dict) or set(accepted) != {"attempt", "input_digest", "result"}
                    or accepted["attempt"] != job.attempt or not isinstance(accepted["result"], dict)):
                raise JobInvalid("accepted result does not match its current job attempt")
            return accepted

    def reported(self, run_id, job_id):
        """The sentence a job that ended gave for itself: its accepted answer's, or its failure's."""
        accepted = self.accepted_agent_result(run_id, job_id)
        if accepted is not None:
            return accepted["result"].get("detail") or ""
        return JobFailure.model_validate(
            _json_if_present(run_folder.workflow_result_file(self.runs_dir, run_id, job_id), {})).reason

    def defer_agent_publication(self, run_id, job_id, *, error):
        """Retry local publication without another model turn, or settle the job when retries are spent.

        Returns the job's new state. Failed publications count against the job's `max_attempts`; at that
        bound the job ends failed and terminal and a person is told, as at every bound. The accepted
        answer stays on record either way — it is what the next run reads and what proves an answer
        existed.
        """
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            job = self._job(ledger, job_id)
            if job.status != JobStatus.PUBLICATION_PENDING or self.accepted_agent_result(run_id, job_id) is None:
                raise JobConflict("only an accepted pending publication may be retried")
            job.publication_failures += 1
            exhausted = job.retry.exhausted_bound(failures=job.publication_failures, futile=0) is not None
            if not exhausted:
                delay = job.retry.backoff_for(job.publication_failures)
                job.not_before = (_instant(self.now()) + timedelta(seconds=delay)).isoformat()
                self._record_transition(ledger, WorkflowOperation.PUBLICATION_PENDING, job, error_summary=str(error))
                self._write_ledger(run_id, ledger)
                return JobStatus.PUBLICATION_PENDING
            # One file holds a job's result, so the answer travels with the failure that settles it;
            # writing the failure alone would delete the thing this branch says it retains.
            job.error_ref = self._write_result(run_id, job_id, JobFailure(
                agent_publication=self.accepted_agent_result(run_id, job_id),
                outcome=AgentOutcome.FAILED,
                detail=f"accepted result retained; local publication failed every attempt: {error}",
                publication_failures=job.publication_failures,
            ))
            job.claim_token = job.claimed_by = job.claimed_at = ""
            job.end_attempt(AttemptOutcome.REJECTED)
            self._settle_at_bound(ledger, job, RetryBound.PUBLICATION)
            self._write_ledger(run_id, ledger)
        self._tell_person_at_bound(run_id, job, RetryBound.PUBLICATION, reason=str(error))
        return JobStatus.FAILED

    @staticmethod
    def _validated_publication_intent(payload):
        intent = payload.get("publication_intent") if isinstance(payload, dict) else None
        if not isinstance(intent, dict) or set(intent) != {"publication_id"}:
            raise JobInvalid("publication_intent must contain exactly publication_id")
        publication_id = str(intent.get("publication_id") or "")
        if not is_plain_name(publication_id, marks=":._-", longest=256):
            raise JobInvalid("publication_id is not a safe durable identity")
        return {"publication_id": publication_id}

    def record_publication_intent(self, run_id, job_id, claim_token, intent):
        """Persist the exact terminal tree identity before its non-repeatable publish starts."""
        validated = self._validated_publication_intent({"publication_intent": intent})
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            job = self._job(ledger, job_id)
            self._claimed(job, claim_token)
            if (job.origin != JobOrigin.ENGINE or job.purpose != JobPurpose.MECHANICAL
                    or job.retry.on_restart != RestartPolicy.FAIL):
                raise JobInvalid("publication intent belongs only to an engine non-repeatable stage")
            job.result_ref = self._write_result(run_id, job_id, JobSettlement(publication_intent=validated))
            job.updated_at = self.now()
            self._record_transition(ledger, WorkflowOperation.PUBLICATION_INTENT, job)
            self._write_ledger(run_id, ledger)
        return validated

    def publication_intent(self, run_id, job_id):
        """Read a previously recorded publication intent through the job-result owner."""
        with self._ledger_lock(run_id):
            job = self._job(self._load_ledger(run_id), job_id)
            if not job.result_ref:
                return None
            path = run_folder.workflow_result_file(self.runs_dir, run_id, job_id)
            if job.result_ref != run_folder.workflow_result_ref(self.runs_dir, run_id, job_id):
                raise JobInvalid(f"job {job_id!r} has a non-canonical result_ref")
            payload = _json_if_present(path, {})
            if not isinstance(payload, dict) or "publication_intent" not in payload:
                return None
            return self._validated_publication_intent(payload)

    def _record_repair_commit(self, run_id, job_id, commit):
        """Annotate a settled repair result through the workflow-result owner."""
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            job = self._job(ledger, job_id)
            if (
                job.status != JobStatus.PUBLICATION_PENDING
                or getattr(job, "repair_scope", "") != workflow_models_mod.REPAIR_SCOPE
                or not job.result_ref
            ):
                raise JobConflict(f"job {job_id!r} is not a completed repair result")
            path = run_folder.workflow_result_file(self.runs_dir, run_id, job_id)
            if job.result_ref != run_folder.workflow_result_ref(self.runs_dir, run_id, job_id):
                raise JobInvalid(f"job {job_id!r} has a non-canonical result_ref")
            settled = _as_result(JobSettlement, _json_if_present(path, {}))
            recorded = workflow_models_mod.RepairCommit.model_validate(self._redacted(commit.model_dump(mode="json")))
            self._write_result(run_id, job_id, settled.model_copy(update={"repair_commit": recorded}))
            job.status = JobStatus.COMPLETED
            job.updated_at = self.now()
            self._record_transition(ledger, WorkflowOperation.COMPLETED, job)
            self._write_ledger(run_id, ledger)
            return recorded

    def _required_output_holds(self, run_id, job, requirement, result):
        return self._required_output_verifier.holds(run_id, job, requirement, result)

    def _required_outputs(self, run_id, job, settlement):
        acknowledged = settlement.written()
        missing = [
            requirement
            for requirement in job.required_outputs
            if not self._required_output_holds(run_id, job, requirement, acknowledged)
        ]
        if missing:
            raise JobInvalid(f"required outputs are not present: {missing}")

    def _carry_accepted_fields(self, run_id, job_id, settlement):
        """Keep what the host already accepted for this job when a later turn rewrites its result."""
        previous = _json_if_present(run_folder.workflow_result_file(self.runs_dir, run_id, job_id), {})
        if not isinstance(previous, dict):
            return settlement
        carried = {}
        if "publication_intent" in previous:
            carried["publication_intent"] = self._validated_publication_intent(previous)
        if "agent_publication" in previous:
            carried["agent_publication"] = self.accepted_agent_result(run_id, job_id)
        return settlement.model_copy(update=carried) if carried else settlement

    def complete(self, run_id, job_id, claim_token, settlement, *, expected_revision=None):
        """Complete a claim only after every required output and validation factor is durable.

        `settlement` is a `JobSettlement`; a mapping is validated into one.
        """
        try:
            settlement = _as_result(JobSettlement, settlement)
            with self._ledger_lock(run_id):
                ledger = self._load_ledger(run_id)
                if expected_revision is not None and ledger.revision != expected_revision:
                    raise JobConflict(f"ledger revision is {ledger.revision}, expected {expected_revision}")
                job = self._job(ledger, job_id)
                self._claimed(job, claim_token)
                if job.status == JobStatus.WAITING:
                    raise JobConflict("registered operation must settle before job completion")
                self._validation_outcomes(job, settlement.validation_requirements)
                if _is_repair(job):
                    # What a repair owes is its candidates, whatever outputs its job was declared with.
                    _refuse_unauthorized_repair_publications(job, settlement)
                else:
                    self._required_outputs(run_id, job, settlement)
                if job.result_ref:
                    settlement = self._carry_accepted_fields(run_id, job_id, settlement)
                job.result_ref = self._write_result(run_id, job_id, settlement)
                finished_at = self.now()
                duration_ms = _elapsed_ms(job.claimed_at, finished_at)
                job.status = JobStatus.PUBLICATION_PENDING if _is_repair(job) else JobStatus.COMPLETED
                job.claimed_by = ""
                job.claim_token = ""
                job.claimed_at = ""
                job.error_ref = ""
                job.updated_at = finished_at
                self._raise_work_on_new_answer(ledger, job)
                self._record_transition(
                    ledger,
                    WorkflowOperation.PUBLICATION_PENDING
                    if job.status == JobStatus.PUBLICATION_PENDING
                    else WorkflowOperation.COMPLETED,
                    job,
                    duration_ms=duration_ms,
                )
                self._write_ledger(run_id, ledger)
            return job.detached()
        except Exception as error:
            self._log_error(run_id, "complete", error, job_id=job_id)
            raise

    def fail(
        self,
        run_id,
        job_id,
        claim_token,
        failure,
        *,
        cause=_ORDINARY_FAILURE,
        expected_revision=None,
    ):
        """Record a failed handout; failure is visible work, never a clean result.

        `failure` is a `JobFailure`; a mapping is validated into one. `cause` is the settling site's
        account of the failure (`FailureCause`): only that site knows what changes before the next
        attempt. The bound it spends is stated once, by `RetryPolicy`; the failure that reaches it leaves
        the job terminal and tells a person.
        """
        try:
            failure = _as_result(JobFailure, failure)
            with self._ledger_lock(run_id):
                ledger = self._load_ledger(run_id)
                if expected_revision is not None and ledger.revision != expected_revision:
                    raise JobConflict(f"ledger revision is {ledger.revision}, expected {expected_revision}")
                job = self._job(ledger, job_id)
                self._claimed(job, claim_token)
                if job.status == JobStatus.WAITING:
                    raise JobConflict("operation executor must confirm termination before failure releases its job")
                # This site decides only what it alone knows — that no later attempt can succeed; the
                # bound is `_settle_at_bound`'s, below.
                if cause.terminal:
                    job.retry = job.retry.model_copy(update={"on_restart": RestartPolicy.FAIL})
                if _is_repair(job) and cause.execution is None:
                    _refuse_unreported_repair_failure(failure)
                    # A typed engine/contract defect is outside this run's repair authority. It is
                    # terminal work, not a transient session failure to hand out forever.
                    job.retry = job.retry.model_copy(update={"on_restart": RestartPolicy.FAIL})
                if cause.execution is not None:
                    # Recorded with the job, because a lost process may have changed the stand.
                    failure = failure.model_copy(update={
                        "execution_failure": True, "execution_started": cause.execution.started,
                    })
                job.error_ref = self._write_result(run_id, job_id, failure)
                job.end_attempt(AttemptOutcome.REJECTED if cause.answered else AttemptOutcome.FAILED)
                if not cause.awaits_answer:
                    job.failed_attempts += 1
                if cause.execution is not None and not cause.execution.started:
                    # Nothing was opened under this name, so there is nothing for a retry to continue.
                    job.session_attempt = 0
                if cause.futile:
                    job.futile_attempts += 1
                    self._append_refusal(run_id, job, failure)
                finished_at = self.now()
                duration_ms = _elapsed_ms(job.claimed_at, finished_at)
                job.status = JobStatus.FAILED
                delay = job.retry.backoff_for(job.failed_attempts)
                instant = _instant(finished_at)
                deferred = instant and delay and not cause.awaits_answer
                job.not_before = (instant + timedelta(seconds=delay)).isoformat() if deferred else ""
                job.claimed_by = ""
                job.claim_token = ""
                job.claimed_at = ""
                job.updated_at = finished_at
                # Redacted before it is bounded: this sentence is mirrored to the integrator's log page, and
                # the text comes from whoever settled the job.
                error_summary = self._short(self._redacted(failure.reason)) if failure.reason else ""
                self._record_transition(
                    ledger,
                    WorkflowOperation.FAILED,
                    job,
                    retry_policy=job.retry.on_restart,
                    error_summary=error_summary,
                    next_action="requeue the job after the cause is resolved",
                    duration_ms=duration_ms,
                )
                bound = self._settle_at_bound(ledger, job, job.exhausted_bound)
                self._write_ledger(run_id, ledger)
            if bound is not None:
                self._tell_person_at_bound(run_id, job, bound, reason=failure.reason)
            return job.detached()
        except Exception as error:
            self._log_error(run_id, "fail", error, job_id=job_id)
            raise

    def requeue(self, run_id, job_id, *, claim_token="", expected_revision=None):
        """Return failed work to pending, or give back the caller's own running claim.

        Failed work is returned to pending whatever its counts: the caller is acting on that failure — a
        person, or the dispatcher for work still within its bound — and the counts stay, so work returned
        after it spent its bound is settled again by its next failure. A held claim given back is a
        handout that ended without a result and counts like one: within the bound the job is pending
        again; the give-back that reaches the bound leaves it failed and terminal, and a person is told.
        """
        bound = None
        try:
            with self._ledger_lock(run_id):
                ledger = self._load_ledger(run_id)
                if expected_revision is not None and ledger.revision != expected_revision:
                    raise JobConflict(f"ledger revision is {ledger.revision}, expected {expected_revision}")
                job = self._job(ledger, job_id)
                if not job.retry_continues_session:
                    job.session_attempt = 0
                if job.status == JobStatus.RUNNING:
                    self._claimed(job, claim_token)
                    # The holder gives the handout back without a result; a failed one was counted by `fail`.
                    job.failed_attempts += 1
                    job.end_attempt(AttemptOutcome.FAILED)
                    bound = self._settle_at_bound(ledger, job, job.exhausted_bound)
                elif job.status != JobStatus.FAILED:
                    raise JobConflict(f"job {job_id!r} is neither failed nor held running work")
                if bound is None:
                    job.status = JobStatus.PENDING
                    job.not_before = ""
                    job.restart_blocked = False
                job.claimed_by = ""
                job.claim_token = ""
                job.claimed_at = ""
                job.updated_at = self.now()
                if bound is None:
                    self._record_transition(ledger, WorkflowOperation.REQUEUED, job)
                self._write_ledger(run_id, ledger)
            if bound is not None:
                self._tell_person_at_bound(run_id, job, bound)
            return job.detached()
        except Exception as error:
            self._log_error(run_id, "requeue", error, job_id=job_id)
            raise

    def _settle_at_bound(self, ledger, job, bound):
        """Make `job` terminal at `bound` under the caller's ledger lock, and return `bound`; `None` is a no-op.

        The one enforcement of a retry bound. Every transition that counts a failure against one calls it
        as it counts — `fail`, `recover`, `requeue` of a held claim, `defer_agent_publication` — so a job of
        any kind, required or not, is failed under `on_restart: fail` by the transition that reached its
        bound, and nothing hands it out again. The transition recorded here tells a person before anything
        else is read; the caller records the operator action with `_tell_person_at_bound` once the ledger
        is written.
        """
        if bound is None:
            return None
        notice = _EXHAUSTION_NOTICES[bound]
        job.status, job.not_before = JobStatus.FAILED, ""
        job.retry = job.retry.model_copy(update={"on_restart": RestartPolicy.FAIL})
        job.updated_at = self.now()
        self._record_transition(
            ledger,
            WorkflowOperation.FAILED,
            job,
            error_summary=f"{job.counted_against(bound)} {notice.spent}, its whole bound",
            next_action=_next_action_at_bound(ledger.run_id, job),
        )
        return bound

    def _tell_person_at_bound(self, run_id, job, bound, *, reason=""):
        """Record the operator action for a job `_settle_at_bound` made terminal.

        The job is already terminal and its transition already says so, so nothing here can undo the
        settle. The action carries every distinct refusal the job collected, else `reason` — the last
        failure's own sentence — else the bound's notice. An unreadable refusal log costs that detail and
        nothing else; a failure to record the action is logged as a rejected operation on the ledger.
        """
        if job.executor == JobExecutor.ENGINE and not job.required:
            # The run does not depend on this stage, so its fault is the ledger's to report and asks nothing of anyone.
            return
        notice = _EXHAUSTION_NOTICES[bound]
        try:
            detail = "; ".join(row.detail for row in self.refusals(run_id, job.job_id))
        except job_refusals_mod.RefusalLogUnreadable as error:
            detail = f"{reason or notice.error}; the job's refusal log is unreadable: {error}"
        # What this costs the run is asked of the predicate the rest of the lifecycle asks: a job that may
        # have left state on a target owes reconciliation no later attempt will now do.
        unreconciled = workflow_models_mod.may_have_external_side_effects(
            job.agent_contract, job.env_rules, job.required_outputs
        )
        try:
            self.record_operator_issue(
                run_id,
                operator_actions_mod.OperatorAction(
                    classification=notice.classification,
                    impact=OperatorImpact.CLEANUP if unreconciled else OperatorImpact.COVERAGE,
                    action_summary=(
                        _next_action_at_bound(run_id, job) if job.executor == JobExecutor.ENGINE
                        else "Reconcile this job's external state and settle it by hand" if unreconciled
                        else notice.action_summary
                    ),
                    error=detail or reason or notice.error,
                    phase=job.phase,
                    stage=job.job_id,
                    job_id=job.job_id,
                    authority_boundary=notice.authority_boundary,
                ),
                phase=job.phase,
                once=False,
            )
        except (OSError, ValueError) as error:
            self._log_error(run_id, "settle_at_bound_issue", error, job_id=job.job_id)

    def abandon_exhausted_retry(self, run_id, job_id):
        """Settle a failed job whose counts reached a bound while it was not made terminal, and tell a person.

        Every transition that counts a failure settles at the bound itself, so this answers only for a row
        still under a requeuing policy past its bound — one no such transition wrote. A job already
        terminal at its bound is returned as it is, and nobody is told twice.
        """
        try:
            with self._ledger_lock(run_id):
                ledger = self._load_ledger(run_id)
                job = self._job(ledger, job_id)
                if not job.spent_its_bound:
                    raise JobConflict(f"job {job_id!r} is not failed at a retry bound")
                if job.retry.on_restart == RestartPolicy.FAIL:
                    return job.detached()
                bound = self._settle_at_bound(ledger, job, job.exhausted_bound)
                self._write_ledger(run_id, ledger)
            self._tell_person_at_bound(run_id, job, bound)
            return job.detached()
        except Exception as error:
            self._log_error(run_id, "abandon_exhausted_retry", error, job_id=job_id)
            raise

    def reopen(self, run_id, job_id, *, expected_revision=None, raised_for=None, asked_again=None):
        """Return ended, now-stale work to pending without taking a live claim.

        The session that answered is asked again: it holds what the answer was made from. Failed work starts over in a
        new one, with its retries whole. Either is told `asked_again`. `raised_for` replaces what a derived job was
        raised for.
        """
        try:
            with self._ledger_lock(run_id):
                ledger = self._load_ledger(run_id)
                if expected_revision is not None and ledger.revision != expected_revision:
                    raise JobConflict(f"ledger revision is {ledger.revision}, expected {expected_revision}")
                job = self._job(ledger, job_id)
                if job.status == JobStatus.FAILED:
                    job.start_over(asked_again)
                elif job.status == JobStatus.COMPLETED:
                    job.ask_again(asked_again)
                else:
                    raise JobConflict(f"job {job_id!r} has not ended, so there is nothing to reopen")
                if raised_for is not None:
                    job.raised_for = raised_for
                job.updated_at = self.now()
                self._record_transition(ledger, WorkflowOperation.REQUEUED, job)
                self._write_ledger(run_id, ledger)
            return job.detached()
        except Exception as error:
            self._log_error(run_id, "reopen", error, job_id=job_id)
            raise

    def withdraw_report(self, run_id, verdict_id):
        """Note that a verdict's report is no longer in the report tree, so it is written again if owed again."""
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            results = check_publication_mod.recorded_results(self.runs_dir, run_id)
            for job in ledger.jobs:
                if (
                    job.queue_name == DerivedQueueName.REPORT and job.status == JobStatus.COMPLETED
                    and results.identity_of(result_identity_mod.job_result_address(job)) == verdict_id
                ):
                    job.raised_for = None
            self._write_ledger(run_id, ledger)

    def recover(self, run_id, *, interrupted_before, job_id=""):
        """Apply each interrupted job's declared restart policy atomically.

        `job_id` narrows it to one job. A caller recovering its OWN interrupted work has to narrow: a
        claim held across calls is the normal state of an agent job the dispatcher handed out, so a
        whole-ledger sweep would requeue live work and invalidate the claim its holder settles with.
        A recovery is a handout that ended without a result, so the one that reaches the job's bound
        leaves it failed and terminal, and a person is told.
        """
        cutoff = _instant(interrupted_before)
        if cutoff is None:
            raise JobInvalid(f"interrupted_before is not an ISO timestamp: {interrupted_before!r}")
        recovered = []
        settled = []
        try:
            with self._ledger_lock(run_id):
                ledger = self._load_ledger(run_id)
                for job in ledger.jobs:
                    if job_id and job.job_id != job_id:
                        continue
                    claimed = _instant(job.claimed_at)
                    if job.status != JobStatus.RUNNING or claimed is None or claimed > cutoff:
                        continue
                    policy = job.retry.on_restart
                    if policy == RestartPolicy.KEEP_RUNNING:
                        continue
                    job.failed_attempts += 1
                    job.end_attempt(AttemptOutcome.FAILED)
                    job.restart_blocked = policy == RestartPolicy.FAIL
                    job.status = JobStatus.PENDING if policy == RestartPolicy.REQUEUE else JobStatus.FAILED
                    # The claim was found stale: nothing recorded how its session ended, so none is continued.
                    job.session_attempt = 0
                    if job.restart_blocked:
                        # The one job kind that leaves no result of its own: nothing raised, the claim
                        # was simply found stale. Without this the run holds a failed required job whose
                        # `error_ref` is empty and whose results directory has no file, so the only
                        # signal is an absence — and the dispatcher then blocks, which reads as a slow
                        # stage rather than as a run nothing will move.
                        job.error_ref = self._write_result(run_id, job.job_id, JobFailure(
                            execution_failure=True,
                            error=f"the claim {job.claimed_by!r} took at {job.claimed_at} was found "
                            f"stale, and this job's restart policy is {str(policy)!r}",
                            recovery=workflow_models_mod.retry_stage_command(run_id, job.job_id),
                        ))
                    job.claimed_by = ""
                    job.claim_token = ""
                    job.claimed_at = ""
                    job.updated_at = self.now()
                    recovered.append(job)
                for job in recovered:
                    self._record_transition(ledger, WorkflowOperation.RECOVERED, job, retry_policy=job.retry.on_restart)
                    bound = self._settle_at_bound(ledger, job, job.exhausted_bound)
                    if bound is not None:
                        settled.append((job, bound))
                if recovered:
                    self._write_ledger(run_id, ledger)
            for job, bound in settled:
                self._tell_person_at_bound(run_id, job, bound)
            return tuple(
                job.detached() for job in recovered
            )
        except Exception as error:
            self._log_error(run_id, "recover", error)
            raise

    def required_jobs_open(self, run_id, *, phase=""):
        """Count every required open job, including agent-created children unknown to core."""
        return self._required_jobs_open(self.ledger(run_id), phase)
