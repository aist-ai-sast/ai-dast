"""Atomic workflow job lifecycle transitions."""

import json
import os
import re
import uuid
from contextlib import contextmanager
from datetime import timedelta

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import (
    workflow_models as workflow_models_mod,
)
from dastlib.domain.workflow_models import (
    HELD_JOB_STATUSES,
    AgentContractName,
    JobExecutor,
    JobPurpose,
    JobStatus,
    OperatorClassification,
    OperatorImpact,
    RestartPolicy,
    WorkflowJob,
    WorkflowOperation,
)
from dastlib.run import operator_actions as operator_actions_mod
from dastlib.workflow import facts as facts_mod
from dastlib.workflow.engine_models import WaitReason
from dastlib.workflow.errors import (
    JobConflict as JobConflict,
    JobInvalid as JobInvalid,
    JobNotFound as JobNotFound,
    WorkflowRunInvalid as WorkflowRunInvalid,
    WorkflowRunNotFound as WorkflowRunNotFound,
)
from dastlib.workflow.job_validation import is_safe_job_id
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


def _is_repair(job):
    return getattr(job, "repair_scope", "") == workflow_models_mod.REPAIR_SCOPE


def _refuse_unauthorized_repair_publications(job, result):
    """A repair may publish only where the engine authorized it, and never its own commit marker."""
    if isinstance(result, dict) and "repair_commit" in result:
        raise JobInvalid("repair_commit is written only by the host publication owner")
    try:
        publications = workflow_models_mod.validate_repair_publications(result)
    except workflow_models_mod.RepairResultInvalid as error:
        raise JobInvalid(str(error)) from error
    authorized = {str(value) for value in getattr(job, "repair_destinations", ()) if value}
    submitted = {row.destination for row in publications}
    if not authorized or submitted != authorized:
        raise JobInvalid("repair publications must exactly match engine-authorized destinations")


def _refuse_unreported_repair_failure(result):
    try:
        terminal_issue = workflow_models_mod.validate_repair_terminal_issue(result)
    except workflow_models_mod.RepairResultInvalid as error:
        raise JobInvalid(str(error)) from error
    if terminal_issue is None:
        raise JobInvalid("failed repair must contain the closed repair_terminal_issue schema")


def _execution_failure_result(result, *, execution_started):
    return {
        "execution_failure": True,
        "execution_started": execution_started,
        **(result if isinstance(result, dict) else {"detail": str(result)}),
    }


#: What the claim path says when it refuses, keyed by the obstacle the queue view names. One table
#: rather than two phrasings, so what an operator reads in the queue is what the refusal said.
CLAIM_REFUSALS = {
    WaitReason.OPERATOR_HOLD: "operator hold blocks new claims",
    WaitReason.RESEARCH_ENVIRONMENT: "shared research environment is held by another job",
    WaitReason.SESSION_CAPACITY: "model session capacity is occupied",
    WaitReason.CONCURRENCY_KEY: "job concurrency key is occupied",
}


def execution_compatible(ledger, candidate):
    """Whether the run's one research reservation is free for this candidate.

    Only a session that works a target takes the reservation, and only such a session is blocked
    by one. Report, repair and the skill contracts write up material the run already holds, so
    any number of them run beside each other and beside one investigating job.
    """
    if not workflow_models_mod.holds_research_reservation(candidate):
        return True
    return not any(
        row.job_id != candidate.job_id
        and workflow_models_mod.holds_research_reservation(row)
        and (row.status in HELD_JOB_STATUSES or (row.status == JobStatus.PENDING and row.operations))
        for row in ledger.jobs
    )


def claim_obstacle(ledger, job, *, blocked, running, capacity):
    """Why this job cannot be handed out right now, or None when nothing stops it.

    One answer for the two surfaces that ask: the claim path, which refuses, and the queue view,
    which explains. They disagreed while each wrote the conditions out, and a condition the view did
    not know about showed an operator no reason at all.
    """
    if blocked:
        return WaitReason.OPERATOR_HOLD
    if not execution_compatible(ledger, job):
        return WaitReason.RESEARCH_ENVIRONMENT
    if job.executor != JobExecutor.AGENT:
        return None
    if len(running) >= capacity:
        return WaitReason.SESSION_CAPACITY
    if job.concurrency_key and any(row.concurrency_key == job.concurrency_key for row in running):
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
        """Stamp this run's tier rules, boundary and launch mode onto the job.

        A job declaring any of them differently is refused rather than overwritten: the declaration
        is what its author believed it was permitted, and silently replacing it would hand an agent
        authority it did not ask for.
        """
        for field, value in facts_mod.authority(self.runs_dir, run_id).items():
            declared = getattr(candidate, field, "")
            if declared and declared != value:
                raise JobInvalid(f"job {candidate.job_id!r} declares {field}={declared!r}; this run grants {value!r}")
            setattr(candidate, field, value)

    def _already_declared(self, ledger, candidate):
        """The job this id already names, or `None`.

        Compared as complete states, not as the keys each object happens to have set: a job read
        back from the file carries every field, so a set-key comparison would refuse the re-add of
        identical work that a retrying agent depends on.
        """
        existing = next((row for row in ledger.jobs if row.job_id == candidate.job_id), None)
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
                claimed = self._claim_in_ledger(ledger, candidates[0], worker_id, wave=wave)
                self._write_ledger(run_id, ledger)
            return claimed.detached()
        except Exception as error:
            self._log_error(run_id, "claim", error, job_id=job_id)
            raise

    def _claim_in_ledger(self, ledger, claimed, worker_id, *, wave=0):
        """Apply the one claim transition while the caller holds the ledger lock."""
        self._refuse_unclaimable(ledger, claimed)
        self._assign_wave(claimed, wave)
        claimed.status = "running"
        claimed.attempt += 1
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
            claimed = self._claim_in_ledger(ledger, candidate, worker_id, wave=wave)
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
    def _validation_outcomes(job, payload):
        rows = payload if isinstance(payload, list) else []
        by_id = {str(row.get("id") or ""): row for row in rows if isinstance(row, dict) and row.get("id")}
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
                requirement.outcome = str(outcome.get("outcome") or "")
                requirement.detail = str(outcome.get("detail") or "")

    def _append_refusal(self, run_id, job, result):
        """Keep the refusal this attempt was given, beside the result file the next attempt overwrites.

        Only attempts a repeat would reproduce reach here, so everything in the log is a constraint the
        next attempt has to satisfy. A lost session and a request the host acts on are neither.
        """
        detail = str(result.get("detail") or result.get("error") or "") if isinstance(result, dict) else ""
        if not detail.strip():
            return
        path = run_folder.workflow_refusals_file(self.runs_dir, run_id, job.job_id)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        row = {"attempt": int(job.attempt), "detail": self._short(self._redacted(detail), 500)}
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(row, sort_keys=True) + "\n")

    def refusals(self, run_id, job_id):
        """Each distinct refusal this job's attempts were given, oldest first."""
        return run_folder.read_job_refusals(self.runs_dir, run_id, job_id)

    def _write_result(self, run_id, job_id, payload):
        """Store one job's result. The payload is redacted at the write, because this file leaves the box
        with the run tree and a later scrub cannot repair what was already written."""
        if not isinstance(payload, dict):
            raise JobInvalid("a job result must be a JSON object")
        # Re-checked on the way out: the id arrives from the ledger file, which validation does not re-run.
        if not is_safe_job_id(job_id):
            raise JobInvalid(f"job id {job_id!r} is not a path-safe result name")
        path = run_folder.workflow_result_file(self.runs_dir, run_id, job_id)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        kernel_mod.atomic_jdump(path, self._redacted(payload))
        return os.path.relpath(path, run_folder.run_dir(self.runs_dir, run_id))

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
            job.result_ref = self._write_result(run_id, job_id, {"agent_publication": accepted})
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

    def defer_agent_publication(self, run_id, job_id, *, error):
        """Retry local publication without another model turn, or settle the job when retries are spent.

        Returns the job's new state. Nothing waits for a person: an unattended run has nobody to repair
        a local write for it, so a job whose retries are gone ends failed and the run reports it. The
        accepted answer stays on record either way — it is what the next run reads and what proves an
        answer existed.
        """
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            job = self._job(ledger, job_id)
            if job.status != JobStatus.PUBLICATION_PENDING or self.accepted_agent_result(run_id, job_id) is None:
                raise JobConflict("only an accepted pending publication may be retried")
            job.publication_failures += 1
            if job.publication_failures >= job.retry.max_attempts:
                job.retry = job.retry.model_copy(update={"on_restart": RestartPolicy.FAIL})
                job.status, job.not_before = JobStatus.FAILED, ""
                # One file holds a job's result, so the answer travels with the failure that settles
                # it; writing the failure alone would delete the thing this branch says it retains.
                job.error_ref = self._write_result(run_id, job_id, {
                    "agent_publication": self.accepted_agent_result(run_id, job_id),
                    "outcome": "failed",
                    "detail": f"accepted result retained; local publication failed every attempt: {error}",
                    "publication_failures": job.publication_failures,
                })
                job.claim_token = job.claimed_by = job.claimed_at = ""
                job.updated_at = self.now()
                self._record_transition(ledger, WorkflowOperation.FAILED, job, error_summary=str(error))
                self._write_ledger(run_id, ledger)
                return "failed"
            delay = job.retry.backoff_for(job.publication_failures)
            job.not_before = (_instant(self.now()) + timedelta(seconds=delay)).isoformat()
            self._record_transition(ledger, WorkflowOperation.PUBLICATION_PENDING, job, error_summary=str(error))
            self._write_ledger(run_id, ledger)
            return "publication_pending"

    @staticmethod
    def _validated_publication_intent(payload):
        intent = payload.get("publication_intent") if isinstance(payload, dict) else None
        if not isinstance(intent, dict) or set(intent) != {"publication_id"}:
            raise JobInvalid("publication_intent must contain exactly publication_id")
        publication_id = str(intent.get("publication_id") or "")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9:._-]{0,255}", publication_id):
            raise JobInvalid("publication_id is not a safe durable identity")
        return {"publication_id": publication_id}

    def record_publication_intent(self, run_id, job_id, claim_token, intent):
        """Persist the exact terminal tree identity before its non-repeatable publish starts."""
        validated = self._validated_publication_intent({"publication_intent": intent})
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            job = self._job(ledger, job_id)
            self._claimed(job, claim_token)
            if (job.origin != "engine" or job.purpose != JobPurpose.MECHANICAL
                    or job.retry.on_restart != RestartPolicy.FAIL):
                raise JobInvalid("publication intent belongs only to an engine non-repeatable stage")
            job.result_ref = self._write_result(run_id, job_id, {"publication_intent": validated})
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
            expected_ref = os.path.relpath(path, run_folder.run_dir(self.runs_dir, run_id))
            if job.result_ref != expected_ref:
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
            expected_ref = os.path.relpath(path, run_folder.run_dir(self.runs_dir, run_id))
            if job.result_ref != expected_ref:
                raise JobInvalid(f"job {job_id!r} has a non-canonical result_ref")
            payload = _json_if_present(path, {})
            if not isinstance(payload, dict):
                raise JobInvalid(f"job {job_id!r} result must be a JSON object")
            payload["repair_commit"] = self._redacted(commit)
            kernel_mod.atomic_jdump(path, payload)
            job.status = JobStatus.COMPLETED
            job.updated_at = self.now()
            self._record_transition(ledger, WorkflowOperation.COMPLETED, job)
            self._write_ledger(run_id, ledger)
            return dict(payload["repair_commit"])

    def _required_output_holds(self, run_id, job, requirement, result):
        return self._required_output_verifier.holds(run_id, job, requirement, result)

    def _required_outputs(self, run_id, job, result):
        if not isinstance(result, dict):
            raise JobInvalid("a job result must be a JSON object")
        missing = [
            requirement
            for requirement in job.required_outputs
            if not self._required_output_holds(run_id, job, requirement, result)
        ]
        if missing:
            raise JobInvalid(f"required outputs are not present: {missing}")

    def _carry_accepted_fields(self, run_id, job_id, result):
        """Keep what the host already accepted for this job when a later turn rewrites its result."""
        previous = _json_if_present(run_folder.workflow_result_file(self.runs_dir, run_id, job_id), {})
        if not isinstance(previous, dict):
            return result
        if "publication_intent" in previous:
            result = {**result, "publication_intent": self._validated_publication_intent(previous)}
        if "agent_publication" in previous:
            result = {**result, "agent_publication": self.accepted_agent_result(run_id, job_id)}
        return result

    def complete(self, run_id, job_id, claim_token, result, *, expected_revision=None):
        """Complete a claim only after every required output and validation factor is durable."""
        try:
            with self._ledger_lock(run_id):
                ledger = self._load_ledger(run_id)
                if expected_revision is not None and ledger.revision != expected_revision:
                    raise JobConflict(f"ledger revision is {ledger.revision}, expected {expected_revision}")
                job = self._job(ledger, job_id)
                self._claimed(job, claim_token)
                if job.status == JobStatus.WAITING:
                    raise JobConflict("registered operation must settle before job completion")
                if _is_repair(job):
                    _refuse_unauthorized_repair_publications(job, result)
                self._validation_outcomes(
                    job,
                    result.get("validation_requirements") if isinstance(result, dict) else None,
                )
                self._required_outputs(run_id, job, result)
                if job.result_ref:
                    result = self._carry_accepted_fields(run_id, job_id, result)
                job.result_ref = self._write_result(run_id, job_id, result)
                finished_at = self.now()
                duration_ms = _elapsed_ms(job.claimed_at, finished_at)
                job.status = "publication_pending" if _is_repair(job) else "completed"
                job.claimed_by = ""
                job.claim_token = ""
                job.claimed_at = ""
                job.error_ref = ""
                job.updated_at = finished_at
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
        result,
        *,
        expected_revision=None,
        retryable=True,
        execution_failure=False,
        execution_started=True,
        repeat_is_futile=False,
        defer_retry=True,
    ):
        """Record a terminal failed outcome; failure is visible work, never a clean result.

        `repeat_is_futile` is what the retry bound counts. The rule deciding it is stated once, by the
        policy that owns the bound (`domain.workflow_models.RetryPolicy`), and is not restated here: it
        is judged by the caller because only the settling site knows what changes before the next attempt.
        """
        try:
            with self._ledger_lock(run_id):
                ledger = self._load_ledger(run_id)
                if expected_revision is not None and ledger.revision != expected_revision:
                    raise JobConflict(f"ledger revision is {ledger.revision}, expected {expected_revision}")
                job = self._job(ledger, job_id)
                self._claimed(job, claim_token)
                if job.status == JobStatus.WAITING:
                    raise JobConflict("operation executor must confirm termination before failure releases its job")
                if not retryable or job.attempt >= job.retry.max_attempts:
                    job.retry = job.retry.model_copy(update={"on_restart": RestartPolicy.FAIL})
                if _is_repair(job) and not execution_failure:
                    _refuse_unreported_repair_failure(result)
                    # A typed engine/contract defect is outside this run's repair authority. It is
                    # terminal work, not a transient session failure to hand out forever.
                    job.retry = job.retry.model_copy(update={"on_restart": RestartPolicy.FAIL})
                if execution_failure:
                    # `execution_started` is carried, not acted on: what the lost process may have done
                    # to the stand is recorded with the job and reported, and the next attempt is handed
                    # out as it always was.
                    result = _execution_failure_result(result, execution_started=execution_started)
                job.error_ref = self._write_result(run_id, job_id, result)
                if repeat_is_futile:
                    job.futile_attempts += 1
                    self._append_refusal(run_id, job, result)
                finished_at = self.now()
                duration_ms = _elapsed_ms(job.claimed_at, finished_at)
                job.status = JobStatus.FAILED
                delay = job.retry.backoff_for(job.attempt)
                instant = _instant(finished_at)
                job.not_before = (
                    (instant + timedelta(seconds=delay)).isoformat() if instant and delay and defer_retry else ""
                )
                job.claimed_by = ""
                job.claim_token = ""
                job.claimed_at = ""
                job.updated_at = finished_at
                error_summary = ""
                if isinstance(result, dict):
                    # Redacted before it is bounded: this sentence is mirrored to the integrator's log
                    # page, and the text comes from whoever settled the job.
                    error_summary = next(
                        (
                            self._short(self._redacted(str(result.get(key))))
                            for key in ("error_summary", "error", "message", "reason")
                            if result.get(key)
                        ),
                        "",
                    )
                self._record_transition(
                    ledger,
                    WorkflowOperation.FAILED,
                    job,
                    retry_policy=job.retry.on_restart,
                    error_summary=error_summary,
                    next_action="requeue the job after the cause is resolved",
                    duration_ms=duration_ms,
                )
                self._write_ledger(run_id, ledger)
            return job.detached()
        except Exception as error:
            self._log_error(run_id, "fail", error, job_id=job_id)
            raise

    def requeue(self, run_id, job_id, *, claim_token="", expected_revision=None):
        """Return failed work, or the caller's own running claim, to pending without an attempt cap."""
        try:
            with self._ledger_lock(run_id):
                ledger = self._load_ledger(run_id)
                if expected_revision is not None and ledger.revision != expected_revision:
                    raise JobConflict(f"ledger revision is {ledger.revision}, expected {expected_revision}")
                job = self._job(ledger, job_id)
                if job.status == JobStatus.RUNNING:
                    self._claimed(job, claim_token)
                elif job.status != JobStatus.FAILED:
                    raise JobConflict(f"job {job_id!r} is neither failed nor held running work")
                job.status = JobStatus.PENDING
                job.not_before = ""
                job.claimed_by = ""
                job.claim_token = ""
                job.claimed_at = ""
                job.restart_blocked = False
                # The session went with the attempt that failed, so the next handout opens one. A result
                # defect inside a LIVE attempt is repaired in that attempt's own session and never gets
                # here; what reaches here is work whose session is gone.
                job.session_attempt = 0
                job.updated_at = self.now()
                self._record_transition(ledger, WorkflowOperation.REQUEUED, job)
                self._write_ledger(run_id, ledger)
            return job.detached()
        except Exception as error:
            self._log_error(run_id, "requeue", error, job_id=job_id)
            raise

    def abandon_exhausted_retry(self, run_id, job_id):
        """Make a failed job terminal at its retry cap and hand it to a person.

        The job keeps the `on_restart: fail` policy the dispatcher already reads as terminal, so nothing
        downstream needs a new state. The refusal log travels with it, which is the one thing a person
        needs to see why repeating the attempt would not have helped.
        """
        try:
            with self._ledger_lock(run_id):
                ledger = self._load_ledger(run_id)
                job = self._job(ledger, job_id)
                if job.status != JobStatus.FAILED:
                    raise JobConflict(f"job {job_id!r} is not failed, so its retries are not exhausted")
                job.retry = job.retry.model_copy(update={"on_restart": RestartPolicy.FAIL})
                job.updated_at = self.now()
                self._record_transition(
                    ledger,
                    WorkflowOperation.FAILED,
                    job,
                    error_summary=f"{job.futile_attempts} attempt(s) failed the same way, its whole bound",
                    next_action="settle this job by hand; the run continues without it",
                )
                self._write_ledger(run_id, ledger)
            # Everything below reports; the transition above is what stops the spend, and it is committed
            # first so no reporting fault can undo it. An unreadable refusal log therefore costs the
            # detail, not the settle — the job is already terminal by the time it is read.
            try:
                refusals = [row["detail"] for row in self.refusals(run_id, job_id)]
            except OSError as error:
                self._log_error(run_id, "abandon_exhausted_retry_refusals", error, job_id=job_id)
                refusals = []
            # What this costs the run is asked of the predicate the rest of the lifecycle asks: a job
            # that may have left state on a target owes reconciliation no later attempt will now do.
            unreconciled = workflow_models_mod.may_have_external_side_effects(
                job.agent_contract, job.env_rules, job.required_outputs
            )
            try:
                self.record_operator_issue(
                    run_id,
                    operator_actions_mod.OperatorAction(
                        classification=OperatorClassification.CONTRACT_DEFECT,
                        impact=OperatorImpact.CLEANUP if unreconciled else OperatorImpact.COVERAGE,
                        action_summary=(
                            "Reconcile this job's external state and settle it by hand"
                            if unreconciled
                            else "Settle the work that failed the same way every time"
                        ),
                        error="; ".join(refusals) or "every attempt failed the same way",
                        phase=job.phase,
                        stage=job.job_id,
                        job_id=job.job_id,
                        authority_boundary=(
                            "Re-emitting the same answer meets the same refusal, so the run stops "
                            "paying for it and reconciles nothing on its own"
                        ),
                    ),
                    phase=job.phase,
                    once=False,
                )
            except (OSError, ValueError) as error:
                self._log_error(run_id, "abandon_exhausted_retry_issue", error, job_id=job_id)
            return job.detached()
        except Exception as error:
            self._log_error(run_id, "abandon_exhausted_retry", error, job_id=job_id)
            raise

    def reopen(self, run_id, job_id, *, continues_session, expected_revision=None):
        """Return completed, now-stale work to pending without taking a live claim.

        The caller supplies the contract-owned session-continuation decision.
        """
        try:
            with self._ledger_lock(run_id):
                ledger = self._load_ledger(run_id)
                if expected_revision is not None and ledger.revision != expected_revision:
                    raise JobConflict(f"ledger revision is {ledger.revision}, expected {expected_revision}")
                job = self._job(ledger, job_id)
                if job.status != JobStatus.COMPLETED:
                    raise JobConflict(f"job {job_id!r} is not completed, so there is nothing to reopen")
                job.status = JobStatus.PENDING
                # Keep only a session the contract permits the next handout to continue.
                if not continues_session:
                    job.session_attempt = 0
                job.updated_at = self.now()
                self._record_transition(ledger, WorkflowOperation.REQUEUED, job)
                self._write_ledger(run_id, ledger)
            return job.detached()
        except Exception as error:
            self._log_error(run_id, "reopen", error, job_id=job_id)
            raise

    def recover(self, run_id, *, interrupted_before, job_id=""):
        """Apply each interrupted job's declared restart policy atomically.

        `job_id` narrows it to one job. A caller recovering its OWN interrupted work has to narrow: a
        claim held across calls is the normal state of an agent job the dispatcher handed out, so a
        whole-ledger sweep would requeue live work and invalidate the claim its holder settles with.
        """
        cutoff = _instant(interrupted_before)
        if cutoff is None:
            raise JobInvalid(f"interrupted_before is not an ISO timestamp: {interrupted_before!r}")
        recovered = []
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
                    job.status = JobStatus.PENDING if policy == RestartPolicy.REQUEUE else JobStatus.FAILED
                    job.restart_blocked = policy == RestartPolicy.FAIL
                    # This is the lost-session path by definition — the claim was found stale — so the
                    # next handout opens one rather than resuming a session nothing is holding.
                    job.session_attempt = 0
                    if job.restart_blocked:
                        # The one job kind that leaves no result of its own: nothing raised, the claim
                        # was simply found stale. Without this the run holds a failed required job whose
                        # `error_ref` is empty and whose results directory has no file, so the only
                        # signal is an absence — and the dispatcher then blocks, which reads as a slow
                        # stage rather than as a run nothing will move.
                        job.error_ref = self._write_result(
                            run_id,
                            job.job_id,
                            {
                                "execution_failure": True,
                                "error": f"the claim {job.claimed_by!r} took at {job.claimed_at} was found "
                                f"stale, and this job's restart policy is {str(policy)!r}",
                                "recovery": workflow_models_mod.retry_stage_command(run_id, job.job_id),
                            },
                        )
                    job.claimed_by = ""
                    job.claim_token = ""
                    job.claimed_at = ""
                    job.updated_at = self.now()
                    recovered.append(job)
                if recovered:
                    for job in recovered:
                        self._record_transition(
                            ledger, WorkflowOperation.RECOVERED, job, retry_policy=job.retry.on_restart)
                    self._write_ledger(run_id, ledger)
            return tuple(
                job.detached() for job in recovered
            )
        except Exception as error:
            self._log_error(run_id, "recover", error)
            raise

    def required_jobs_open(self, run_id, *, phase=""):
        """Count every required open job, including agent-created children unknown to core."""
        return self._required_jobs_open(self.ledger(run_id), phase)
