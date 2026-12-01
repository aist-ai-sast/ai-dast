"""Verify the closing agent's cleanup and drop the connection raised by one run.

Product-specific cleanup remains research work because its safe API, ownership proof and post-check live in
the product runbook. Python never executes agent-authored commands. It checks the general contract against
the run-owned resource ledger and real evidence sequence numbers, then independently disconnects the host.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import (
    artifact_models as artifact_models_mod,
    runbook_artifact_models as runbook_models_mod,
)
from dastlib.domain.artifact_models import CleanupDisposition
from dastlib.domain.execution_state import OperationState
from dastlib.domain.plan_models import RunPhase
from dastlib.domain.target_context_models import EnvRules
from dastlib.domain.workflow_models import JobLedger, WorkflowOperation
from dastlib.run import (
    activity_writer as activity_writer_mod,
    artifact_facts as artifact_facts_mod,
    connection as connection_mod,
)

#: What a Phase-9 closing job must leave, as the run-relative names its job declares and
#: `closer_output_validators` judges: the cleanup record, then the skill-growth proposals.
CLOSER_OUTPUTS = (
    run_folder.artifact_name(run_folder.cleanup_file),
    run_folder.artifact_name(run_folder.skill_growth_file),
)


@dataclass(frozen=True)
class PreparedAgentArtifacts:
    cleanup: artifact_models_mod.CleanupArtifact
    cleanup_payload: dict
    skill_growth: dict


class CleanupOutcome(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    resource: str
    ok: bool
    detail: str
    #: A proven `unverified` row: the cleanup holds, and the resource is a person's to settle.
    owes_operator: bool = False
    #: The provider account the closer observed owning the resource, carried for that person.
    owner_account: str = ""


@dataclass(frozen=True)
class CleanupVerification:
    ok: bool
    outcomes: tuple[CleanupOutcome, ...]
    left_standing: tuple[str, ...]

    @property
    def owed_to_operator(self) -> tuple[CleanupOutcome, ...]:
        """The run-owned resources this cleanup holds without having removed: its `unverified` rows."""
        return tuple(row for row in self.outcomes if row.owes_operator)


def record_agent_artifacts(*, runs_dir, project_root, run_id, job_id, attempt, input_path, redactor):
    """Ingest both agent-authored Phase-9 artifacts through the canonical write-time redaction seam."""
    try:
        with open(input_path, encoding="utf-8") as handle:
            supplied = json.load(handle)
    except (OSError, ValueError) as error:
        raise ValueError(f"cannot read complete Phase 9 result: {error}") from error
    finally:
        # The caller's scratch file is never a second durable copy of unredacted agent output.
        try:
            os.unlink(input_path)
        except OSError:
            pass
    return store_agent_artifacts(
        runs_dir=runs_dir,
        project_root=project_root,
        run_id=run_id,
        job_id=job_id,
        attempt=attempt,
        supplied=supplied,
        redactor=redactor,
    )


def _close_job(context):
    """Which job's Phase-9 artifacts these are, read off the result-application context."""
    return {
        "runs_dir": context.layout.runs_dir,
        "project_root": context.layout.project_root,
        "run_id": context.run_id,
        "job_id": context.job_id,
        "attempt": context.job.attempt,
        "redactor": context.redactor,
    }


def validate_close_result(context, payload):
    """One close result's two artifacts, checked against the job that produced them, and returned.

    One projection for both routes a close result lands by — the applicator and the failed-close path —
    so each validates the artifacts the other stores.

    The typed payload becomes JSON here because redaction operates on the mapping and may change what it
    holds; `validate_agent_artifacts` therefore re-validates the artifact AFTER redacting it, and serves
    the CLI route, whose result arrives as JSON to begin with.
    """
    supplied = {
        "cleanup": payload.cleanup.model_dump(mode="json", by_alias=True),
        "skill_growth": payload.skill_growth.model_dump(mode="json"),
    }
    validate_agent_artifacts(**_close_job(context), supplied=supplied)
    if payload.cleanup.complete:
        verification = verify_cleanup(
            context.layout.runs_dir, context.run_id, context.job.env_rules,
            job_id=context.job_id, attempt=context.job.attempt, raw=supplied["cleanup"],
        )
        if not verification.ok:
            raise ValueError("cleanup postconditions failed: " + "; ".join(
                f"{row.resource}: {row.detail}" for row in verification.outcomes if not row.ok
            ))
    return supplied


def store_close_result(context, supplied):
    """Persist the artifacts `validate_close_result` returned for this job."""
    store_agent_artifacts(**_close_job(context), supplied=supplied)


def store_agent_artifacts(*, runs_dir, project_root, run_id, job_id, attempt, supplied, redactor):
    """Validate and persist a typed Phase-9 result without a CLI scratch-file round trip."""
    prepared = validate_agent_artifacts(
        runs_dir=runs_dir,
        project_root=project_root,
        run_id=run_id,
        job_id=job_id,
        attempt=attempt,
        supplied=supplied,
        redactor=redactor,
    )
    kernel_mod.jdump(run_folder.cleanup_file(runs_dir, run_id), prepared.cleanup_payload)
    kernel_mod.jdump(run_folder.skill_growth_file(runs_dir, run_id), prepared.skill_growth)
    return {"run_id": run_id, "job_id": job_id, "attempt": attempt, "recorded": True}


def validate_agent_artifacts(*, runs_dir, project_root, run_id, job_id, attempt, supplied, redactor):
    """Validate and redact both Phase-9 artifacts without publishing either one."""
    if not isinstance(supplied, dict):
        raise ValueError("Phase 9 result must be one JSON object")
    payload = redactor.payload(supplied)
    cleanup = payload.get("cleanup")
    skill_growth = payload.get("skill_growth")
    if not isinstance(cleanup, dict) or not isinstance(skill_growth, dict):
        raise ValueError("Phase 9 result needs cleanup and skill_growth objects")
    cleanup_artifact, unreadable = _parsed_artifact(cleanup)
    if cleanup_artifact is None:
        raise ValueError(unreadable)
    mismatched = _identity_failures(cleanup_artifact, run_id=run_id, job_id=job_id, attempt=attempt)
    if mismatched:
        raise ValueError("cleanup identity does not match this Phase 9 job attempt: " + "; ".join(mismatched))
    from dastlib.run import skill_updates as skill_updates_mod

    skill_updates_mod.validate_proposals(
        runs_dir=runs_dir,
        project_root=project_root,
        run_id=run_id,
        payload=skill_growth,
    )
    return PreparedAgentArtifacts(cleanup_artifact, cleanup, skill_growth)


def _runbook(runs_dir, run_id):
    payload = kernel_mod.json_file_or_default(run_folder.runbook_file(runs_dir, run_id), {})
    return runbook_models_mod.RunbookArtifact.model_validate(payload if isinstance(payload, dict) else {})


def _expected_resources(runbook):
    return {row.resource: row for row in runbook.created_resources if row.resource and row.created_this_run}


def _declared_resources(runbook):
    return {row.resource: row for row in runbook.created_resources if row.resource}


def _activity_sequences(runs_dir, run_id):
    """Each activity-log row by its sequence number, as the job attempt that produced it."""
    sequences = {}
    try:
        for row, _line in kernel_mod.jsonl_rows(run_folder.activity_log_file(runs_dir, run_id)):
            if row is not None and str(row.get("seq") or "").isdigit():
                sequences[int(row["seq"])] = activity_writer_mod.ActivityEvidence.of(row)
    except OSError:
        pass
    return sequences


def _parsed_artifact(raw):
    """The cleanup artifact `raw` holds, or `None` with why it holds none."""
    if not isinstance(raw, dict) or not raw:
        return None, f"Phase 9 agent did not write {CLOSER_OUTPUTS[0]}"
    try:
        return artifact_models_mod.CleanupArtifact.model_validate(raw), ""
    except ValidationError as error:
        reasons = "; ".join(f"{'.'.join(map(str, row['loc'])) or 'cleanup'}: {row['msg']}" for row in error.errors())
        return None, f"cleanup artifact is not a cleanup record: {reasons}"


def _identity_failures(artifact, *, run_id, job_id, attempt):
    """Each way a cleanup artifact is not the one this Phase-9 job attempt wrote."""
    checks = (
        (artifact.version == 1, "cleanup artifact version must be exactly 1"),
        (artifact.run_id == run_id, f"cleanup artifact belongs to {artifact.run_id!r}, not this run"),
        (artifact.job_id == job_id, f"cleanup artifact belongs to job {artifact.job_id!r}, not {job_id!r}"),
        (artifact.attempt == attempt, f"cleanup artifact belongs to attempt {artifact.attempt!r}, not {attempt}"),
    )
    return [detail for valid, detail in checks if not valid]


def _artifact_outcomes(artifact, unreadable, *, run_id, job_id, attempt):
    if artifact is None:
        return [CleanupOutcome(resource="cleanup-artifact", ok=False, detail=unreadable)]
    failures = _identity_failures(artifact, run_id=run_id, job_id=job_id, attempt=attempt)
    if not artifact.complete:
        failures.append("cleanup is incomplete: a resource has no outcome or its removal failed")
    return [CleanupOutcome(resource="cleanup-artifact", ok=False, detail=detail) for detail in failures]


def _created_resource_outcome(resource, owner, row, evidence, *, env_rules, job_id, attempt, delegated):
    """Whether one run-created resource's closing record holds under this run's tier rules.

    Under `full` it holds as `cleaned` — removed, its ownership re-verified first — or as `unverified`:
    not removed, because no access could remove it or prove its state, or its run marker did not verify,
    so its ownership need not be re-verified. Either way the row must name the ledger's exact id and cite
    this Phase-9 attempt's own evidence — for `unverified`, the access tried, a refused removal included.
    """
    if env_rules != EnvRules.FULL:
        ok = bool(row and row.outcome == CleanupDisposition.LEFT_STANDING and row.created_this_run)
        detail = row.detail if row else "run-created resource has no non-destructive closing record"
        return CleanupOutcome(resource=resource, ok=ok, detail=detail)
    if row is None:
        return CleanupOutcome(resource=resource, ok=False, detail="run-created resource has no cleanup outcome")
    cited = {int(seq) for seq in row.evidence_seqs}
    failures = []
    if row.resource_id != owner.resource_id:
        failures.append("resource id does not match the runbook ledger")
    if not row.created_this_run:
        failures.append("resource is not marked created by this run")
    if row.outcome == CleanupDisposition.CLEANED and not row.ownership_verified:
        failures.append("ownership was not re-verified")
    if row.outcome not in (CleanupDisposition.CLEANED, CleanupDisposition.UNVERIFIED):
        failures.append("outcome is neither cleaned nor unverified")
    if row.outcome == CleanupDisposition.UNVERIFIED and not row.detail.strip():
        # The person this resource is handed to acts on that sentence; without it they are told nothing.
        failures.append("an unverified resource does not say what blocked the closer")
    if not cited:
        failures.append("no activity evidence is cited")
    elif not cited <= set(evidence):
        failures.append("cited activity evidence does not exist")
    else:
        foreign = [
            seq
            for seq in sorted(cited)
            if evidence[seq].job_id != job_id
            or evidence[seq].attempt != delegated.get(seq, attempt)
            or evidence[seq].phase != RunPhase.TEARDOWN
        ]
        if foreign:
            failures.append(
                "cited activity evidence is not from this Phase 9 job attempt: "
                + ", ".join(str(seq) for seq in foreign)
            )
    return CleanupOutcome(
        resource=resource,
        ok=not failures,
        detail=row.detail if not failures else "invalid cleanup proof: " + "; ".join(failures),
        owes_operator=not failures and row.outcome == CleanupDisposition.UNVERIFIED,
        owner_account=row.owner_account,
    )


def verify_cleanup(runs_dir, run_id, env_rules, *, job_id, attempt, raw=None) -> CleanupVerification:
    """Verify one closing job attempt's cleanup: the stored artifact, or `raw` before it is stored."""
    runbook = _runbook(runs_dir, run_id)
    declared = _declared_resources(runbook)
    expected = _expected_resources(runbook)
    if raw is None:
        raw = kernel_mod.json_file_or_default(run_folder.cleanup_file(runs_dir, run_id), {})
    artifact, unreadable = _parsed_artifact(raw)
    recorded = {row.resource: row for row in artifact.resources} if artifact is not None else {}
    evidence = _activity_sequences(runs_dir, run_id)
    ledger = JobLedger.model_validate(kernel_mod.json_file_or_default(
        run_folder.workflow_jobs_file(runs_dir, run_id), {},
    ))
    delegated = {
        operation.evidence_seq: operation.attempt
        for job in ledger.jobs if job.job_id == job_id
        for operation in job.operations
        if operation.state == OperationState.COMPLETED and operation.evidence_seq
        and operation.attempt <= attempt
    }
    outcomes = _artifact_outcomes(artifact, unreadable, run_id=run_id, job_id=job_id, attempt=attempt)

    for resource in sorted(set(recorded) - set(declared)):
        row = recorded[resource]
        outcomes.append(
            CleanupOutcome(
                resource=resource,
                ok=False,
                detail=f"cleanup reported undeclared resource {row.resource_id or '(no id)'}",
            )
        )

    for resource, owner in declared.items():
        if owner.created_this_run:
            continue
        row = recorded.get(resource)
        ok = bool(row and not row.created_this_run and row.outcome == CleanupDisposition.NOT_CREATED)
        outcomes.append(
            CleanupOutcome(
                resource=resource,
                ok=ok,
                detail=row.detail if row else "pre-existing resource has no not-created outcome",
            )
        )

    for resource, owner in expected.items():
        row = recorded.get(resource)
        outcomes.append(
            _created_resource_outcome(
                resource,
                owner,
                row,
                evidence,
                env_rules=env_rules,
                job_id=job_id,
                attempt=attempt,
                delegated=delegated,
            )
        )

    cleanup_ok = artifact is not None and artifact.complete and all(row.ok for row in outcomes)
    removed = {row.resource for row in outcomes if row.resource in expected and row.ok and not row.owes_operator}
    left_standing = (
        list(expected)
        if env_rules != EnvRules.FULL
        else [resource for resource in expected if resource not in removed]
    )
    return CleanupVerification(cleanup_ok, tuple(outcomes), tuple(left_standing))


def closer_output_validators(runs_dir, project_root):
    """The ledger's check of each artifact a Phase-9 closing job must leave, keyed by its run path.

    Both stated here, because the closer leaves both and a store composed anywhere is handed the same
    pair: cleanup is verified by this module, skill growth by `skill_updates`.
    """

    def cleanup_holds(run_id, job, _path):
        return verify_cleanup(runs_dir, run_id, job.env_rules, job_id=job.job_id, attempt=job.attempt).ok

    def skill_growth_holds(run_id, _job, path):
        from dastlib.run import skill_updates as skill_updates_mod

        try:
            skill_updates_mod.validate_proposals(
                runs_dir=runs_dir,
                project_root=project_root,
                run_id=run_id,
                payload=kernel_mod.json_file_or_default(path, None),
            )
        except (OSError, ValueError):
            return False
        return True

    return dict(zip(CLOSER_OUTPUTS, (cleanup_holds, skill_growth_holds), strict=True))


class TeardownRecord(BaseModel):
    """The one teardown artifact a run keeps: what its cleanup verification found, and its connection."""

    model_config = ConfigDict(extra="ignore")

    run_id: str = ""
    #: Empty on a record only the terminal connection release wrote, which verified no cleanup.
    env_rules: EnvRules | Literal[""] = ""
    #: The connection dropped AND the cleanup verified: what "this run is torn down" means.
    ok: bool = False
    connection: connection_mod.ConnectionChange | None = None
    cleanup_verified: bool = False
    cleanup: list[CleanupOutcome] = []
    left_standing: list[str] = []
    recorded_at: str = ""


def _record(runs_dir, run_id):
    """The stored teardown record, or an empty one when none is readable."""
    payload = kernel_mod.json_file_or_default(run_folder.teardown_file(runs_dir, run_id), {})
    return TeardownRecord.model_validate(payload if isinstance(payload, dict) else {})


def settled(runs_dir, run_id):
    """Whether this run's teardown artifact records a completed teardown.

    One owner for the question, because the finalizer asks it to word the terminal report and the
    stage asks it to decide whether it has anything left to do; read apart, the two can answer
    differently about the same file.
    """
    return _record(runs_dir, run_id).ok


def _drop_connection(mode):
    """Release the run's connection, an unknown mode answering as a release that did not happen."""
    try:
        return connection_mod.drop_connection(mode)
    except connection_mod.UnknownConnectionMode as unknown:
        return connection_mod.unchanged(mode, str(unknown))


def _announce(event, ok, message):
    event(WorkflowOperation.STAGE_COMPLETED if ok else WorkflowOperation.STAGE_FAILED, message)


def close_down(runs_dir, run_id, *, job_id, attempt, event=None, owe=None):
    """Validate agent cleanup, disconnect, and persist the one final teardown artifact.

    The caller names the closing job and attempt whose evidence is verified, because only the caller
    holds the ledger that says which one closed this run. `owe` is handed each run-owned resource the
    cleanup holds without having removed, which is what a person is then asked to settle — before the
    teardown is recorded, because a recorded teardown is never revisited: an `owe` that raises leaves
    the stage to run again rather than a settled run that told nobody.
    """
    mode = artifact_facts_mod.connection_mode(runs_dir, run_id)
    env_rules = artifact_facts_mod.env_rules(runs_dir, run_id)
    verification = verify_cleanup(runs_dir, run_id, env_rules, job_id=job_id, attempt=attempt)
    cleanup_ok = verification.ok
    if owe is not None and cleanup_ok:
        for outcome in verification.owed_to_operator:
            owe(outcome)
    dropped = _drop_connection(mode) if cleanup_ok else connection_mod.unchanged(
        mode, "connection retained until Phase 9 cleanup is independently verified",
    )
    record = TeardownRecord(
        run_id=run_id,
        env_rules=env_rules,
        ok=dropped.ok and cleanup_ok,
        connection=dropped,
        cleanup_verified=cleanup_ok,
        cleanup=list(verification.outcomes),
        left_standing=list(verification.left_standing),
        recorded_at=kernel_mod.now_iso(),
    )
    kernel_mod.jdump(run_folder.teardown_file(runs_dir, run_id), record.model_dump(mode="json"))
    if event is not None:
        for outcome in verification.outcomes:
            _announce(event, outcome.ok, f"cleanup verification {outcome.resource}: {outcome.detail}")
        _announce(event, dropped.ok, dropped.detail or mode)
    return record


def release_connection(runs_dir, run_id, *, event=None):
    """Terminal fallback: release host networking even when product cleanup remains incomplete."""
    existing = _record(runs_dir, run_id)
    if existing.connection is not None and existing.connection.ok:
        return existing.connection
    mode = artifact_facts_mod.connection_mode(runs_dir, run_id)
    dropped = _drop_connection(mode)
    record = existing.model_copy(update={
        "run_id": run_id,
        "ok": dropped.ok and existing.cleanup_verified,
        "connection": dropped,
        "recorded_at": kernel_mod.now_iso(),
    })
    kernel_mod.jdump(run_folder.teardown_file(runs_dir, run_id), record.model_dump(mode="json"))
    if event is not None:
        _announce(event, dropped.ok, "terminal connection release: " + (dropped.detail or mode))
    return dropped
