"""Verify the closing agent's cleanup and drop the connection raised by one run.

Product-specific cleanup remains research work because its safe API, ownership proof and post-check live in
the product runbook. Python never executes agent-authored commands. It checks the general contract against
the run-owned resource ledger and real evidence sequence numbers, then independently disconnects the host.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import (
    artifact_models as artifact_models_mod,
    runbook_artifact_models as runbook_models_mod,
)
from dastlib.domain.execution_state import OperationState
from dastlib.domain.workflow_models import JobLedger
from dastlib.run import artifact_facts as artifact_facts_mod, connection as connection_mod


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


@dataclass(frozen=True)
class CleanupVerification:
    ok: bool
    outcomes: tuple[CleanupOutcome, ...]
    left_standing: tuple[str, ...]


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
        verification = _verify_cleanup(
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
    kernel_mod.jdump(
        run_folder.artifact_file(runs_dir, run_id, "skill-growth.json"),
        prepared.skill_growth,
    )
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
    if (
        cleanup.get("version") != 1
        or cleanup.get("run_id") != run_id
        or cleanup.get("job_id") != job_id
        or cleanup.get("attempt") != attempt
    ):
        raise ValueError("cleanup identity does not match this Phase 9 job attempt")
    cleanup_artifact = artifact_models_mod.CleanupArtifact.model_validate(cleanup)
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
    sequences = {}
    try:
        for row, _line in kernel_mod.jsonl_rows(run_folder.activity_log_file(runs_dir, run_id)):
            if row is not None and str(row.get("seq") or "").isdigit():
                sequences[int(row["seq"])] = row
    except OSError:
        pass
    return sequences


def _artifact_outcomes(raw, *, run_id, job_id, attempt):
    outcomes = []
    if not isinstance(raw, dict) or not raw:
        return [
            CleanupOutcome(
                resource="cleanup-artifact",
                ok=False,
                detail="Phase 9 agent did not write artifacts/cleanup.json",
            )
        ]
    checks = (
        (raw.get("version") == 1, "cleanup artifact version must be exactly 1"),
        (raw.get("run_id") == run_id, f"cleanup artifact belongs to {raw.get('run_id')!r}, not this run"),
        (raw.get("job_id") == job_id, f"cleanup artifact belongs to job {raw.get('job_id')!r}, not {job_id!r}"),
        (raw.get("attempt") == attempt, f"cleanup artifact belongs to attempt {raw.get('attempt')!r}, not {attempt}"),
        (raw.get("complete") is True, "Phase 9 agent did not mark cleanup complete"),
    )
    outcomes.extend(
        CleanupOutcome(resource="cleanup-artifact", ok=False, detail=detail) for valid, detail in checks if not valid
    )
    raw_rows = raw.get("resources")
    if not isinstance(raw_rows, list) or any(not isinstance(row, dict) for row in raw_rows):
        outcomes.append(
            CleanupOutcome(
                resource="cleanup-artifact",
                ok=False,
                detail="cleanup resources must be a list of structured rows",
            )
        )
    else:
        names = [str(row.get("resource") or "") for row in raw_rows]
        if any(not name for name in names) or len(names) != len(set(names)):
            outcomes.append(
                CleanupOutcome(
                    resource="cleanup-artifact",
                    ok=False,
                    detail="cleanup resource names must be non-empty and unique",
                )
            )
    return outcomes


def _created_resource_outcome(resource, owner, row, evidence, *, env_rules, job_id, attempt, delegated):
    if env_rules != "full":
        ok = bool(row and row.outcome == "left-standing" and row.created_this_run)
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
    if not row.ownership_verified:
        failures.append("ownership was not re-verified")
    if row.outcome != "cleaned":
        failures.append("outcome is not cleaned")
    if not cited:
        failures.append("no activity evidence is cited")
    elif not cited <= set(evidence):
        failures.append("cited activity evidence does not exist")
    else:
        foreign = [
            seq
            for seq in sorted(cited)
            if evidence[seq].get("job_id") != job_id
            or evidence[seq].get("attempt") != delegated.get(seq, attempt)
            or str(evidence[seq].get("phase") or "") != "9"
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
    )


def _verify_cleanup(runs_dir, run_id, env_rules, *, job_id, attempt, raw=None) -> CleanupVerification:
    runbook = _runbook(runs_dir, run_id)
    declared = _declared_resources(runbook)
    expected = _expected_resources(runbook)
    if raw is None:
        raw = kernel_mod.json_file_or_default(run_folder.cleanup_file(runs_dir, run_id), {})
    artifact = artifact_models_mod.CleanupArtifact.model_validate(raw if isinstance(raw, dict) else {})
    recorded = {row.resource: row for row in artifact.resources if row.resource}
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
    outcomes = _artifact_outcomes(raw, run_id=run_id, job_id=job_id, attempt=attempt)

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
        ok = bool(row and not row.created_this_run and row.outcome == "not-created")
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

    cleanup_ok = bool(raw) and raw.get("complete") is True and all(row.ok for row in outcomes)
    valid_by_resource = {row.resource: row.ok for row in outcomes if row.resource in expected}
    left_standing = (
        list(expected)
        if env_rules != "full"
        else [resource for resource in expected if not valid_by_resource.get(resource, False)]
    )
    return CleanupVerification(cleanup_ok, tuple(outcomes), tuple(left_standing))


def verify_cleanup(runs_dir, run_id, env_rules, *, job_id, attempt):
    """Return the established tuple form of Phase-9 cleanup verification."""
    verification = _verify_cleanup(
        runs_dir,
        run_id,
        env_rules,
        job_id=job_id,
        attempt=attempt,
    )
    return (
        verification.ok,
        [outcome.model_dump() for outcome in verification.outcomes],
        list(verification.left_standing),
    )


def settled(runs_dir, run_id):
    """Whether this run's teardown artifact records a completed teardown.

    One owner for the question, because the finalizer asks it to word the terminal report and the
    stage asks it to decide whether it has anything left to do; read apart, the two can answer
    differently about the same file.
    """
    payload = kernel_mod.json_file_or_default(run_folder.teardown_file(runs_dir, run_id), {})
    return isinstance(payload, dict) and payload.get("ok") is True


def close_down(runs_dir, run_id, *, job_id, attempt, event=None):
    """Validate agent cleanup, disconnect, and persist the one final teardown artifact.

    The caller names the closing job and attempt whose evidence is verified, because only the caller
    holds the ledger that says which one closed this run.
    """
    mode = artifact_facts_mod.connection_mode(runs_dir, run_id)
    env_rules = artifact_facts_mod.env_rules(runs_dir, run_id)
    cleanup_ok, cleanup, left_standing = verify_cleanup(runs_dir, run_id, env_rules, job_id=job_id, attempt=attempt)
    if cleanup_ok:
        try:
            dropped = connection_mod.drop_connection(mode)
        except connection_mod.UnknownConnectionMode as unknown:
            dropped = {"mode": mode, "ok": False, "detail": str(unknown)}
    else:
        dropped = {
            "mode": mode,
            "ok": False,
            "detail": "connection retained until Phase 9 cleanup is independently verified",
        }
    ok = bool(dropped.get("ok")) and cleanup_ok
    result = {
        "run_id": run_id,
        "env_rules": env_rules,
        "ok": ok,
        "connection": dropped,
        "cleanup_verified": cleanup_ok,
        "cleanup": cleanup,
        "left_standing": left_standing,
        "recorded_at": kernel_mod.now_iso(),
    }
    kernel_mod.jdump(run_folder.teardown_file(runs_dir, run_id), result)
    if event is not None:
        for row in cleanup:
            event(
                "stage-completed" if row["ok"] else "stage-failed",
                f"cleanup verification {row['resource']}: {row['detail']}",
            )
        event(
            "stage-completed" if dropped.get("ok") else "stage-failed",
            dropped.get("detail") or mode,
        )
    return result


def release_connection(runs_dir, run_id, *, event=None):
    """Terminal fallback: release host networking even when product cleanup remains incomplete."""
    path = run_folder.teardown_file(runs_dir, run_id)
    existing = kernel_mod.json_file_or_default(path, {})
    existing = existing if isinstance(existing, dict) else {}
    prior = existing.get("connection") if isinstance(existing.get("connection"), dict) else {}
    if prior.get("ok"):
        return prior
    mode = artifact_facts_mod.connection_mode(runs_dir, run_id)
    try:
        dropped = connection_mod.drop_connection(mode)
    except connection_mod.UnknownConnectionMode as unknown:
        dropped = {"mode": mode, "ok": False, "detail": str(unknown)}
    existing.update(
        {
            "run_id": run_id,
            "ok": bool(dropped.get("ok")) and bool(existing.get("cleanup_verified")),
            "connection": dropped,
            "recorded_at": kernel_mod.now_iso(),
        }
    )
    kernel_mod.jdump(path, existing)
    if event is not None:
        event(
            "stage-completed" if dropped.get("ok") else "stage-failed",
            "terminal connection release: " + str(dropped.get("detail") or mode),
        )
    return dropped
