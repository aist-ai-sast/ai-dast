"""Verify that the closing agent removed what its run created.

Product-specific cleanup remains research work because its safe API, ownership proof and post-check live in
the product runbook. Python never executes agent-authored commands. It checks the general contract against
the run-owned resource ledger and real evidence sequence numbers; `host_release` then releases the host.
"""

from __future__ import annotations

from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, ValidationError

from dastlib import kernel as kernel_mod, ledger_view as ledger_view_mod, prepared_runbook, run_folder
from dastlib.domain import artifact_models as artifact_models_mod
from dastlib.domain.agent_execution_models import SkillGrowthArtifact
from dastlib.domain.artifact_models import CleanupDisposition
from dastlib.domain.domain_base import refused_fields
from dastlib.domain.execution_state import OperationState
from dastlib.domain.resource_vocabulary import ResourceKind
from dastlib.domain.run_phases import RunPhase
from dastlib.run import (
    activity_evidence as activity_evidence_mod,
    artifact_facts as artifact_facts_mod,
)
from dastlib.secret_scrub import ProjectRedactor

#: What a Phase-9 closing job must leave, as the run-relative names its job declares and
#: `closer_output_validators` judges: the cleanup record, then the lessons for the checks.
CLOSER_OUTPUTS = (
    run_folder.artifact_name(run_folder.cleanup_file),
    run_folder.artifact_name(run_folder.skill_growth_file),
)


@dataclass(frozen=True)
class PreparedAgentArtifacts:
    cleanup: artifact_models_mod.CleanupArtifact
    skill_growth: SkillGrowthArtifact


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
    #: The resources this run created that are proved to exist no longer.
    removed: frozenset[str] = frozenset()

    @property
    def owed_to_operator(self) -> tuple[CleanupOutcome, ...]:
        """The run-owned resources this cleanup holds without having removed: its `unverified` rows."""
        return tuple(row for row in self.outcomes if row.owes_operator)


@dataclass(frozen=True)
class ClosingJob:
    """The one Phase-9 job attempt whose artifacts are recorded, and the rules it closed under."""

    runs_dir: str
    project_root: str
    run_id: str
    job_id: str
    attempt: int
    #: `WorkflowJob.session_attempts`: evidence of any of them is this closing session's own.
    session_attempts: range
    env_rules: str
    redactor: ProjectRedactor

    @classmethod
    def held_by(cls, context) -> ClosingJob:
        """The job a result-application context holds."""
        return cls(
            runs_dir=context.layout.runs_dir, project_root=context.layout.project_root, run_id=context.run_id,
            job_id=context.job_id, attempt=context.job.attempt, session_attempts=context.job.session_attempts,
            env_rules=context.job.env_rules, redactor=context.redactor,
        )


@dataclass(frozen=True)
class JudgedClose:
    """What holds of a close result, each part judged on its own, and what is wrong with either."""

    cleanup: artifact_models_mod.CleanupArtifact | None
    skill_growth: SkillGrowthArtifact | None
    faults: tuple[str, ...]


def judge_close(job: ClosingJob, payload) -> JudgedClose:
    """A close result's two artifacts as they are to be stored, checked against the job that produced them.

    The typed payload becomes JSON here because redaction operates on the mapping and may change what it holds, so
    the artifacts are validated after it.
    """
    cleanup, unproved = _judged(_validated_cleanup, job, payload)
    growth, unteachable = _judged(_accepted_growth, job, payload)
    return JudgedClose(cleanup, growth, tuple(filter(None, (unproved, unteachable))))


def validate_close_result(context, payload) -> PreparedAgentArtifacts:
    """The two artifacts of an answer its own model accepted, for both routes a close result lands by."""
    judged = judge_close(ClosingJob.held_by(context), payload)
    if judged.faults:
        raise ValueError("; ".join(judged.faults))
    return PreparedAgentArtifacts(judged.cleanup, judged.skill_growth)


def _judged(judge, job, payload):
    """What `judge` makes of its part of the answer, or None with why it is refused."""
    try:
        return judge(job, payload), ""
    except ValueError as error:
        return None, str(error)


def _validated_cleanup(job, payload) -> artifact_models_mod.CleanupArtifact:
    """The redacted cleanup record of a close result, verified when it claims every resource settled."""
    report, unreadable = _parsed(
        artifact_models_mod.CleanupReport, job.redactor.payload(payload.cleanup.model_dump(mode="json", by_alias=True)))
    if report is None:
        raise ValueError(unreadable)
    artifact = _cleanup_record(report, prepared_runbook.read(job.runs_dir, job.run_id), job)
    if payload.cleanup.complete:
        verification = verify_cleanup(
            job.runs_dir, job.run_id, job.env_rules,
            job_id=job.job_id, attempt=job.attempt, raw=artifact.model_dump(mode="json"),
        )
        if not verification.ok:
            raise ValueError("cleanup postconditions failed: " + "; ".join(
                f"{row.resource}: {row.detail}" for row in verification.outcomes if not row.ok
            ))
    return artifact


def _accepted_growth(job, payload) -> SkillGrowthArtifact:
    """The lessons this run takes: none when it owes no skill growth, whatever the closer returned."""
    from dastlib.run import check_growth as check_growth_mod

    if not artifact_facts_mod.run_work(job.runs_dir, job.run_id).skill_growth:
        return SkillGrowthArtifact(run_id=job.run_id)
    growth = SkillGrowthArtifact.model_validate(
        {**job.redactor.payload(payload.skill_growth.model_dump(mode="json")), "run_id": job.run_id})
    check_growth_mod.accepted_lessons(
        growth, runs_dir=job.runs_dir, project_root=job.project_root, run_id=job.run_id)
    return growth


def store_close_result(context, prepared: PreparedAgentArtifacts) -> artifact_models_mod.CleanupArtifact:
    """Persist the artifacts `validate_close_result` returned for this job, and return the cleanup record."""
    job = ClosingJob.held_by(context)
    store_cleanup(job, prepared.cleanup)
    kernel_mod.jdump(
        run_folder.skill_growth_file(job.runs_dir, job.run_id), prepared.skill_growth.model_dump(mode="json"))
    return prepared.cleanup


def store_cleanup(job, cleanup: artifact_models_mod.CleanupArtifact) -> None:
    kernel_mod.jdump(run_folder.cleanup_file(job.runs_dir, job.run_id), cleanup.model_dump(mode="json"))


def _cleanup_record(report, runbook, job):
    """The closer's outcomes, with the rows the host itself settles.

    A resource this run did not create, and every one its rules forbid removing, has one possible
    outcome, so no agent is asked for it. A row the closer did return is kept as it wrote it: one that
    claims to have acted on such a resource is then refused by the verification rather than hidden.
    What an earlier attempt proved removed is carried over, because the closer was not asked about it.
    """
    recorded = artifact_models_mod.RecordedCleanupRow
    ids = {row.resource: row.resource_id for row in runbook.resources}
    evidence = activity_evidence_mod.citable(job.runs_dir, job.run_id)
    reported = {
        **removed_before(job.runs_dir, job.run_id, job_id=job.job_id, attempt=job.attempt),
        **{row.resource: recorded.model_validate(
            {**row.model_dump(), "attempt": _proving_attempt(job, row, evidence),
             "resource_id": ids.get(row.resource, "")},
        ) for row in report.resources},
    }
    settled_by_closer = {row.resource for row in runbook.removable(job.env_rules)}
    for name, owner in _declared_resources(runbook).items():
        if name in reported or name in settled_by_closer:
            continue
        reported[name] = recorded(
            resource=name,
            attempt=job.attempt,
            resource_id=owner.resource_id,
            outcome=CleanupDisposition.LEFT_STANDING if owner.created_this_run else CleanupDisposition.NOT_CREATED,
            detail=f"the run's {job.env_rules} rules forbid removal" if owner.created_this_run
            else "not recorded as created by this run; the closer left it unchanged",
        )
    return artifact_models_mod.CleanupArtifact(
        run_id=job.run_id, job_id=job.job_id, attempt=job.attempt, resources=list(reported.values()),
    )


def _proving_attempt(job, row, evidence) -> int:
    """The attempt of this closing session whose evidence `row` cites; the current one when it cites none of them."""
    cited = (evidence[seq] for seq in map(int, row.evidence_seqs) if seq in evidence)
    return max(
        (item.attempt for item in cited if item.job_id == job.job_id and item.attempt in job.session_attempts),
        default=job.attempt)


def _expected_resources(runbook):
    return {row.resource: row for row in runbook.created()}


def _declared_resources(runbook):
    return {row.resource: row for row in runbook.resources}


def _parsed(model, raw):
    """`raw` as the cleanup `model`, or `None` with why it is not one."""
    if not isinstance(raw, dict) or not raw:
        return None, f"Phase 9 agent did not write {CLOSER_OUTPUTS[0]}"
    try:
        return model.model_validate(raw), ""
    except ValidationError as error:
        return None, f"cleanup artifact is not a cleanup record: {refused_fields(error, 'cleanup')}"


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


def _created_resource_outcome(resource, row, evidence, *, removable, job_id, attempt, delegated):
    """Whether one run-created resource's closing record holds, given whether the closer may remove it.

    One it may remove holds as `cleaned` — removed, its ownership re-verified first — or as `unverified`:
    not removed, because no access could remove it or prove its state, or its run marker did not verify,
    so its ownership need not be re-verified. Either way the row must cite the Phase-9 attempt's own
    evidence — for `unverified`, the access tried, a refused removal included. What an earlier job recorded
    of the resource may be cited beside it and proves nothing about its removal. A removal is judged by the
    attempt that made it, which may precede this one; anything still standing is this attempt's to answer for.
    """
    if not removable:
        ok = bool(row and row.outcome == CleanupDisposition.LEFT_STANDING)
        detail = row.detail if row else "run-created resource has no non-destructive closing record"
        return CleanupOutcome(resource=resource, ok=ok, detail=detail)
    if row is None:
        return CleanupOutcome(resource=resource, ok=False, detail="run-created resource has no cleanup outcome")
    cited = {int(seq) for seq in row.evidence_seqs}
    attempt = min(row.attempt, attempt)
    failures = []
    if row.outcome == CleanupDisposition.CLEANED and not row.ownership_verified:
        failures.append("ownership was not re-verified")
    if row.outcome not in (CleanupDisposition.CLEANED, CleanupDisposition.UNVERIFIED):
        failures.append("outcome is neither cleaned nor unverified")
    if row.outcome == CleanupDisposition.UNVERIFIED and not row.detail.strip():
        # The person this resource is handed to acts on that sentence; without it they are told nothing.
        failures.append("an unverified resource does not say what blocked the closer")
    if fault := activity_evidence_mod.fault(cited, evidence):
        failures.append(fault)
    elif not any(
        evidence[seq].job_id == job_id
        and evidence[seq].attempt == delegated.get(seq, attempt)
        and evidence[seq].phase == RunPhase.TEARDOWN
        for seq in cited
    ):
        failures.append(
            "cited activity evidence is not from this Phase 9 job attempt: "
            + ", ".join(str(seq) for seq in sorted(cited))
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
    runbook = prepared_runbook.read(runs_dir, run_id)
    declared = _declared_resources(runbook)
    expected = _expected_resources(runbook)
    removable = {row.resource for row in runbook.removable(env_rules)}
    if raw is None:
        raw = kernel_mod.json_file_or_default(run_folder.cleanup_file(runs_dir, run_id), {})
    artifact, unreadable = _parsed(artifact_models_mod.CleanupArtifact, raw)
    recorded = {row.resource: row for row in artifact.resources} if artifact is not None else {}
    evidence = activity_evidence_mod.citable(runs_dir, run_id)
    ledger = ledger_view_mod.projected_ledger(runs_dir, run_id)
    delegated = {
        operation.evidence_seq: operation.attempt
        for job in ledger.jobs if job.job_id == job_id
        for operation in job.operations
        if operation.state == OperationState.COMPLETED and operation.evidence_seq
        and operation.attempt <= attempt
    }
    outcomes = _artifact_outcomes(artifact, unreadable, run_id=run_id, job_id=job_id, attempt=attempt)

    for resource in sorted(set(recorded) - set(declared)):
        outcomes.append(
            CleanupOutcome(resource=resource, ok=False, detail="cleanup reported a resource the run never declared")
        )

    for resource, owner in declared.items():
        # The host records these rows itself, so an absent one says nothing about what the closer did.
        if owner.created_this_run or (row := recorded.get(resource)) is None:
            continue
        ok = row.outcome == CleanupDisposition.NOT_CREATED
        outcomes.append(CleanupOutcome(resource=resource, ok=ok, detail=row.detail))

    for resource in expected:
        row = recorded.get(resource)
        outcomes.append(
            _created_resource_outcome(
                resource,
                row,
                evidence,
                removable=resource in removable,
                job_id=job_id,
                attempt=attempt,
                delegated=delegated,
            )
        )

    cleanup_ok = artifact is not None and artifact.complete and all(row.ok for row in outcomes)
    removed = {row.resource for row in outcomes if row.resource in removable and row.ok and not row.owes_operator}
    left_standing = [resource for resource in expected if resource not in removed]
    return CleanupVerification(
        cleanup_ok, tuple(outcomes), tuple(left_standing), removed=frozenset(removed),
    )


def _proved_removals(runs_dir, run_id, *, job_id) -> dict[str, artifact_models_mod.RecordedCleanupRow]:
    """The stored record's rows that prove a resource removed, whatever became of the run's other resources.

    Each is proved for the closing attempt that made it: a later attempt that ended without an answer does
    not bring a resource back. It speaks only for the id it was settled for, not for another under the same key.
    """
    raw = kernel_mod.json_file_or_default(run_folder.cleanup_file(runs_dir, run_id), {})
    artifact, _ = _parsed(artifact_models_mod.CleanupArtifact, raw)
    if artifact is None:
        return {}
    verification = verify_cleanup(
        runs_dir, run_id, artifact_facts_mod.env_rules(runs_dir, run_id),
        job_id=job_id, attempt=artifact.attempt, raw=raw,
    )
    ids = {row.resource: row.resource_id for row in prepared_runbook.read(runs_dir, run_id).resources}
    return {
        row.resource: row
        for row in artifact.resources
        if row.resource in verification.removed and row.resource_id == ids[row.resource]
    }


def removed_before(runs_dir, run_id, *, job_id, attempt) -> dict[str, artifact_models_mod.RecordedCleanupRow]:
    """What earlier attempts of this closing job proved removed, so `attempt` is neither asked nor judged on it."""
    return {
        name: row for name, row in _proved_removals(runs_dir, run_id, job_id=job_id).items() if row.attempt < attempt
    }


def removed_accounts(runs_dir, run_id, *, job_id) -> tuple[str, ...]:
    """The accounts proved removed, by the name the runbook gives them.

    Only a name the target declares is a credentials-store key.
    """
    removed = _proved_removals(runs_dir, run_id, job_id=job_id)
    accounts = prepared_runbook.read(runs_dir, run_id).of_kind(ResourceKind.ACCOUNT)
    return tuple(row.resource for row in accounts if row.resource in removed)


def closer_output_validators(runs_dir, project_root):
    """The ledger's check of each artifact a Phase-9 closing job must leave, keyed by its run path.

    Both stated here, because the closer leaves both and a store composed anywhere is handed the same
    pair: cleanup is verified by this module, the lessons by `check_growth`.
    """

    def cleanup_holds(run_id, job, _path):
        return verify_cleanup(runs_dir, run_id, job.env_rules, job_id=job.job_id, attempt=job.attempt).ok

    def skill_growth_holds(run_id, _job, _path):
        from dastlib.run import check_growth as check_growth_mod

        try:
            check_growth_mod.accepted_lessons(
                check_growth_mod.GrowthStore(runs_dir, run_id).handed_in(),
                runs_dir=runs_dir, project_root=project_root, run_id=run_id)
        except (OSError, ValueError):
            return False
        return True

    return dict(zip(CLOSER_OUTPUTS, (cleanup_holds, skill_growth_holds), strict=True))
