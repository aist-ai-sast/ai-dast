"""Resolve the registered work identity that an agent-authored verdict must preserve."""

from __future__ import annotations

import dataclasses
import hashlib
import json
from enum import StrEnum

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import (
    check_result_models,
    plan_models as plan_models_mod,
    workflow_models as workflow_models_mod,
)
from dastlib.domain.workflow_models import VERDICT_AUTHORING_CONTRACTS, AgentContractName, JobStatus


def _recorded_results(runs_dir, run_id):
    """`check_publication.recorded_results`, imported here because that module imports this one."""
    from dastlib.findings import check_publication

    return check_publication.recorded_results(runs_dir, run_id)


class RegisteredWorkKind(StrEnum):
    """Which of the two registers a verdict's `check_id` was found in."""

    PLAN = "plan"
    WORKFLOW_JOB = "workflow_job"


class RegisteredCheckMismatch(StrEnum):
    """How a verdict differs from the work it was recorded against; `""` is no mismatch.

    Named because the refusal is the guard: `check_publication` raises on each of these by comparing
    the answer, and a misspelling at either end turns that guard into a silent pass.
    """

    PURPOSE = "purpose"
    TARGET = "target"


@dataclasses.dataclass(frozen=True)
class RegisteredCheckSource:
    """One registered unit of work a verdict names, as its readers ask about it.

    `definition` is the hash input `finding_key` encodes, so its positions are identity rather than an
    interface — which is why `skill` is a field of its own and no reader indexes into the list.
    """

    kind: RegisteredWorkKind
    origin: str
    id: str
    purpose: str
    item: str
    assets: tuple[str, ...]
    skill: str
    #: Which of the target's source repositories the work was about. Travels beside `skill` because the
    #: two are one answer to "what did this check read": on a target naming several repositories a check
    #: that reads source cannot bind one without it, and the pair is what makes work repeatable.
    repository: str
    definition: list


def registered_check_source(runs_dir, run_id, check_id, *, load_json=None):
    """Project the plan or job provenance named by one verdict ``check_id``."""
    identifier = str(check_id or "").strip()
    if not identifier:
        return None
    source_id = check_result_models.source_check_id(identifier)
    if not source_id:
        return None
    read = load_json or kernel_mod.json_file_or_default
    plan = plan_models_mod.CheckPlan.model_validate(read(run_folder.check_plan_file(runs_dir, run_id), {}))
    matches = []
    for row in plan.all_rows():
        if row.id == source_id and str(row.origin or "").strip():
            matches.append(
                RegisteredCheckSource(
                    kind=RegisteredWorkKind.PLAN,
                    origin=row.origin,
                    id=row.id,
                    purpose=workflow_models_mod.JobPurpose.CHECK,
                    item=row.item,
                    assets=(row.target,) if row.target else (),
                    skill=row.skill,
                    repository=row.repository,
                    definition=["plan", row.id, row.skill],
                )
            )
    ledger = workflow_models_mod.JobLedger.model_validate(read(run_folder.workflow_jobs_file(runs_dir, run_id), {}))
    for job in ledger.jobs:
        if job.job_id == source_id and str(job.origin or "").strip():
            matches.append(
                RegisteredCheckSource(
                    kind=RegisteredWorkKind.WORKFLOW_JOB,
                    origin=job.origin,
                    id=job.job_id,
                    purpose=job.purpose,
                    item=job.objective,
                    assets=tuple(job.scope),
                    skill=job.skill,
                    repository=job.repository,
                    # The repository is part of the question once named — the same question about another
                    # repository is other work — and absent otherwise, so work naming none keeps its key.
                    definition=[
                        "work", job.agent_contract, job.objective, job.skill, list(job.inputs),
                        *([job.repository] if job.repository else []),
                    ],
                )
            )
    unique = {(row.kind, row.origin, row.id): row for row in matches}
    if len(unique) != 1:
        return None
    return next(iter(unique.values()))


def memoizing_json_reader():
    """A `load_json` for the registered-work resolvers that parses each path once.

    One owner, because every caller that asks these resolvers about many verdicts wants it and the
    cache's lifetime is the question that matters: it lives as long as the reader, so a run's artifacts
    cannot be served stale to a later one, which a process-wide cache would do.
    """
    parsed = {}

    def read(path, default):
        if path not in parsed:
            parsed[path] = kernel_mod.json_file_or_default(path, default)
        return parsed[path]

    return read


def registered_check_sources(runs_dir, addresses):
    """The registered work each `(run_id, check_id)` names, in order; `None` where none resolves.

    The work itself rather than one field of it, so a caller can tell "that run's plan no longer
    registers this" from "the work registers no check" — two different things to tell an operator —
    and can carry the repository beside the check, which is what makes a source-reading re-test
    bindable on a target naming several.

    Batched because the caller asks about many verdicts at once and each answer reads the whole plan
    and ledger of the run that recorded it.
    """
    read = memoizing_json_reader()
    return tuple(registered_check_source(runs_dir, run_id, check_id, load_json=read)
                 for run_id, check_id in addresses)


def finding_key(source, target):
    """Exact registered question across runs, distinct from the run-local result slot.

    No semantic equivalence is inferred. Changes to the question remain new findings until an
    operator explicitly reconciles them; sharing a source account never merges two questions.
    """
    encoded = json.dumps([target, source.definition], ensure_ascii=False, separators=(",", ":"))
    return "dast-finding-" + hashlib.sha256(encoded.encode()).hexdigest()


def job_result_address(job):
    """The recorded verdict a job names as the work it was raised from.

    One owner, because a job addresses its verdict by an assigned id or by the label it was queued
    under, and a reader that spells that rule for itself is one that can disagree with the engine
    about which verdict a row is about. A job naming neither addresses nothing, which is what the
    blank `item` makes `identity_of` answer.
    """
    return check_result_models.ResultAddress(
        verdict_id=job.source_verdict_id,
        item=job.queue_item,
        target=job.scope[0] if len(job.scope) == 1 else "",
    )


def owned_result_slots(runs_dir, run_id, job, *, results=None, load_json=None):
    """The ``(check_id, asset)`` pairs this job owes a verdict for.

    One owner for "which registered result is this work's to answer", because the pairing rule —
    only a verdict-authoring contract owns one, a production validation owns its validation asset
    and every other job owns its registered work's assets — is read both to reserve a slot in an
    agent's handout and to say on the queue page what a row still owes.

    `results` and `load_json` let a caller asking about many jobs parse each of this run's
    artifacts once instead of once per job; left out, each is read here.
    """
    if job.agent_contract not in VERDICT_AUTHORING_CONTRACTS:
        return []
    pairs = []
    for check_id in expected_result_check_ids(runs_dir, run_id, job, results=results):
        source = registered_check_source(runs_dir, run_id, check_id, load_json=load_json)
        if source is None:
            continue
        assets = [job.validation_asset] if validates_production(job) else list(source.assets)
        pairs.extend((check_id, asset) for asset in assets)
    return pairs


def assigned_result_slots(runs_dir, run_id, job):
    """Reserve exact result identities and revisions in the immutable host handout."""
    results = _recorded_results(runs_dir, run_id)
    slots = []
    for check_id, asset in owned_result_slots(runs_dir, run_id, job, results=results):
        existing = [row for row in results.rows if row.check_id == check_id and row.target == asset]
        if len(existing) > 1:
            raise ValueError("registered result has ambiguous ownership")
        slots.append({
            "check_id": check_id,
            "target": asset,
            "expected_revision": existing[0].revision if existing else 0,
        })
    return slots


def registered_check_mismatch(source, *, asset, expected_assets=None):
    """Name how a verdict differs from its registered work, or return ``""``."""
    if source is None or source.purpose != workflow_models_mod.JobPurpose.CHECK:
        return RegisteredCheckMismatch.PURPOSE
    owned_assets = source.assets if expected_assets is None else expected_assets
    assets = tuple(str(value) for value in (owned_assets or ()) if str(value))
    if assets and asset not in assets:
        return RegisteredCheckMismatch.TARGET
    return ""


def validates_production(job):
    """Whether this job cross-validates an existing verdict on the production asset."""
    return job.agent_contract == AgentContractName.PRODVAL


def expected_result_check_ids(runs_dir, run_id, job, *, results=None):
    """Return the exact ``check_id`` values a job's verdict result must carry.

    `results` lets a caller asking about many jobs parse this run's verdicts once instead of once
    per job; left out, they are read here.
    """
    if validates_production(job):
        sources = results if results is not None else _recorded_results(runs_dir, run_id)
        if job.source_verdict_id:
            source = sources.select(verdict_id=job.source_verdict_id)
            return ([check_result_models.production_validation_id(source.check_id)]
                    if source is not None else [])
        return [
            check_result_models.production_validation_id(row.check_id)
            for item in job.inputs
            for row in sources.rows
            if row.item == item
            and (not job.scope or row.target == job.scope[0])
            and not check_result_models.is_production_validation(row.check_id)
        ]
    if job.origin == workflow_models_mod.JobOrigin.AGENT:
        return [job.job_id]
    return list(job.inputs)


def missing_published_results(runs_dir, run_id):
    """Completed check obligations whose owned result disappeared from the canonical registry."""
    ledger = workflow_models_mod.JobLedger.model_validate(
        kernel_mod.json_file_or_default(run_folder.workflow_jobs_file(runs_dir, run_id), {})
    )
    results = _recorded_results(runs_dir, run_id)
    missing = []
    for job in ledger.jobs:
        if job.status != JobStatus.COMPLETED or job.agent_contract not in VERDICT_AUTHORING_CONTRACTS:
            continue
        for check_id in expected_result_check_ids(runs_dir, run_id, job, results=results):
            assets = (job.validation_asset,) if validates_production(job) else job.scope
            if not any(row.check_id == check_id and (not assets or row.target in assets) for row in results.rows):
                missing.append(check_id)
    return tuple(dict.fromkeys(missing))
