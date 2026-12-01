"""The per-run check budget and the durable backlog that carries its overflow to the next run.

The budget caps the checks one run populates in total — floor, exploration, change-driven work and
discovery leads counted together — so the limit outranks the floor: a run whose floor alone exceeds
the limit completes that floor across several runs, oldest floor work first. Overflow a stateless
rotation cannot carry — chiefly agent-discovered leads, which nothing re-materialises — is kept in the
`check_backlog` table, keyed by target, and drained by the next run against that target before its
fresh discretionary work.

This module is the sole writer of `check_backlog` (`store.history_store.TABLE_OWNERS`). Every value
it stores is supplied already redacted by the caller, because the leads it holds are agent-authored
text that reaches the durable backup like any other stored finding text.
"""

import hashlib
import json
from dataclasses import astuple, dataclass, fields
from datetime import datetime
from enum import StrEnum

from dastlib import kernel, org_config, run_folder
from dastlib.domain import plan_models as plan_models_mod
from dastlib.domain.check_result_models import VERDICT_STATUSES
from dastlib.domain.queue_control_models import HandoffState, QueueHandoff
from dastlib.domain.workflow_models import (
    LIFECYCLE_FIELDS,
    AgentContractName,
    JobOrigin,
    JobStatus,
    RequiredOutput,
    WorkflowJob,
    is_agent_proposed_check,
)


class LeadOrigin(StrEnum):
    """Where a carried backlog lead came from, stored as the row's `origin`."""

    BACKLOG = "backlog"
    DISCOVERY = "discovery"
    #: Work an operator delayed in one run, offered whole to a later compatible run.
    OPERATOR_DELAY = "operator-delay"

#: The plan sections whose rows count against the per-run budget: the floor and the discretionary work
#: (exploration, change-driven), but NOT regression, which paces itself through its own cooldown. Named
#: once here so the two gates that enforce the budget — plan-build's trim and discovery's room — count
#: the same categories against it.
BUDGET_SECTIONS = (
    plan_models_mod.PlanSection.FLOOR, plan_models_mod.PlanSection.EXPLORE, plan_models_mod.PlanSection.CHANGE_DRIVEN,
)

#: The verdicts that mean a drained lead was actually TESTED, so its backlog row is reconciled out
#: rather than carried again: the statuses that are a verdict. A lead that came back `not-tested` was not
#: tested, so the backlog keeps it for a later run — which is the carry-forward this table exists for.
_SETTLED_VERDICTS = VERDICT_STATUSES


def resolve_budget(target_spec, parameters, *, org_default):
    """The run's ceiling on the checks it populates, or None when nothing configures one.

    Precedence, highest first — the first that is set wins:
    1. the launch parameter `max_checks_per_run`, when the request set a positive one;
    2. else the target's own `checks.max_per_run`, when its spec sets one;
    3. else the organisation default `checks.max_per_run`, read from `org.yaml`.

    The launch parameter is the flat, self-describing form the integrator sends; the spec and org
    homes are the namespaced `checks.max_per_run` — same quantity, one under a `checks:` block.

    The number lives in exactly one place — `org.yaml` — and this module keeps no copy of it. When
    nothing configures a cap anywhere the result is None: the run populates its whole worklist, exactly
    as it did before this feature, still bounded by the endpoint, exploration and regression limits.
    `org_default` is passed in rather than read here because this module has no project root; the caller
    resolves it through `org_config.check_budget_default`.
    """
    override = 0
    if isinstance(parameters, dict):
        try:
            override = int(parameters.get("max_checks_per_run") or 0)
        except (TypeError, ValueError):
            override = 0
    if override > 0:
        return override
    spec_value = int(target_spec.checks_setting("max_per_run", 0) or 0)
    if spec_value > 0:
        return spec_value
    if org_default and int(org_default) > 0:
        return int(org_default)
    return None


def remaining_capacity(runs_dir, run_id, ledger, *, project_root="", spec=None, plan=None):
    """The single population count for discovery, child proposals and deferred-work admission."""
    from dastlib.registry.targets import TargetSpec

    if spec is None:
        spec = TargetSpec.from_mapping(run_folder.armed_target_spec(runs_dir, run_id) or {})
    budget = resolve_budget(
        spec, run_folder.run_parameters(runs_dir, run_id),
        org_default=org_config.check_budget_default(org_config.load_org_config(project_root)) if project_root else None,
    )
    if not budget:
        return None
    if plan is None:
        plan = plan_models_mod.CheckPlan.model_validate(
            kernel.json_file_or_default(run_folder.check_plan_file(runs_dir, run_id), {}),
        )
    populated = sum(row.status in (plan_models_mod.PlanRowStatus.PENDING, plan_models_mod.PlanRowStatus.DONE)
                    for section in BUDGET_SECTIONS for row in plan.section_rows(section))
    populated += sum(is_agent_proposed_check(job) for job in ledger.jobs)
    return max(budget - populated, 0)


def backlog_check_id(target, *, skill, scope, item, repository=""):
    """A deterministic id for a carried lead, so the same lead spilled twice is one row and a drained
    lead's later verdict reconciles against it by id. The repository enters the id only when named, so a
    lead about one repository is a different lead from the same question about another, and a lead naming
    none is addressed by its target, skill, scope and item alone."""
    address = f"{target}|{skill}|{scope}|{item}" + (f"|{repository}" if repository else "")
    digest = hashlib.sha1(address.encode()).hexdigest()[:12]
    return f"BKL-{digest}"


@dataclass(frozen=True)
class BacklogRow:
    """One carried lead. `check_id` is its stable identity across runs — the id it takes into a plan
    and then into its verdict, which is how :func:`drain` reconciles a settled lead out."""

    target: str
    check_id: str
    item: str = ""
    skill: str = ""
    scope: str = ""
    rationale: str = ""
    origin: str = LeadOrigin.BACKLOG
    source_run: str = ""
    created_at: str = ""
    #: The declared source repository a lead that reads source is about, carried into its plan row.
    repository: str = ""


#: The backlog columns a `BacklogRow` is read from — its own field names, so a field added to the row is
#: selected by name rather than shifting every later column by position.
_BACKLOG_ROW_COLUMNS = tuple(field.name for field in fields(BacklogRow))


def _has_backlog_table(conn):
    """Whether this connection's database carries the backlog table yet.

    A store opened through the engine's own opener always does, because it applies the schema on open;
    a database that predates the table simply has no backlog, which reads the same as an empty one. So
    absence is answered here rather than raised, exactly as a missing database file is by `exists()`.
    """
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='check_backlog'"
    ).fetchone() is not None


def drain(history_db, target):
    """Reconcile this target's backlog against settled verdicts, then return the leads still owed,
    oldest first — the set the plan folds into its discretionary work.

    A backlog row is removed only when a check with its exact id reached a real verdict for this
    target: a lead that was merely deferred again keeps its row, because deferral does not test it.
    """
    if not history_db.exists():
        return []
    conn = history_db.connect()
    try:
        if not _has_backlog_table(conn):
            return []
        placeholders = ",".join("?" for _ in _SETTLED_VERDICTS)
        conn.execute(
            "DELETE FROM check_backlog WHERE target=? AND work_order_json='' AND check_id IN "  # noqa: S608 - placeholders only
            "(SELECT check_id FROM check_results WHERE target=? AND check_id!='' "
            f"AND status IN ({placeholders}))",
            (target, target, *_SETTLED_VERDICTS),
        )
        conn.commit()
        rows = conn.execute(
            f"SELECT {', '.join(_BACKLOG_ROW_COLUMNS)} "  # noqa: S608 - column names are this module's constant
            "FROM check_backlog WHERE target=? AND work_order_json='' ORDER BY created_at, check_id",
            (target,),
        ).fetchall()
    finally:
        conn.close()
    return [BacklogRow(**dict(zip(_BACKLOG_ROW_COLUMNS, row, strict=True))) for row in rows]


def append(history_db, rows):
    """Persist carried leads. The earliest sighting of each (target, check_id) is kept, so the
    oldest-first drain order is stable and a lead re-identified on a later run does not jump the queue.
    Returns how many distinct leads were offered (already-present ones are left untouched)."""
    rows = [row for row in rows if row.check_id and row.target]
    if not rows:
        return 0
    conn = history_db.connect()
    try:
        conn.executemany(
            f"INSERT INTO check_backlog({', '.join(_BACKLOG_ROW_COLUMNS)}) "  # noqa: S608 - this module's columns
            f"VALUES ({', '.join('?' for _ in _BACKLOG_ROW_COLUMNS)}) "
            "ON CONFLICT(target, check_id) DO NOTHING",
            [astuple(row) for row in rows],
        )
        conn.commit()
    finally:
        conn.close()
    return len(rows)


def handoff_id(run_id, job_id):
    return "deferred-" + hashlib.sha256(json.dumps([run_id, job_id]).encode()).hexdigest()[:24]


def _compatibility(runs_dir, run_id, history_db):
    """Exact frozen authority, never a target-name-only permission to reuse old credentials.

    Authority only: owner, target, scenario, stand, tier and environment rules. What a run has so far
    admitted into its engagement is not authority — it grows while the run works, so including it
    would make a later run incompatible for having found one more asset. The receiving run still
    refuses work it cannot reach, because admission re-checks each carried job's scope.
    """
    from dastlib.scenarios import registry

    spec = run_folder.armed_target_spec(runs_dir, run_id) or {}
    resolved = kernel.json_file_or_default(run_folder.resolved_target_file(runs_dir, run_id), {})
    integration = kernel.json_file_or_default(run_folder.integration_context_file(runs_dir, run_id), {})
    target = str(resolved.get("target_name") or spec.get("name") or "")
    if not target or not resolved.get("env_rules") or not spec:
        return None
    owner = "local-operator"
    if integration:
        connection = history_db.connect()
        try:
            record = connection.execute(
                "SELECT integrator_id, integrator_public_id FROM integration_runs WHERE run_id=?", (run_id,),
            ).fetchone()
        finally:
            connection.close()
        if record is None or not (record[0] or record[1]):
            return None  # ownership cannot be inferred from an editable display name
        owner = {"integrator_id": record[0], "integrator_public_id": record[1]}
    identity = {
        "target": target,
        "owner": owner,
        "scenario": registry.scenario_type_for(spec),
        "stand": resolved.get("stand", ""),
        "tier": resolved.get("tier", ""),
        "env_rules": resolved["env_rules"],
        "target_host": resolved.get("target_host", ""),
    }
    return target, json.dumps(identity, sort_keys=True, separators=(",", ":"))


def offer_delayed(history_db, store, run_id):
    """Rebuild durable backlog offers from source tombstones; repeated recovery cannot duplicate them."""
    identity = _compatibility(store.runs_dir, run_id, history_db)
    if identity is None:
        return
    target, compatibility = identity
    ledger = store.ledger(run_id)
    for job in ledger.jobs:
        if job.status != JobStatus.DELAYED:
            continue
        payload = job.model_dump(mode="json", exclude=set(LIFECYCLE_FIELDS))
        key = handoff_id(run_id, job.job_id)
        conn = history_db.connect()
        try:
            conn.execute(
                "INSERT INTO check_backlog(target, check_id, item, skill, scope, rationale, origin, "
                "source_run, created_at, work_order_json, compatibility_json) VALUES (?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(target, check_id) DO NOTHING",
                (target, key, job.objective, job.skill, json.dumps(job.scope), job.disposition_reason,
                 LeadOrigin.OPERATOR_DELAY, run_id, job.updated_at, json.dumps(payload), compatibility),
            )
            conn.commit()
        finally:
            conn.close()


@dataclass(frozen=True)
class _Offer:
    """One run's deferred work, as the backlog holds it for a later compatible run."""

    key: str
    source_run: str
    work_order: WorkflowJob
    accepted_job: str
    offered_at: str


def accept_delayed(history_db, store, run_id):
    """Take up every offer this run may take, reserving each before the ledger is touched.

    The reservation commits first, so a crash leaves the offer addressed to this same run, which
    retries the deterministic job id; no other run can take it meanwhile. Nothing is launched here.
    """
    identity = _compatibility(store.runs_dir, run_id, history_db)
    if identity is None:
        return
    target, compatibility = identity
    conn = history_db.connect()
    try:
        started = _receiving_run_started_at(store, run_id, conn)
        if started is None:
            return
        for offer in _offers_for(conn, target=target, compatibility=compatibility, run_id=run_id):
            if _offer_is_ready(offer, started=started, store=store, run_id=run_id):
                _take_up(conn, store, run_id, offer, target=target)
    finally:
        conn.close()


def _receiving_run_started_at(store, run_id, conn):
    """When this run began, as an aware timestamp, or ``None`` when that cannot be established.

    An offer is taken up only by a run that began after it was made, so a run whose start is
    unknown or has no timezone takes up nothing rather than guessing the order.
    """
    launch = kernel.json_file_or_default(run_folder.workflow_launch_file(store.runs_dir, run_id), {})
    started_at = launch.get("phase_0_prepared_at")
    if not started_at:
        row = conn.execute("SELECT created_at FROM integration_runs WHERE run_id=?", (run_id,)).fetchone()
        started_at = row[0] if row else ""
    try:
        started = datetime.fromisoformat(str(started_at))
    except ValueError:
        return None
    return started if started.tzinfo is not None else None


def _offers_for(conn, *, target, compatibility, run_id):
    """Every unclaimed offer this run's exact authority matches, oldest first."""
    rows = conn.execute(
        "SELECT check_id, source_run, work_order_json, accepted_job, created_at FROM check_backlog "
        "WHERE target=? AND compatibility_json=? AND source_run!=? AND work_order_json!='' "
        "AND (reserved_run='' OR reserved_run=?) ORDER BY created_at, check_id",
        (target, compatibility, run_id, run_id),
    ).fetchall()
    return [
        _Offer(key, source_run, WorkflowJob.model_validate_json(raw), accepted_job or "", offered_at)
        for key, source_run, raw, accepted_job, offered_at in rows
    ]


def _offer_is_ready(offer, *, started, store, run_id):
    """Whether this run may take the offer up now: it is unclaimed, older than this run, and due."""
    if offer.accepted_job:
        return False
    try:
        offered = datetime.fromisoformat(str(offer.offered_at))
    except ValueError:
        return False
    if offered.tzinfo is None or started <= offered:
        return False
    phase = store.strict_state(run_id).phase
    if phase not in plan_models_mod.PHASES or offer.work_order.phase not in plan_models_mod.PHASES:
        return False
    # Work owed by a phase this run has already left would never be handed out.
    return plan_models_mod.PHASES.index(phase) >= plan_models_mod.PHASES.index(offer.work_order.phase)


def _take_up(conn, store, run_id, offer, *, target):
    """Bind one offer to this run's own work, reserving it before any ledger write."""
    from dastlib.workflow.errors import JobConflict

    ledger = store.ledger(run_id)
    if _is_derived(offer.work_order):
        _take_up_derived(conn, ledger, run_id, offer, target=target)
        return

    candidate = _carried_job(offer)
    existing = next((job for job in ledger.jobs if job.job_id == offer.key), None)
    if existing is not None:
        if (existing.deferred_from_run, existing.deferred_from_job) != (offer.source_run, offer.work_order.job_id):
            raise JobConflict("handoff identity belongs to different source work")
        candidate = existing

    retained = None
    if existing is None:
        admitted = _validate_addition(conn, store, run_id, candidate, offer, target=target)
        if admitted is None:
            return
        candidate, retained = admitted

    if not _reserve(conn, target=target, key=offer.key, run_id=run_id):
        return
    if retained is not None:
        store.add_scope_relations_and_jobs(run_id, [], [], rejected=[retained])
        return
    if existing is None and not _add_reserved_job(conn, store, run_id, candidate, offer, target=target):
        return
    _mark_accepted(conn, target=target, key=offer.key, run_id=run_id, job_id=candidate.job_id)


def _take_up_derived(conn, ledger, run_id, offer, *, target):
    """Derived work joins the obligation this run raised from its own verdict, rather than importing
    the source run's evidence as a fresh observation. Until that obligation exists, or if several
    match, the offer simply waits.
    """
    obligation = _matching_obligation(ledger, offer.work_order)
    if obligation is None:
        return
    if _reserve(conn, target=target, key=offer.key, run_id=run_id):
        _mark_accepted(conn, target=target, key=offer.key, run_id=run_id, job_id=obligation.job_id)


def _validate_addition(conn, store, run_id, candidate, offer, *, target):
    """Revalidate carried work against this run. Returns the candidate and what to retain instead of
    adding it, or None when there is no room this run and the offer stays for the next one.
    """
    from dastlib.domain.workflow_models import RejectedProposal
    from dastlib.workflow.errors import JobBudgetExceeded, JobConflict, JobInvalid

    try:
        return store.validate_job_addition(run_id, candidate), None
    except (JobConflict, JobInvalid) as error:
        _record_blocked(
            conn, target=target, key=offer.key,
            reason=f"current run refused deferred work ({type(error).__name__}); "
                   "revalidate its skill, scope and budget",
        )
        if isinstance(error, JobBudgetExceeded):
            return None
        return candidate, RejectedProposal(proposal=candidate, reason=str(error), recorded_at=store.now())


def _add_reserved_job(conn, store, run_id, candidate, offer, *, target):
    """Add the reserved work. False when admission refused it and a person must correct it here."""
    from dastlib.domain.workflow_models import RejectedProposal
    from dastlib.workflow.errors import JobConflict, JobInvalid

    try:
        store.add_job(run_id, candidate)
    except (JobConflict, JobInvalid) as error:
        store.add_scope_relations_and_jobs(run_id, [], [], rejected=[RejectedProposal(
            proposal=candidate, reason=str(error), recorded_at=store.now(),
        )])
        _record_blocked(conn, target=target, key=offer.key,
                        reason="reserved work awaits admission correction in its receiving run")
        return False
    return True


def _is_derived(work_order):
    """Whether this work is owed by something the receiving run must raise for itself."""
    return bool(work_order.source_verdict_id or work_order.plan_rows)


def _matching_obligation(ledger, work_order):
    """The receiving run's own job for this derived work, or ``None`` unless exactly one matches."""
    matches = [
        job for job in ledger.jobs
        if not job.disposition and (
            (job.source_verdict_id == work_order.source_verdict_id and job.queue_name == work_order.queue_name)
            if work_order.source_verdict_id else
            (set(job.plan_rows) == set(work_order.plan_rows) and job.agent_contract == work_order.agent_contract)
        )
    ]
    return matches[0] if len(matches) == 1 else None


def _carried_job(offer):
    """The source run's work as this run's own: its authority, its plan, its identity.

    Everything the source run's authority granted is dropped and re-resolved by the receiving run,
    so a handoff never carries permission across a boundary.
    """
    return offer.work_order.model_copy(update={
        "job_id": offer.key,
        "origin": JobOrigin.AGENT,
        "parent_job_id": "",
        "plan_rows": [],
        "plan_section": "",
        "work_unit": "",
        "inputs": list(offer.work_order.inputs),
        "engagement_boundary": "",
        "env_rules": "",
        "launch_mode": "",
        "deferred_from_run": offer.source_run,
        "deferred_from_job": offer.work_order.job_id,
        "required_outputs": (
            [RequiredOutput.VERDICTS_INPUTS] if offer.work_order.agent_contract == AgentContractName.CHECK
            else offer.work_order.required_outputs
        ),
    })


def _reserve(conn, *, target, key, run_id):
    """Claim the offer for this run. Committed before any ledger write, so a crash cannot lose it."""
    reserved = conn.execute(
        "UPDATE check_backlog SET reserved_run=? WHERE target=? AND check_id=? "
        "AND (reserved_run='' OR reserved_run=?)",
        (run_id, target, key, run_id),
    ).rowcount
    conn.commit()
    return bool(reserved)


def _record_blocked(conn, *, target, key, reason):
    """Say why the offer was not taken up, keeping it available to a later run."""
    conn.execute("UPDATE check_backlog SET blocked_reason=? WHERE target=? AND check_id=?", (reason, target, key))
    conn.commit()


def _mark_accepted(conn, *, target, key, run_id, job_id):
    conn.execute(
        "UPDATE check_backlog SET accepted_job=?, blocked_reason='' WHERE target=? AND check_id=? AND reserved_run=?",
        (job_id, target, key, run_id),
    )
    conn.commit()


def _handoff_state(reserved, accepted, reason) -> HandoffState:
    """How far this offer has got, from the columns that record each step."""
    if accepted:
        return HandoffState.ACCEPTED
    if reserved:
        return HandoffState.RESERVED
    return HandoffState.BLOCKED if reason else HandoffState.OFFERED


def handoffs_for_source(history_db, run_id):
    conn = history_db.connect()
    try:
        rows = conn.execute(
            "SELECT check_id, reserved_run, accepted_job, blocked_reason FROM check_backlog "
            "WHERE source_run=? AND work_order_json!='' ORDER BY created_at, check_id", (run_id,),
        ).fetchall()
        return [
            QueueHandoff(
                handoff_id=key, reserved_run=reserved or "", accepted_job=accepted or "",
                blocked_reason=reason or "", state=_handoff_state(reserved, accepted, reason),
            )
            for key, reserved, accepted, reason in rows
        ]
    finally:
        conn.close()


def apply_budget(*, budget, already_populated, ordered_pending):
    """Split priority-ordered pending rows into the ones this run populates and the ones it defers.

    `budget` is the ceiling on the TOTAL checks a run populates — floor and discretionary work counted
    together, so the limit outranks the floor. None (nothing configured a cap) keeps the whole
    worklist. `already_populated` is how many checks this run has already put in play (rows it resumed
    as done, leads it already handed out), so the room left is `budget - already_populated`, never
    negative. `ordered_pending` must already be in priority order (floor first, oldest floor work
    leading, then this run's drift, owed backlog and rotation); everything past the room is returned as
    the deferred set for the caller to settle as `deferred-rotation` and carry to the next run.
    """
    if not budget or int(budget) <= 0:
        return list(ordered_pending), []
    room = max(int(budget) - int(already_populated), 0)
    return list(ordered_pending[:room]), list(ordered_pending[room:])
