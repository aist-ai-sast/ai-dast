"""The per-run check budget and the durable backlog that carries its overflow to the next run.

The budget caps the checks one run populates in total — floor, exploration, change-driven work and
discovery leads counted together — so the limit outranks the floor: a run whose floor alone exceeds
the limit completes that floor across several runs, oldest floor work first. Overflow a stateless
rotation cannot carry — the checks agents proposed, which nothing re-materialises — is kept in the
`check_backlog` table and joins the waiting questions of the next run with the same authority.

This module is the sole writer of `check_backlog` (`store.history_store.TABLE_OWNERS`). Every value
it stores is supplied already redacted by the caller, because the leads it holds are agent-authored
text that reaches the durable backup like any other stored finding text.
"""

import hashlib
import json
from dataclasses import dataclass, fields
from datetime import datetime
from enum import StrEnum

from dastlib import kernel, org_config, run_folder
from dastlib.domain import plan_models as plan_models_mod
from dastlib.domain.check_result_models import VERDICT_STATUSES
from dastlib.domain.queue_control_models import HandoffState, QueueHandoff
from dastlib.domain.queue_review_models import QuestionHistory
from dastlib.domain.workflow_models import (
    LIFECYCLE_FIELDS,
    AgentContractName,
    JobOrigin,
    JobStatus,
    RequiredOutput,
    ScopePublication,
    WorkflowJob,
    is_agent_proposed_check,
)
from dastlib.run import plan_persistence as plan_persistence_mod


class LeadOrigin(StrEnum):
    """Why one run left work to a later compatible run, stored as the row's `origin`."""

    OPERATOR_DELAY = "operator-delay"
    #: A proposed check the run had no room for: a later run reviews it among its own questions.
    QUESTION = "question"


#: The plan sections whose rows count against the per-run budget: the floor and the discretionary work
#: (exploration, change-driven), but NOT regression, which paces itself through its own cooldown. Named
#: once here so the two gates that enforce the budget — plan-build's trim and the admission of proposed checks — count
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
    """The single count of the room left for checks beyond the plan."""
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
        plan = plan_persistence_mod.load_plan(runs_dir, run_id)
    populated = sum(row.status in (plan_models_mod.PlanRowStatus.PENDING, plan_models_mod.PlanRowStatus.DONE)
                    for section in BUDGET_SECTIONS for row in plan.section_rows(section))
    populated += sum(is_agent_proposed_check(job) for job in ledger.jobs)
    return max(budget - populated, 0)


@dataclass(frozen=True)
class BacklogRow:
    """One lead an earlier engine carried without its work order. This engine only
    reads the shape: `_leads_without_work_order` makes each an offer like any other."""

    target: str
    check_id: str
    item: str = ""
    skill: str = ""
    scope: str = ""
    rationale: str = ""
    origin: str = ""
    source_run: str = ""
    created_at: str = ""
    #: The declared source repository a lead that reads source is about.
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
    """Reconcile this target's leads without a work order against settled verdicts, then return those still
    owed and taken up by no run, oldest first.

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
            "FROM check_backlog WHERE target=? AND work_order_json='' AND accepted_job='' "
            "ORDER BY created_at, check_id",
            (target,),
        ).fetchall()
    finally:
        conn.close()
    return [BacklogRow(**dict(zip(_BACKLOG_ROW_COLUMNS, row, strict=True))) for row in rows]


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


def _carriable(store, run_id):
    """`(job, reason, origin, question)` for everything this run leaves to a later one.

    What an operator delayed is offered at once. A waiting question is offered when the run closes, because
    until then this run may still place it. A run that closes without a plan never learnt which proposed checks
    it could perform, so it leaves all of them.
    """
    ledger = store.ledger(run_id)
    for job in ledger.jobs:
        if job.status == JobStatus.DELAYED:
            yield job, job.disposition_reason, LeadOrigin.OPERATOR_DELAY, None
    if store.strict_state(run_id).phase != plan_models_mod.PHASES[-1]:
        return
    planned = plan_persistence_mod.load_built_plan(store.runs_dir, run_id) is not None
    unplanned = (row for row in ledger.rejected_proposals
                 if not row.resolved_at and is_agent_proposed_check(row.proposal))
    for row in ledger.waiting_questions if planned else unplanned:
        reason = row.review.reason if row.review is not None else row.reason
        yield row.proposal, reason, LeadOrigin.QUESTION, _left_to_the_next_run(row)


def _left_to_the_next_run(row):
    """A waiting question's history as the next run receives it."""
    # The verdicts a review names are this run's own and mean nothing to another run.
    review = row.review.model_copy(update={"refs": []}) if row.review is not None else None
    return QuestionHistory(review=review, recorded_at=row.recorded_at, carried=row.carried + 1)


def offer_carried(history_db, store, run_id):
    """Rebuild durable backlog offers from the run's own ledger; repeated recovery cannot duplicate them."""
    identity = _compatibility(store.runs_dir, run_id, history_db)
    if identity is None:
        return
    target, compatibility = identity
    for job, reason, origin, question in _carriable(store, run_id):
        payload = job.model_dump(mode="json", exclude=set(LIFECYCLE_FIELDS))
        key = handoff_id(run_id, job.job_id)
        conn = history_db.connect()
        try:
            conn.execute(
                "INSERT INTO check_backlog(target, check_id, item, skill, scope, rationale, origin, "
                "source_run, created_at, work_order_json, compatibility_json, question_json) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(target, check_id) DO NOTHING",
                (target, key, job.objective, job.skill, json.dumps(job.scope), reason,
                 origin, run_id, store.now() if question is not None else job.updated_at,
                 json.dumps(payload), compatibility,
                 question.model_dump_json() if question is not None else ""),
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
    #: None for work an operator delayed.
    question: QuestionHistory | None


def accept_carried(history_db, store, run_id):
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
        for offer in _leads_without_work_order(history_db, store, run_id, target):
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
        "SELECT check_id, source_run, work_order_json, accepted_job, created_at, question_json "
        "FROM check_backlog "
        "WHERE target=? AND compatibility_json=? AND source_run!=? AND work_order_json!='' "
        "AND (reserved_run='' OR reserved_run=?) ORDER BY created_at, check_id",
        (target, compatibility, run_id, run_id),
    ).fetchall()
    return [
        _Offer(key, source_run, WorkflowJob.model_validate_json(raw), accepted_job or "", offered_at,
               QuestionHistory.model_validate_json(question) if question else None)
        for key, source_run, raw, accepted_job, offered_at, question in rows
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
    return _can_place(store, run_id, offer.work_order.phase)


def _can_place(store, run_id, phase):
    """Whether the run can still judge and hand out work of `phase`: it has reached it and is not closing.

    A run stopped early goes straight to its last phase, where taking work up would only keep it from others.
    """
    current, phases = store.strict_state(run_id).phase, plan_models_mod.PHASES
    if current not in phases or phase not in phases or phases.index(current) < phases.index(phase):
        return False
    return current != phases[-1] or phase == phases[-1]


def _leads_without_work_order(history_db, store, run_id, target):
    """The leads an earlier engine carried by name, as the offers this one makes.

    One the run's plan already holds, as the earlier engine planned it, is left out: its verdict settles the row.
    """
    from dastlib.workflow import engine_jobs

    if not _can_place(store, run_id, engine_jobs.AGENT_CHECK_PHASE):
        return
    planned = {row.id for row in plan_persistence_mod.load_plan(store.runs_dir, run_id).explore}
    for lead in drain(history_db, target):
        if lead.check_id in planned:
            continue
        work_order = engine_jobs.agent_check_job(
            parent_job_id="", objective=lead.rationale or lead.item, skill=lead.skill,
            scope=[lead.scope] if lead.scope else [], inputs=[lead.item], repository=lead.repository,
        )
        yield _Offer(lead.check_id, lead.source_run, work_order, "", lead.created_at,
                     QuestionHistory(recorded_at=lead.created_at, carried=1))


def _take_up(conn, store, run_id, offer, *, target):
    """Bind one offer to this run's own work, reserving it before any ledger write."""
    from dastlib.workflow.errors import JobConflict

    ledger = store.ledger(run_id)
    if _is_derived(offer.work_order):
        _take_up_derived(conn, ledger, run_id, offer, target=target)
        return

    candidate = _carried_job(offer)
    existing = next((job for job in ledger.jobs if job.job_id == offer.key), None)
    if existing is None and offer.question is not None:
        _take_up_question(conn, store, run_id, candidate, offer, target=target)
        return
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
        store.add_scope_relations_and_jobs(run_id, ScopePublication(rejected=(retained,)))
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


def _take_up_question(conn, store, run_id, candidate, offer, *, target):
    """A carried question joins this run's own waiting ones; one it cannot perform stays for a later run."""
    from dastlib.domain.workflow_models import RejectedProposal
    from dastlib.workflow.errors import JobConflict, JobInvalid

    try:
        judged = store.validate_job_addition(run_id, candidate, enforce_budget=False)
    except (JobConflict, JobInvalid) as error:
        _record_refused(conn, offer, error, target=target)
        return
    if _reserve(conn, target=target, key=offer.key, run_id=run_id):
        store.add_scope_relations_and_jobs(run_id, ScopePublication(rejected=(
            RejectedProposal.waiting_for_review(judged, offer.question),
        )))
        _mark_accepted(conn, target=target, key=offer.key, run_id=run_id, job_id=candidate.job_id)


def _validate_addition(conn, store, run_id, candidate, offer, *, target):
    """Revalidate work an operator delayed against this run. Returns the candidate and what to retain instead of
    adding it, or None when this run has no room and the offer stays for the next.
    """
    from dastlib.domain.workflow_models import RejectedProposal
    from dastlib.workflow.errors import JobBudgetExceeded, JobConflict, JobInvalid
    try:
        return store.validate_job_addition(run_id, candidate), None
    except (JobConflict, JobInvalid) as error:
        _record_refused(conn, offer, error, target=target)
        if isinstance(error, JobBudgetExceeded):
            return None
        return candidate, RejectedProposal(proposal=candidate, reason=str(error), recorded_at=store.now())


def _record_refused(conn, offer, error, *, target):
    _record_blocked(
        conn, target=target, key=offer.key,
        reason=f"current run refused deferred work ({type(error).__name__}); revalidate its skill, scope and budget",
    )


def _add_reserved_job(conn, store, run_id, candidate, offer, *, target):
    """Add the reserved work. False when admission refused it and a person must correct it here."""
    from dastlib.domain.workflow_models import RejectedProposal
    from dastlib.workflow.errors import JobConflict, JobInvalid

    try:
        store.add_job(run_id, candidate)
    except (JobConflict, JobInvalid) as error:
        store.add_scope_relations_and_jobs(run_id, ScopePublication(rejected=(RejectedProposal(
            proposal=candidate, reason=str(error), recorded_at=store.now(),
        ),)))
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
    leading, then this run's drift and rotation); everything past the room is returned as
    the deferred set for the caller to settle as `deferred-rotation`; the next run's plan derives them again.
    """
    if not budget or int(budget) <= 0:
        return list(ordered_pending), []
    room = max(int(budget) - int(already_populated), 0)
    return list(ordered_pending[:room]), list(ordered_pending[room:])
