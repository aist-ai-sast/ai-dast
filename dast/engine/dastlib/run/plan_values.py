"""The values a run's plan-time arguments are bound to, and what the run can never perform against them."""

from __future__ import annotations

import dataclasses
import functools

import pydantic

from dastlib import (
    kernel as kernel_mod,
    layout as layout_mod,
    observability,
    oob as oob_mod,
    org_config as org_config_mod,
    run_folder,
)
from dastlib.run import lifecycle as lifecycle_mod
from dastlib.workflow import check_namespace as check_namespace_mod, skill_arguments as skill_arguments_mod


def plan_time_values(runs_dir, run_id, layout, target_spec):
    """What the argument map can already read when the plan is built.

    Only the sources Phase 0 fixed, because those are the ones a row can be settled on. The target is
    deliberately absent: a plan row's own asset is what `target_url` reads, and it differs per row —
    this answers "will this run EVER supply the value", never "what is it for this row".
    """
    # The channel's HOST is per job — `oob.callback_for` registers one when the packet is built — so the
    # only question this stage can answer is whether the run has a channel at all. A placeholder stands
    # for "a host will exist", which is what makes `oob_host` bind here and settle when it will not.
    channel = {} if oob_mod.run_has_no_channel(runs_dir, run_id) else {"host": "per-job"}
    snapshot = kernel_mod.jload(run_folder.resolved_target_file(runs_dir, run_id), {}) or {}
    # No `operator=`: none of the four operator arguments is `decided_at_plan`, so it would never be
    # read — and `operator_infrastructure` raises on a misspelled key in `org.yaml`, which nothing here
    # catches. Passing it would end plan build for every target on a typo, which is the blast radius
    # the packet builder's own catch exists to keep down to one check.
    # `oob=` IS passed, for the opposite reason on both halves: its two arguments are decided here, and
    # the raw block is read without validation, so a typo cannot end plan build. Omitting it would make
    # every check REQUIRING a callback server settle `cannot-perform` on an organisation that runs one.
    project_root = getattr(layout, "project_root", "")
    return skill_arguments_mod.run_values(
        target="",
        callback=channel,
        oob=(org_config_mod.load_org_config(project_root) or {}).get("oob") or {},
        accounts=skill_arguments_mod.resolved_accounts(snapshot),
        auth_methods=skill_arguments_mod.resolved_auth_methods(snapshot),
        source_checkouts=_source_checkouts(run_id, layout, target_spec),
        project_root=project_root,
    )


def _source_checkouts(run_id, layout, target_spec):
    """Resolve source checkouts from the packet builder's spec; log and return ``{}`` on refusal."""
    try:
        return layout_mod.target_source_checkouts(
            layout.instance_root,
            target_spec.repos,
            target_spec.source_repository_names(),
        )
    except layout_mod.SourceLocationRefused as refused:
        observability.get_logger().bind(run_id=run_id).warning("source checkouts unresolved", reason=str(refused))
        return {}


#: `RunValues` as `plan/plan-values.json` holds it: the dataclass itself, so the file carries exactly the
#: fields the argument map reads and no second declaration of them.
_PLAN_VALUES = pydantic.TypeAdapter(skill_arguments_mod.RunValues)


class PlanValuesUnavailable(ValueError):
    """A run has no plan-time values this engine can read, so nothing can be judged against them."""


def bind_plan_values(runs_dir, run_id, layout, target_spec):
    """Bind this run's plan-time values once, persist them, and answer with what was persisted.

    Resolving them needs the host — whether each source checkout is a clone is a question about this
    host's disk — while admitting check work happens wherever a ledger is written, the gateway among
    those places. So plan-build answers it here, and the planner reads back the same file every later
    judge reads: a judge in any process answers exactly as the planner did. The check tree is not part
    of the record, since every judge reads the check catalog from its own tree.
    """
    values = dataclasses.replace(plan_time_values(runs_dir, run_id, layout, target_spec), project_root="")
    lifecycle_mod.atomic_store(
        run_folder.plan_values_file(runs_dir, run_id), _PLAN_VALUES.dump_python(values, mode="json"),
    )
    return read_plan_values(runs_dir, run_id, layout.project_root)


def read_plan_values(runs_dir, run_id, project_root):
    """The values plan-build bound this run's plan-time arguments to, read against `project_root`'s checks.

    Refuses a run whose plan has not been built, and a record it cannot read, by name: answering from
    an empty record would judge every check that reads a plan-time value unperformable.
    """
    path = run_folder.plan_values_file(runs_dir, run_id)
    try:
        with open(path, "rb") as stored:
            values = _PLAN_VALUES.validate_json(stored.read())
    except FileNotFoundError:
        raise PlanValuesUnavailable(
            f"run {run_id!r} has not bound its plan-time values, so what it can perform is not yet known; "
            f"`plan-build {run_id}` binds them and offers again every lead retained until then"
        ) from None
    except (OSError, pydantic.ValidationError) as error:
        raise PlanValuesUnavailable(f"run {run_id!r} has plan-time values that cannot be read: {error}") from error
    return dataclasses.replace(values, project_root=project_root)


def performability_judge(layout):
    """Why this run could never perform one piece of check work no plan row carries, or ``""``.

    The admission of agent-proposed check work asks it, so a proposal is held to the rule a plan row is
    settled by, against the values the planner settled rows with and with the proposal's own repository
    bound. It reads only that record and the check catalog, so every process that writes a ledger can
    ask it. Work proposed before plan-build — by recon, preparation or change analysis — finds no
    record yet, so it is retained with that reason rather than admitted unjudged, and plan-build offers
    it again once the record exists (`WorkflowStore.readmit_retained_proposals`).
    """
    check_skill_path = functools.partial(check_namespace_mod.check_skill_path, layout.project_root)

    def judge(run_id, job):
        try:
            values = read_plan_values(layout.runs_dir, run_id, layout.project_root)
        except PlanValuesUnavailable as unavailable:
            return str(unavailable)
        return unperformable_reason(job.skill, check_skill_path, values, job.repository)

    return judge


def unperformable_reason(skill, check_skill_path, plan_values, repository=""):
    """Why check work naming `skill` and reading `repository` can never be performed, or ``""``.

    The one statement of the rule: the settler and the admission of agent-proposed work both ask it,
    each with the repository its row or job names bound into the run's plan-time values.
    """
    plan_values = dataclasses.replace(plan_values, repository=repository)
    if not skill:
        # A pending row is work handed to a check runner, and a check job refuses to build unless every
        # one of its rows names a methodology — so a row naming no check is one nothing can perform.
        # Settling it here keeps it from being minted as a job that dies at packet build with no verdict
        # against it.
        return "this row names no check, so no methodology can be bound to it"
    path = check_skill_path(skill)
    if not path:
        return check_namespace_mod.no_such_check_reason(skill)
    try:
        return skill_arguments_mod.unsatisfiable_at_plan(kernel_mod.read_text(path), plan_values)
    except skill_arguments_mod.SkillArgumentError:
        # Unparseable front matter is a defect in the check file, not in the row, and the packet builder
        # refuses that job by name. Settling the row here instead would drop it from the floor the audit
        # holds the run to, turning a broken check into quiet coverage loss.
        return ""
