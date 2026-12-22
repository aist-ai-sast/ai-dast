"""Compose plan queries, planning policy and atomic plan/state publication."""

import dataclasses
import functools
import hashlib
import json
import os
import re
import sys

import pydantic

from dastlib import (
    kernel as kernel_mod,
    layout as layout_mod,
    observability,
    oob as oob_mod,
    org_config as org_config_mod,
    run_folder,
)
from dastlib.domain import (
    analysis_models as analysis_models_mod,
    artifact_models as artifact_models_mod,
    host_scope as host_scope_mod,
    plan_models as plan_models_mod,
    resolved_target_models as resolved_target_models_mod,
    target_context_models as target_context_models_mod,
)
from dastlib.domain.plan_models import PlanRowStatus, PlanSection
from dastlib.registry import spec_models as spec_models_mod, targets as targets_mod
from dastlib.registry.target_spec import ResolvedEnvironment
from dastlib.run import (
    artifact_facts as artifact_facts_mod,
    check_backlog as check_backlog_mod,
    lifecycle as lifecycle_mod,
    plan_builder as plan_builder_mod,
    plan_mutations as plan_mutations_mod,
    plan_persistence as plan_persistence_mod,
    plan_queries as plan_queries_mod,
    regression_planning as regression_planning_mod,
    resolved_target as resolved_target_mod,
    run_state_store as run_state_store_mod,
    scoped_assets as scoped_assets_mod,
)
from dastlib.scenarios import base as scenarios_base, registry as scenarios_registry
from dastlib.store import history_store as history_store_mod
from dastlib.workflow import result_identity as result_identity_mod, skill_arguments as skill_arguments_mod

#: The purpose a tracker issue must carry for this planner to re-test it, as the spec's own vocabulary
#: spells it — the artifact stores the enum's value, so the comparison is against that.
_REGRESSION_PURPOSE = spec_models_mod.TrackerQueryPurpose.REGRESSION.value

initial_check_plan = run_state_store_mod.initial_check_plan
initial_run_state = run_state_store_mod.initial_run_state
initialise_workflow_artifacts = run_state_store_mod.initialise_workflow_artifacts
initialise_run_state = run_state_store_mod.initialise_run_state
settle_completed_run = run_state_store_mod.settle_completed_run
read_terminal_outcome = run_state_store_mod.read_terminal_outcome
REGRESSION_ID_PREFIX = regression_planning_mod.REGRESSION_ID_PREFIX
REGRESSION_COOLDOWN_DAYS = regression_planning_mod.REGRESSION_COOLDOWN_DAYS
REGRESSION_MAX_ROWS_PER_RUN = regression_planning_mod.REGRESSION_MAX_ROWS_PER_RUN
regression_items = regression_planning_mod.regression_items
mark_row_done_by_check_id = plan_mutations_mod.mark_row_done_by_check_id
mark_row_done_by_check_id_unlocked = plan_mutations_mod.mark_row_done_by_check_id_unlocked
cmd_plan_mark = plan_mutations_mod.cmd_plan_mark
cmd_gate_degraded = plan_mutations_mod.cmd_gate_degraded
COUNTS_NO_SURFACE = plan_mutations_mod.COUNTS_NO_SURFACE
record_coverage = plan_mutations_mod.record_coverage
cmd_record_coverage = plan_mutations_mod.cmd_record_coverage
cmd_state_set = plan_mutations_mod.cmd_state_set
ranked_explore = plan_queries_mod.ranked_explore
plan_status_map = plan_queries_mod.plan_status_map


def cmd_plan_row(a, *, layout):
    """One plan row, for the agent executing it.

    A runner is handed its row's identity and reads the plan to confirm what it is executing; the plan holds
    every other row too, so opening it for one row loads the whole worklist. Addressed by `--id`, else by
    `--skill` and `--scope` for a row that carries no id.
    """
    plan = plan_persistence_mod.load_plan(layout.runs_dir, a.run_id)

    def wanted(row):
        # A row is addressed only by the current plan id. Historical check_id is provenance carried into a
        # regression row, not an alternate selector for current work.
        if a.id:
            return a.id == row.id
        return bool(a.skill) and row.skill == a.skill and (not a.scope or row.scope == a.scope)

    rows = [row for row in plan.section_rows(a.section) if wanted(row)]
    if not rows:
        print(f"plan-row: no {a.section} row in {a.run_id} for {a.id or a.skill!r}", file=sys.stderr)
        return 3
    if len(rows) > 1:
        print(
            f"plan-row: {len(rows)} {a.section} rows match — address one by --id: " + ", ".join(row.id for row in rows),
            file=sys.stderr,
        )
        return 3
    print(json.dumps(rows[0].model_dump(by_alias=True, exclude_unset=True), indent=2))


#: What a caller launching a wave needs of a plan row. The rest — the rationale a row carries, its source
#: run and dates — is the plan's bulk, and `plan-row` hands it over for the one row a runner executes.
_LAUNCH_FIELDS = ("id", "check_id", "skill", "scope", "status", "target")
#: How much of a row's `item` one line carries. It identifies the row for a reader; `plan-row` has it whole.
_ITEM_CHARS = 120


def cmd_plan_rows(a, *, layout):
    """The rows of one plan section, narrowed by status — the answer before launching a wave.

    The orchestrator asks "what is still pending in this section" once per wave. Answering it by loading
    `plan/check-plan.json` pulls every other row of the worklist into the asker's context alongside the ones
    it wanted.

    Refuses with 3 when the run has no built plan — absent, unreadable, or still the placeholder the run was
    created with (`CheckPlan.is_built`), as `plan-row` and `activity` do: this answer decides what a wave
    launches, so "no plan" answered as "nothing pending" would skip the section and read as worked out.
    """
    plan = plan_persistence_mod.load_built_plan(layout.runs_dir, a.run_id)
    if plan is None:
        print(f"plan-rows: no built plan at {run_folder.check_plan_file(layout.runs_dir, a.run_id)}", file=sys.stderr)
        return 3
    wanted_status = (getattr(a, "status", "") or "").strip()
    counts = {}
    shown = 0
    for row in plan.section_rows(a.section):
        status = row.status.value
        counts[status] = counts.get(status, 0) + 1
        if wanted_status and status != wanted_status:
            continue
        answer = {field: getattr(row, field, "") for field in _LAUNCH_FIELDS}
        answer["status"] = status
        answer["item"] = (row.item or "")[:_ITEM_CHARS]
        print(json.dumps(answer, sort_keys=True))
        shown += 1
    # On stderr, so the rows stay a clean JSON stream: the per-status tally is what tells a caller whether
    # the section is worked out or whether its filter simply matched nothing.
    print(f"plan-rows: {shown} shown of {sum(counts.values())} in {a.section} — {counts}", file=sys.stderr)
    return 0


def cmd_explore_plan(a, *, load_spec, history_db):
    target_spec = load_spec(a.target)
    if not target_spec:
        print(f"target '{a.target}' not found/invalid")
        sys.exit(1)
    menu = target_spec.explore_rows()
    if not menu:
        print(f"{a.target}: no explore menu.")
        return
    ranked, last_tested_by_id = ranked_explore(a.target, menu, history_db=history_db)
    print(f"explore-plan [{a.target}] — {len(menu)} menu checks, least-recently-tested first:")
    for row in ranked:
        print(f"  {(last_tested_by_id.get(row.id) or 'never'):12} {row.id} ({row.skill})")
    print(f"\nrecommended rotation slice (light run, top {a.top}): {', '.join(row.id for row in ranked[: a.top])}")
    print("(deep run: work the ENTIRE menu, not a slice.)")


def _resolved_plan_target(args, run_meta, *, load_spec):
    target_name = args.target or run_meta.get("target") or ""
    if not target_name:
        print(f"plan-build {args.run_id}: target unknown — pass --target or snapshot with --target.")
        sys.exit(2)
    target_spec = load_spec(target_name)
    if not target_spec:
        print(f"plan-build {args.run_id}: target '{target_name}' not found/invalid")
        sys.exit(2)
    return target_name, target_spec


def _resolved_target_payload_for_plan(runs_dir, run_id, target_name, run_meta, *, load_spec):
    resolved_target_file = run_folder.resolved_target_file(runs_dir, run_id)
    resolved_target_payload = kernel_mod.jload(resolved_target_file, {})
    if resolved_target_payload:
        return resolved_target_payload
    target_context = target_context_models_mod.TargetRuntimeContext.model_validate(
        kernel_mod.jload(run_folder.target_context_file(runs_dir, run_id), {})
    )
    resolved_target_payload = resolved_target_mod.resolved_target_payload(
        target_name,
        run_id,
        run_meta.get("stand", ""),
        load_spec=load_spec,
        run_type=run_meta.get("run_type", ""),
        target_scope=host_scope_mod.scope_naming(
            target_context.environment.addresses.values()) or target_context.environment.host,
    )
    kernel_mod.jdump(resolved_target_file, resolved_target_payload)
    return resolved_target_payload


@dataclasses.dataclass(frozen=True)
class _PlanInputs:
    """What every section of one plan build is built from: the target, its scenario, the tier the run tests,
    the previous plan's row statuses, and the history rotation is read from."""

    target_spec: targets_mod.TargetSpec
    scenario: scenarios_base.Scenario
    environment: ResolvedEnvironment
    previous_status_by_row: dict = dataclasses.field(default_factory=dict)
    target_name: str = ""
    default_asset: str = ""
    #: The run history rotation and regression read; `None` where the caller reads none.
    history_db: history_store_mod.HistoryDatabase | None = None

    @classmethod
    def of(cls, target_spec, environment, **facts):
        """Inputs for `target_spec`, with its scenario resolved once; raises `UnknownScenario` for a
        `scenario_type` no scenario implements."""
        scenario = scenarios_registry.scenario_for(target_spec)
        return cls(target_spec=target_spec, scenario=scenario, environment=environment, **facts)

    def status_of(self, section, row_id, default=PlanRowStatus.PENDING):
        """The status a row carried in the previous plan, or `default` for a row new to this build."""
        return self.previous_status_by_row.get((section, row_id), default)


def _floor_rows(inputs, assets=None):
    """The run's floor: the checks the spec declares for this tier, then the rows the scenario materialises
    from the run's own discovery.

    Both halves are the scenario's answer (`declared_floor`, `floor_rows`) — how a floor is built is what a
    scenario owns — and both become the one `PlanRow` shape, so the shared audit, wave and report machinery
    needs no per-scenario branch.

    Status is applied here and only here: a row's previous status comes from the previous plan, which the
    scenario has never seen.
    """
    target_spec, scenario, default_asset = inputs.target_spec, inputs.scenario, inputs.default_asset
    floor_rows = []
    planned_floor = scenario.declared_floor(target_spec, environment=inputs.environment)
    # When each row last carried a verdict, so the budget defers the most recently tested floor work and the
    # rest reaches a later run first; without it every run would defer the same rows.
    tested = (
        plan_queries_mod.last_tested(
            inputs.target_name, [planned.id for planned in planned_floor], history_db=inputs.history_db)
        if inputs.history_db is not None and inputs.target_name else {}
    )
    for planned in planned_floor:
        required_check = planned.row
        floor_rows.append(
            plan_models_mod.PlanRow(
                id=required_check.id,
                skill=required_check.skill,
                scope=required_check.scope or "",
                status=inputs.status_of(PlanSection.FLOOR, required_check.id),
                origin=plan_models_mod.PlanRowOrigin.REQUIRED,
                target=planned.address or default_asset,
                repository=required_check.repository or "",
                last_tested=tested.get(required_check.id, ""),
            )
        )
    # An asset list only means something to a scenario that materialises its floor from one, and the two gates
    # are independent: `--assets-file` is what supplies the list, and the scenario comes from the spec. Whether
    # a scenario consumes the list is the SCENARIO's answer — it raises rather than the core deciding from some
    # other declaration of its own, which would refuse a scenario that legitimately does both.
    try:
        scenario_rows = scenario.floor_rows(target_spec, assets=assets or ())
    except scenarios_base.ScenarioTakesNoAssets as refusal:
        print(f"plan-build: --assets-file was given for {target_spec.name or 'this target'}, but {refusal}")
        sys.exit(2)
    for row in scenario_rows:
        floor_rows.append(
            plan_models_mod.PlanRow(
                id=row.id,
                skill=row.skill,
                scope=row.scope,
                status=inputs.status_of(PlanSection.FLOOR, row.id),
                origin=plan_models_mod.PlanRowOrigin.SCENARIO,
                target=row.target or default_asset,
                work_unit=row.work_unit,
            )
        )
    return floor_rows


def _explore_rows(inputs, run_type, top_n):
    menu = inputs.scenario.declared_menu(inputs.target_spec, environment=inputs.environment)
    ranked, last_tested_by_id = ranked_explore(inputs.target_name, menu, history_db=inputs.history_db)
    selected = {planned.id for planned in (ranked if run_type == plan_models_mod.RunType.DEEP else ranked[:top_n])}
    exploration_rows = []
    for planned in ranked:
        default_status = PlanRowStatus.PENDING if planned.id in selected else PlanRowStatus.DEFERRED_ROTATION
        exploration_rows.append(
            plan_models_mod.PlanRow(
                id=planned.id,
                skill=planned.row.skill,
                scope=planned.row.scope,
                status=inputs.status_of(PlanSection.EXPLORE, planned.id, default_status),
                last_tested=last_tested_by_id.get(planned.id, ""),
                origin=plan_models_mod.PlanRowOrigin.EXPLORATION,
                target=planned.address or inputs.default_asset,
            )
        )
    return exploration_rows


def _regression_rows(inputs, *, work_of, performable, assets=(), workspace_dir="", today=None):
    """The prior findings this run re-tests, each placed on its asset and re-tested where that asset lives on
    this tier.

    The assets this run addresses bound which prior findings it re-tests: a scenario's selected slice
    (`assets`), else the asset ids the run's tier gives an address. The target's own pacing applies where it
    states one, the engine's default otherwise.
    """
    target_spec, environment = inputs.target_spec, inputs.environment
    retarget = _asset_address_on(environment, target_spec)
    rows = []
    for row in regression_items(
        inputs.target_name,
        history_db=inputs.history_db,
        in_scope=tuple(assets) or tuple(environment.addresses),
        assets_of=_assets_of(inputs, workspace_dir),
        work_of=work_of,
        performable=performable,
        today=today,
        cooldown_days=target_spec.regression_setting("cooldown_days", REGRESSION_COOLDOWN_DAYS),
        max_rows=target_spec.regression_setting("max_rows_per_run", REGRESSION_MAX_ROWS_PER_RUN),
    ):
        # This run's scope and its cooldown are decisions this build just made, so a status carried from the
        # previous build never overrides them — and a carried `out-of-scope` never overrides a row this
        # build put in play. What a carried status IS for: a row already worked earlier in this same run.
        settled = plan_models_mod.SETTLED_PLAN_ROW_STATUSES
        carried = inputs.status_of(PlanSection.REGRESSION, row.id, default=None)
        if row.status not in settled and carried and carried not in settled:
            row.status = carried
        # A row names the asset its finding was placed on; it is re-tested where that asset lives on this tier.
        moved = retarget(row.target) if row.status not in settled else ""
        if moved:
            row.target = moved
        if not row.target:
            row.target = inputs.default_asset
        rows.append(row)
    return rows


def _asset_address_on(environment, target_spec):
    """A regression row's placement — an asset id, or a host one of the target's assets owns — as that
    asset's address on this run's tier; `""` for a placement this tier gives no address."""
    return lambda placed: environment.address(placed) or environment.address(target_spec.asset_of(placed))


def _regression_skill_by_asset(issue):
    """Each asset a tracked issue is bound to for a re-test, with the check its query declares.

    First binding wins: a row is addressed by its asset, so one asset yields one re-test. Where two
    regression queries bind the same asset under different checks, the first match in the artifact
    decides, and the row's rationale names the check it took.
    """
    by_asset = {}
    for match in issue.get("matches") or []:
        if not isinstance(match, dict) or not match.get("asset"):
            continue
        if _REGRESSION_PURPOSE in (match.get("purposes") or []):
            by_asset.setdefault(str(match["asset"]), str(match.get("skill") or ""))
    return by_asset


def _tracker_regression_rows(runs_dir, run_id, previous_status_by_row):
    """Materialise configured Jira rows and return the snapshot's explicit source state."""
    path = run_folder.known_issues_file(runs_dir, run_id)
    if not os.path.exists(path):
        return [], artifact_models_mod.TrackerSyncStatus.MISSING.value
    payload = kernel_mod.jload(path, {})
    failed = artifact_models_mod.TrackerSyncStatus.FAILED.value
    recorded = str(payload.get("status") or "") if isinstance(payload, dict) else ""
    # A word the sync never writes is a damaged artifact, not an answer: `MISSING` and `DISABLED` are
    # the plan's own, and reading one back here would report the run's tracker as switched off while
    # slipping the refusal above, which fires only on a missing artifact.
    status = recorded if recorded in artifact_models_mod.TrackerSyncStatus.recorded_by_sync() else failed
    if status not in artifact_models_mod.TrackerSyncStatus.usable():
        return [], status
    rows = []
    for issue in payload.get("issues") or []:
        if not isinstance(issue, dict) or _REGRESSION_PURPOSE not in (issue.get("purposes") or []):
            continue
        key = str(issue.get("key") or "").strip()
        if not key:
            continue
        # One re-test per asset, carrying the check the query that bound it declares.
        skill_by_asset = _regression_skill_by_asset(issue)
        if not skill_by_asset:
            # Every regression tracker query is asset-bounded by the target model. A dynamic query can
            # still match a target-wide alias; that proves dedup relevance but not which selected host
            # can be re-tested, so no impossible target-name row is manufactured.
            continue
        for asset, skill in skill_by_asset.items():
            key_slug = re.sub(r"[^A-Za-z0-9-]+", "-", key).strip("-").upper()
            suffix = ""
            if len(skill_by_asset) > 1:
                suffix = "-" + hashlib.sha1(asset.encode()).hexdigest()[
                    : regression_planning_mod.REGRESSION_ID_DIGEST_LENGTH
                ]
            row_id = f"REG-JIRA-{key_slug}{suffix}"
            # The check is in the rationale as well as on the row: where two regression queries bound
            # this asset, the row takes one of them and the operator can see which without the artifact.
            # Only when there is one — a snapshot taken before the query declared a check names none,
            # and "re-tested by " would assert a re-tester that does not exist.
            details = [str(issue.get("status") or "open")]
            if skill:
                details.append(f"re-tested by {skill}")
            if issue.get("priority"):
                details.append(f"priority {issue['priority']}")
            if issue.get("url"):
                details.append(str(issue["url"]))
            rows.append(
                plan_models_mod.PlanRow(
                    id=row_id,
                    item=f"{key}: {issue.get('summary') or 'tracked security issue'}",
                    skill=skill,
                    scope=f"Re-test Jira issue {key} on {asset}",
                    rationale="; ".join(details),
                    status=previous_status_by_row.get((PlanSection.REGRESSION, row_id), PlanRowStatus.PENDING),
                    # Jira is not a run in the local history store; keeping this blank avoids a broken
                    # source-run link while the regression row id, item key and URL retain provenance.
                    source_run="",
                    source_date=str(issue.get("updated") or ""),
                    origin=plan_models_mod.PlanRowOrigin.REGRESSION,
                    target=asset,
                )
            )
    return rows, status


def _plan_time_values(runs_dir, run_id, layout, target_spec):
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
        excluded=targets_mod.engagement_exclusions(runs_dir, run_id),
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


def _performable(check_skill_path, plan_values):
    """Bind the run's performability question to this run, for a caller that only needs the answer.

    The planner asks it to decide which rows are worth a share of the run; the settler asks the same
    owner for the reason it prints. One question, two askers, so the share cannot be spent on a row
    the settler then closes.
    """

    # Keyed on the pair the answer actually depends on, as the settler keys its own: the question
    # reads a check file, and a target's findings ask it once per finding over a handful of checks.
    answered = {}

    def answer(skill, repository):
        binding = (skill, repository)
        if binding not in answered:
            answered[binding] = not unperformable_reason(skill, check_skill_path, plan_values, repository)
        return answered[binding]

    return answer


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
    values = dataclasses.replace(_plan_time_values(runs_dir, run_id, layout, target_spec), project_root="")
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
    check_skill_path = functools.partial(skill_arguments_mod.check_skill_path, layout.project_root)

    def judge(run_id, job):
        try:
            values = read_plan_values(layout.runs_dir, run_id, layout.project_root)
        except PlanValuesUnavailable as unavailable:
            return str(unavailable)
        return unperformable_reason(job.skill, check_skill_path, values, job.repository)

    return judge


def unperformable_reason(skill, check_skill_path, plan_values, repository=""):
    """Why check work naming `skill` and reading `repository` can never be performed, or ``""``.

    The one statement of the rule: the planner, the settler and the admission of agent-proposed work
    all ask it, each with the repository its row or job names bound into the run's plan-time values.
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
        return skill_arguments_mod.no_such_check_reason(skill)
    try:
        return skill_arguments_mod.unsatisfiable_at_plan(kernel_mod.read_text(path), plan_values)
    except skill_arguments_mod.SkillArgumentError:
        # Unparseable front matter is a defect in the check file, not in the row, and the packet builder
        # refuses that job by name. Settling the row here instead would drop it from the floor the audit
        # holds the run to, turning a broken check into quiet coverage loss.
        return ""


def _settle_rows_this_run_cannot_perform(runs_dir, run_id, groups, *, check_skill_path, plan_values):
    """Settle rows with permanently absent plan-time inputs before grouping jobs.

    Keyed on the skill AND the row's repository, because that is a row-level value the argument map
    reads: on a target naming several repositories, `source_root` is unbindable for a row that names
    none and bindable for a row that names one. A cache keyed on the skill alone answers both rows
    with whichever was seen first, which settles a row the run can perform — and the reason it prints
    tells its author to declare the repository the row already declares.
    """
    reason_by_binding = {}
    settled = 0
    for rows in groups:
        for index, row in enumerate(rows):
            if row.status != PlanRowStatus.PENDING:
                continue
            binding = (row.skill, row.repository)
            if binding not in reason_by_binding:
                reason_by_binding[binding] = unperformable_reason(
                    row.skill, check_skill_path, plan_values, row.repository,
                )
            reason = reason_by_binding[binding]
            if not reason:
                continue
            rows[index] = row.model_copy(
                update={
                    "status": PlanRowStatus.CANNOT_PERFORM,
                    "rationale": f"{reason}: {row.rationale}" if row.rationale else reason,
                }
            )
            settled += 1
    return settled


def _change_driven_rows(inputs, runs_dir, run_id):
    """The change-driven section, every row pending or carried.

    A row whose skill is no check (a hallucinated, stale or reference skill id) is not judged here:
    `_settle_rows_this_run_cannot_perform`, which plan-build runs over every section, settles it
    `cannot-perform` with the reason, as it does for any row of any other section.
    """
    change_rows = []
    change_analysis = analysis_models_mod.ChangeAnalysis.model_validate(
        kernel_mod.jload(run_folder.change_analysis_file(runs_dir, run_id), {})
    )
    for index, prioritized_check in enumerate(change_analysis.prioritized_checks, 1):
        change_id = f"CHG-{index:02d}"
        change_rows.append(
            plan_models_mod.PlanRow(
                id=change_id,
                target=inputs.default_asset,
                skill=prioritized_check.skill,
                scope=prioritized_check.scope,
                rationale=prioritized_check.rationale,
                status=inputs.status_of(PlanSection.CHANGE_DRIVEN, change_id),
                origin=plan_models_mod.PlanRowOrigin.CHANGE_ANALYSIS,
            )
        )
    # Exhaustive endpoint-delta coverage: materialize a row for every changed endpoint the analyst
    # listed that a prioritized_check does not already cover, so no changed endpoint is silently
    # dropped when it falls outside the judged (selective) prioritized subset. Rows use a distinct
    # CHG-EP-NN id space so they never collide with the CHG-NN prioritized rows above.
    prioritized_scopes = "\n".join((pc.scope or "").lower() for pc in change_analysis.prioritized_checks)
    endpoint_index = 0
    for endpoint in change_analysis.changed_endpoints:
        path = (endpoint.path or "").strip()
        if path and path.lower() in prioritized_scopes:
            continue  # already covered by a judged prioritized_check
        endpoint_index += 1
        change_id = f"CHG-EP-{endpoint_index:02d}"
        methods = "/".join(endpoint.methods) if endpoint.methods else ""
        scope = endpoint.scope or (f"{methods} {path}".strip() or path)
        rationale = f"changed endpoint ({endpoint.change_type or 'changed'}) {path} — exhaustive delta coverage" + (
            f" [{endpoint.source_ref}]" if endpoint.source_ref else ""
        )
        change_rows.append(
            plan_models_mod.PlanRow(
                id=change_id,
                target=inputs.default_asset,
                skill=endpoint.skill,
                scope=scope,
                rationale=rationale,
                status=inputs.status_of(PlanSection.CHANGE_DRIVEN, change_id),
                origin=plan_models_mod.PlanRowOrigin.CHANGE_ANALYSIS_ENDPOINT,
            )
        )
    return change_rows, change_analysis


def _scoped_assets(assets_file, *, runs_dir, run_id):
    """The canonical run-owned surface, or None when this scenario selected no asset list."""
    return scoped_assets_mod.freeze_or_validate(runs_dir=runs_dir, run_id=run_id, source_file=assets_file) or None


def _assets_of(inputs, workspace_dir):
    """The scenario's answer to which asset each prior finding is on, as one callable over all of them."""
    return lambda findings: inputs.scenario.prior_finding_assets(
        inputs.target_spec, workspace_dir=workspace_dir, findings=findings)


def _backlog_plan_row(backlog_row, default_asset):
    """A drained backlog lead as an explore-section plan row, carrying its stable id so its verdict
    reconciles the lead out of the backlog on a later run."""
    return plan_models_mod.PlanRow(
        id=backlog_row.check_id,
        check_id=backlog_row.check_id,
        item=backlog_row.item,
        skill=backlog_row.skill,
        scope=backlog_row.scope,
        repository=backlog_row.repository,
        rationale=backlog_row.rationale,
        status=PlanRowStatus.PENDING,
        source_run=backlog_row.source_run,
        origin=plan_models_mod.PlanRowOrigin.BACKLOG,
        target=backlog_row.scope or default_asset,
    )


def _budget_worklist(
    floor_rows, explore_rows, change_driven_rows, backlog_rows, *, target_spec, parameters, org_default
):
    """Defer the checks this run has no budget to populate, so the run's total honours the limit.

    The limit caps the whole worklist, floor included, so it outranks the floor. Priority when the
    budget cannot hold everything: floor first and, within it, the least-recently-tested rows so floor
    work rotates and nothing starves; then this run's change-driven work (drift re-derivation may not
    reproduce); then owed backlog leads (durable — a deferred one keeps its backlog row); then fresh
    exploration (rotation re-materialises it next run). Rows past the room are settled
    `deferred-rotation` in place — nothing launches them, the audit does not hold the run to them, and
    the next run against this target picks them up first.
    """
    budget = check_backlog_mod.resolve_budget(target_spec, parameters, org_default=org_default)

    def pending(rows):
        return [row for row in rows if row.status == PlanRowStatus.PENDING]

    already_populated = sum(
        1
        for rows in (floor_rows, explore_rows, change_driven_rows)
        for row in rows
        if row.status == PlanRowStatus.DONE
    )
    floor_pending = sorted(pending(floor_rows), key=lambda row: (row.last_tested or "", row.id))
    ordered = floor_pending + pending(change_driven_rows) + list(backlog_rows) + pending(explore_rows)
    _kept, deferred = check_backlog_mod.apply_budget(
        budget=budget, already_populated=already_populated, ordered_pending=ordered
    )
    for row in deferred:
        row.status = PlanRowStatus.DEFERRED_ROTATION


def cmd_plan_build(a, *, layout, load_spec, history_db, check_skill_path):
    runs_dir = layout.runs_dir
    run_id = a.run_id
    run_meta = run_folder.meta(runs_dir, run_id)
    target_name, target_spec = _resolved_plan_target(a, run_meta, load_spec=load_spec)
    resolved_target_payload = _resolved_target_payload_for_plan(
        runs_dir, run_id, target_name, run_meta, load_spec=load_spec
    )
    resolved_target = resolved_target_models_mod.ResolvedTarget.model_validate(resolved_target_payload)
    default_asset = resolved_target.target_host
    check_plan_file = run_folder.check_plan_file(runs_dir, run_id)
    previous_status_by_row = plan_status_map(kernel_mod.jload(check_plan_file, {}))
    run_type = run_meta.get("run_type", "")
    run_state = run_state_store_mod.load_run_state(runs_dir, run_id, target_name=target_name)

    try:
        assets = _scoped_assets(getattr(a, "assets_file", ""), runs_dir=runs_dir, run_id=run_id)
    except scoped_assets_mod.ScopedAssetsMismatch as error:
        print(f"plan-build: {error}", file=sys.stderr)
        return 3
    environment = ResolvedEnvironment(
        tier=resolved_target.tier, addresses=dict(resolved_target.addresses), rules=resolved_target.env_rules,
    )
    try:
        inputs = _PlanInputs.of(
            target_spec, environment, previous_status_by_row=previous_status_by_row, target_name=target_name,
            default_asset=default_asset, history_db=history_db,
        )
    except scenarios_registry.UnknownScenario as refusal:
        # `refusal.args[0]` rather than the exception: `UnknownScenario` subclasses `KeyError`, whose `str()`
        # wraps its message in quotes, and an operator reads this line. A spec no scenario implements has no
        # floor this run could be held to, so the build stops rather than reach the audit without one.
        print(f"plan-build: {refusal.args[0]}")
        return 2
    floor_rows = _floor_rows(inputs, assets=assets)
    explore_rows = _explore_rows(inputs, run_type, a.top)
    # One record for every asker of the performability question: the planner, which spends the run's
    # share of re-tests, the settler, which closes what the run cannot perform, and the admission of
    # agent-proposed work later in the run, wherever its ledger is written.
    bound_values = bind_plan_values(runs_dir, run_id, layout, target_spec)
    regression_rows = _regression_rows(
        inputs,
        assets=assets or (),
        workspace_dir=layout.operator_workspace_dir,
        work_of=functools.partial(result_identity_mod.registered_check_sources, runs_dir),
        performable=_performable(check_skill_path, bound_values),
    )
    tracker_rows, tracker_status = _tracker_regression_rows(runs_dir, run_id, previous_status_by_row)
    # `workflow.facts.tracker_is_enabled` is the one predicate, and it reads an absent `enabled` the way
    # `cmd_tracker_sync` does — as disabled. Two answers to "does this run have a tracker" left the advisory
    # here disagreeing with the command that would refuse.
    tracker_enabled = artifact_facts_mod.tracker_is_enabled(runs_dir, run_id)
    if tracker_enabled and tracker_status == artifact_models_mod.TrackerSyncStatus.MISSING.value:
        print(
            f"plan-build: run {run_id!r} requires tracker-sync before Jira regression rows can be planned",
            file=sys.stderr,
        )
        return 3
    if not tracker_enabled:
        tracker_status = artifact_models_mod.TrackerSyncStatus.DISABLED.value
    regression_rows.extend(tracker_rows)
    change_driven_rows, change_analysis = _change_driven_rows(inputs, runs_dir, run_id)
    # Owed leads carried from earlier runs against this target lead the explore section; then the
    # per-run budget defers whatever discretionary work will not fit above the floor.
    backlog_rows = [_backlog_plan_row(row, default_asset) for row in check_backlog_mod.drain(history_db, target_name)]
    org_default = org_config_mod.check_budget_default(
        org_config_mod.load_org_config(getattr(layout, "project_root", ""))
    )
    # Settled before the budget is applied: a settled row is not `pending`, so the cap is then spent on
    # rows the run can actually perform rather than on rows it is about to settle.
    unperformable = _settle_rows_this_run_cannot_perform(
        runs_dir,
        run_id,
        (floor_rows, explore_rows, regression_rows, change_driven_rows, backlog_rows),
        check_skill_path=check_skill_path,
        plan_values=bound_values,
    )
    _budget_worklist(
        floor_rows,
        explore_rows,
        change_driven_rows,
        backlog_rows,
        target_spec=target_spec,
        parameters=run_folder.run_parameters(runs_dir, run_id),
        org_default=org_default,
    )
    explore_rows = backlog_rows + explore_rows

    plan = plan_builder_mod.build_check_plan(
        run_id=run_id,
        target_name=target_name,
        run_type=run_type,
        resolved_target=resolved_target,
        tracker_status=tracker_status,
        floor_rows=floor_rows,
        explore_rows=explore_rows,
        regression_rows=regression_rows,
        change_driven_rows=change_driven_rows,
    )
    run_state.target_name = target_name
    # "done" means the change-analysis STEP ran (set-analysis wrote change-analysis.json),
    # not that it found something notable — an empty/no-security-relevant-changes result is a
    # legitimate, common outcome and must still count as done, not leave the flag stuck at its
    # prior value. A target with no change-analysis step at all (blackbox/network) never gets
    # this file, so the flag correctly stays at its prior (default False) value for those.
    if os.path.exists(run_folder.change_analysis_file(runs_dir, run_id)):
        run_state.change_analysis_done = True
    run_state.updated_at = kernel_mod.now_iso()
    # Status reads this pair in the same lifecycle transaction. Publish both through that existing owner;
    # truncate-writes outside the lock made a concurrent status reader observe torn or mixed generations.
    plan_persistence_mod.publish(runs_dir, run_id, plan, run_state)
    # Every settled status, not just the scope one: with a cooldown in play the deferred rows are the
    # majority, and counting them as work made the line promise rows Phase 5 would never launch.
    off_scope = sum(1 for row in regression_rows if row.status in plan_models_mod.SETTLED_PLAN_ROW_STATUSES)
    print(
        f"check plan -> {check_plan_file}  "
        f"(floor {len(floor_rows)} · explore {len(explore_rows)} · "
        f"regression {len(regression_rows) - off_scope}"
        + (f" +{off_scope} settled" if off_scope else "")
        + f" · change-driven {len(change_driven_rows)} · tracker {tracker_status}"
        + (f" · {unperformable} settled {PlanRowStatus.CANNOT_PERFORM}" if unperformable else "")
        + ")"
    )
