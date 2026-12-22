"""Per-run check budget and the carry-forward backlog.

These exercise the real engine functions — budget resolution, the total-cap trim that outranks the
floor, the audit's accountable-floor computation, and the durable backlog's drain/reconcile — each
against real inputs, not stand-ins for them.
"""

import json
import shutil
import sqlite3
from pathlib import Path
from types import SimpleNamespace

from dastlib.domain import plan_models as plan_models_mod
from dastlib.findings import run_insights as run_insights_mod
from dastlib.registry import targets as targets_mod
from dastlib.run import check_backlog as check_backlog_mod, plan_state as plan_state_mod
from dastlib.store import db_schema as db_schema_mod, history_store as history_store_mod
from dastlib.workflow import (
    agent_result_evidence as agent_result_evidence_mod,
    skill_arguments as skill_arguments_mod,
)

from tests.conftest import TEST_CHECKS, TEST_SKILL_PROJECT, instance_layout

REPO_ROOT = Path(__file__).resolve().parents[2]


def _row(row_id, *, status="pending", last_tested="", origin="floor"):
    return plan_models_mod.PlanRow(id=row_id, status=status, last_tested=last_tested, origin=origin)


def _full_schema_db(tmp_path):
    path = tmp_path / "history.db"
    connection = sqlite3.connect(path)
    db_schema_mod.apply_schema(connection, project_root=str(REPO_ROOT))
    connection.close()
    return history_store_mod.HistoryDatabase(str(path), lambda: sqlite3.connect(str(path)))


# ---- budget resolution ------------------------------------------------------


def test_resolve_budget_prefers_launch_param_then_spec_then_org_then_engine():
    with_spec = targets_mod.TargetSpec.from_mapping({"checks": {"max_per_run": 7}})
    without_spec = targets_mod.TargetSpec.from_mapping({})

    # 1. a positive launch parameter wins over everything.
    assert check_backlog_mod.resolve_budget(with_spec, {"max_checks_per_run": 3}, org_default=50) == 3
    # 2. no parameter -> the target's own ceiling.
    assert check_backlog_mod.resolve_budget(with_spec, {}, org_default=50) == 7
    # 3. no target ceiling -> the org default (from org.yaml, the single home of the number).
    assert check_backlog_mod.resolve_budget(without_spec, {}, org_default=50) == 50
    # 4. nothing declared anywhere -> None, meaning no cap (the pre-feature behavior). The engine keeps
    #    no copy of the default; there is no built-in number to fall back to.
    assert check_backlog_mod.resolve_budget(without_spec, {}, org_default=None) is None
    # a null/zero parameter is "unset", not a zero ceiling.
    assert check_backlog_mod.resolve_budget(with_spec, {"max_checks_per_run": None}, org_default=50) == 7


def test_no_configured_budget_keeps_the_whole_worklist(tmp_path):
    # None (nothing set the cap) means no deferral — the run populates everything.
    kept, deferred = check_backlog_mod.apply_budget(budget=None, already_populated=0, ordered_pending=list(range(50)))
    assert kept == list(range(50))
    assert deferred == []


# ---- the total cap, floor included ------------------------------------------


def test_apply_budget_caps_the_total_and_defers_the_rest():
    kept, deferred = check_backlog_mod.apply_budget(budget=5, already_populated=0, ordered_pending=list(range(8)))
    assert kept == [0, 1, 2, 3, 4]
    assert deferred == [5, 6, 7]


def test_apply_budget_counts_work_already_populated_this_run():
    # Two checks already ran this run, so a budget of 5 leaves room for three more.
    kept, deferred = check_backlog_mod.apply_budget(budget=5, already_populated=2, ordered_pending=list(range(6)))
    assert kept == [0, 1, 2]
    assert deferred == [3, 4, 5]


def test_budget_worklist_defers_floor_overflow_oldest_floor_first():
    # Five floor rows, budget three: the limit outranks the floor, so two floor rows defer — and the
    # ones kept are the least-recently-tested, so floor work rotates instead of starving.
    floor = [
        _row("F-new", last_tested=""),
        _row("F-old", last_tested="2026-01-01"),
        _row("F-mid", last_tested="2026-06-01"),
        _row("F-recent1", last_tested="2026-09-01"),
        _row("F-recent2", last_tested="2026-09-02"),
    ]
    explore = [_row("XPL-a", origin="exploration"), _row("XPL-b", origin="exploration")]
    spec = targets_mod.TargetSpec.from_mapping({"checks": {"max_per_run": 3}})

    plan_state_mod._budget_worklist(floor, explore, [], [], target_spec=spec, parameters={}, org_default=None)

    kept = {row.id for row in floor if row.status == "pending"}
    deferred_floor = {row.id for row in floor if row.status == plan_models_mod.PlanRowStatus.DEFERRED_ROTATION}
    # Never-tested and oldest kept; the two most-recent deferred.
    assert kept == {"F-new", "F-old", "F-mid"}
    assert deferred_floor == {"F-recent1", "F-recent2"}
    # The whole discretionary tail is deferred once the floor consumed the budget.
    assert all(row.status == plan_models_mod.PlanRowStatus.DEFERRED_ROTATION for row in explore)


# ---- the audit's accountable floor ------------------------------------------


def test_floor_check_ids_excludes_budget_deferred_floor(tmp_path):
    runs_dir = tmp_path / "runs"
    run_id = "2026-09-05_test_run"
    plan_dir = runs_dir / run_id / "plan"
    plan_dir.mkdir(parents=True)
    (plan_dir / "check-plan.json").write_text(
        json.dumps(
            {
                "built_at": "2026-08-20T00:00:00Z",
                "floor": [
                    {"id": "F-1", "status": "pending"},
                    {"id": "F-2", "status": "done"},
                    {"id": "F-3", "status": plan_models_mod.PlanRowStatus.DEFERRED_ROTATION},
                    {"id": "F-4", "status": plan_models_mod.PlanRowStatus.OUT_OF_SCOPE},
                ],
            }
        )
    )
    accountable = run_insights_mod.floor_check_ids(str(runs_dir), run_id)
    # The run is held to what it ran or will run, never to the rows the budget/scenario settled away.
    assert accountable == ("F-1", "F-2")


# ---- the durable backlog ----------------------------------------------------


def test_backlog_drain_carries_unsettled_leads_and_reconciles_settled_ones(tmp_path):
    history = _full_schema_db(tmp_path)
    target = "probe-estate"
    carried = check_backlog_mod.BacklogRow(
        target=target,
        check_id="BKL-open",
        item="unsettled lead",
        skill="ssrf",
        scope="api.example.com",
        source_run="r1",
        created_at="2026-09-01T00:00:00Z",
    )
    settled = check_backlog_mod.BacklogRow(
        target=target,
        check_id="BKL-done",
        item="settled lead",
        skill="idor",
        scope="api.example.com",
        source_run="r1",
        created_at="2026-09-02T00:00:00Z",
    )
    check_backlog_mod.append(history, [carried, settled])

    # The settled lead reached a real verdict under its own id in a later run.
    connection = history.connect()
    connection.execute(
        "INSERT INTO check_results(run_id, target, item, status, check_id, verdict_id) VALUES (?,?,?,?,?,?)",
        ("r2", target, "settled lead", "safe", "BKL-done", "settled-backlog-verdict"),
    )
    connection.commit()
    connection.close()

    remaining = check_backlog_mod.drain(history, target)
    assert [row.check_id for row in remaining] == ["BKL-open"]

    # And it is gone from the table, not merely filtered out of the return.
    connection = history.connect()
    rows = connection.execute("SELECT check_id FROM check_backlog WHERE target=?", (target,)).fetchall()
    connection.close()
    assert [row[0] for row in rows] == ["BKL-open"]


def test_backlog_carries_a_lead_that_came_back_not_tested(tmp_path):
    # `not-tested` means the lead was not actually tested, so it must stay in the backlog for a later
    # run — only a real tested verdict reconciles it out.
    history = _full_schema_db(tmp_path)
    lead = check_backlog_mod.BacklogRow(
        target="t", check_id="BKL-untested", item="lead", created_at="2026-09-01T00:00:00Z"
    )
    check_backlog_mod.append(history, [lead])
    connection = history.connect()
    connection.execute(
        "INSERT INTO check_results(run_id, target, item, status, check_id, verdict_id) VALUES (?,?,?,?,?,?)",
        ("r1", "t", "lead", "not-tested", "BKL-untested", "untested-backlog-verdict"),
    )
    connection.commit()
    connection.close()

    remaining = check_backlog_mod.drain(history, "t")
    assert [row.check_id for row in remaining] == ["BKL-untested"]


def test_backlog_append_keeps_the_earliest_sighting_of_a_lead(tmp_path):
    history = _full_schema_db(tmp_path)
    first = check_backlog_mod.BacklogRow(target="t", check_id="BKL-x", item="lead", created_at="2026-09-01T00:00:00Z")
    later = check_backlog_mod.BacklogRow(
        target="t", check_id="BKL-x", item="lead re-seen", created_at="2026-09-09T00:00:00Z"
    )
    check_backlog_mod.append(history, [first])
    check_backlog_mod.append(history, [later])

    remaining = check_backlog_mod.drain(history, "t")
    assert len(remaining) == 1
    assert remaining[0].created_at == "2026-09-01T00:00:00Z"


def test_drain_on_a_store_without_the_table_is_an_empty_backlog(tmp_path):
    # A database that predates the table simply has no backlog — absence reads as empty, not an error.
    path = tmp_path / "legacy.db"
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE check_results (run_id TEXT, target TEXT, item TEXT, status TEXT, check_id TEXT)")
    connection.commit()
    connection.close()
    history = history_store_mod.HistoryDatabase(str(path), lambda: sqlite3.connect(str(path)))
    assert check_backlog_mod.drain(history, "t") == []


# ---- Gate 2: discovery leads counted against the same budget -----------------


def test_discovery_room_counts_the_floor_against_the_budget(tmp_path):
    # Budget 5. The plan already runs three floor rows and one explore row (4 populated), and one
    # discovery check job was already handed out, so exactly nought room remains for new leads.
    plan = plan_models_mod.CheckPlan.model_validate(
        {
            "floor": [{"id": f"F-{i}", "status": "pending"} for i in range(3)],
            "explore": [
                {"id": "XPL-a", "status": "pending"},
                {"id": "XPL-b", "status": plan_models_mod.PlanRowStatus.DEFERRED_ROTATION},
            ],
            "change_driven": [],
        }
    )
    spec = targets_mod.TargetSpec.from_mapping({"checks": {"max_per_run": 5}})
    layout = instance_layout(tmp_path)
    store = SimpleNamespace(
        ledger=lambda _run_id: SimpleNamespace(
            jobs=[
                SimpleNamespace(origin="agent", purpose="check", plan_rows=[]),
            ]
        )
    )
    room = agent_result_evidence_mod._discovery_room(store, layout, spec, "run-1", plan)
    # 5 budget - (3 floor + 1 explore populated) - 1 handed-out lead = 0.
    assert room == 0

    # Widen the budget to 8 and three slots open up.
    spec_wide = targets_mod.TargetSpec.from_mapping({"checks": {"max_per_run": 8}})
    assert agent_result_evidence_mod._discovery_room(store, layout, spec_wide, "run-1", plan) == 3


class _MarkingRedactor:
    """A redactor with the real interface — callable for strings, `.payload` for whole objects — that
    marks every string leaf it touched, so a test can see the free text was routed through it before
    storage (mirroring `ProjectRedactor.payload`, which redacts every leaf, not a field subset)."""

    def __call__(self, text):
        return "[R]" + str(text)

    def payload(self, value):
        if isinstance(value, str):
            return "[R]" + value
        if isinstance(value, dict):
            return {key: self.payload(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.payload(item) for item in value]
        return value


def _network_spec_dir(tmp_path, *, max_per_run):
    specs_dir = tmp_path / "targets"
    (specs_dir / "probe-estate").mkdir(parents=True)
    (specs_dir / "probe-estate" / "target.yaml").write_text(
        "name: probe-estate\n"
        "description: test\n"
        "component_type: network-perimeter\n"
        "product_family: probe\n"
        "scenario_type: network\n"
        "environments: {default_tier: external, external: {rules: read-only}}\n"
        "network_checks: [{skill: network-services}]\n"
        f"checks: {{max_per_run: {max_per_run}}}\n"
    )
    return specs_dir


def test_discovery_leads_beyond_budget_spill_to_the_backlog_redacted(tmp_path):
    from dastlib.domain import artifact_models
    from dastlib.domain.workflow_models import WorkflowJob
    from dastlib.secret_scrub import ProjectRedactor
    from dastlib.workflow.store import WorkflowStore

    history = _full_schema_db(tmp_path)
    run_id = "2026-09-05_external_deep_perimeter"
    plan_dir = tmp_path / "runs" / run_id / "plan"
    plan_dir.mkdir(parents=True)
    # Budget two, two pending floor rows already running -> zero room for new leads.
    (plan_dir / "check-plan.json").write_text(
        json.dumps(
            {
                "target_name": "probe-estate",
                "floor": [{"id": "F-1", "status": "pending"}, {"id": "F-2", "status": "pending"}],
                "explore": [],
                "change_driven": [],
            }
        )
    )
    layout = instance_layout(tmp_path, target_specs_dir=_network_spec_dir(tmp_path, max_per_run=2))
    skills = tmp_path / ".claude/commands/checks"
    skills.mkdir(parents=True)
    for name in ("ssrf", "idor"):
        shutil.copyfile(TEST_CHECKS / f"{name}.md", skills / f"{name}.md")
    store = WorkflowStore(layout.runs_dir, project_root=str(tmp_path), redactor=ProjectRedactor((), ()))
    store.ensure_ledger(run_id)
    parent = WorkflowJob(job_id="phase-6-discovery", phase="6", agent_contract="discovery", agent_execution_version=1)
    store.add_job(run_id, parent)
    discovery = artifact_models.DiscoveryArtifact.model_validate(
        {
            "new_checks": [
                {
                    "item": "lead one",
                    "skill": "ssrf",
                    "scope": "api.example.com",
                    "reason": "token in response",
                    "status": "pending",
                },
                {
                    "item": "lead two",
                    "skill": "idor",
                    "scope": "api.example.com",
                    "repository": "shared",
                    "reason": "object ref",
                    "status": "pending",
                },
            ]
        }
    )
    redactor = _MarkingRedactor()

    prepared = agent_result_evidence_mod.prepare_discovery(
        store, layout, run_id, parent, discovery, redactor, additional_scope=("api.example.com",),
    )

    # Nothing launched this run — the budget was already spent by the floor.
    assert prepared.jobs == ()
    assert len(prepared.backlog) == 2
    # A lead that reads one repository of several is carried with it, under an id of its own: drained
    # without it, the next run could bind no checkout and would settle the row it owes.
    carried = next(row for row in prepared.backlog if row.skill.endswith("idor"))
    assert carried.repository.endswith("shared")
    assert carried.check_id == check_backlog_mod.backlog_check_id(
        "probe-estate", skill="idor", scope="api.example.com", item="lead two", repository="shared",
    ) != check_backlog_mod.backlog_check_id("probe-estate", skill="idor", scope="api.example.com", item="lead two")
    # The lead's free text was routed through the redactor before it reached durable storage.
    assert {row.item for row in prepared.backlog} == {"[R]lead one", "[R]lead two"}
    # The discovery artifact records the leads as deferred, not as launched checks.
    assert all(
        row["status"] == plan_models_mod.PlanRowStatus.DEFERRED_ROTATION
        for row in prepared.artifact.model_dump(by_alias=True, exclude_unset=True)["new_checks"]
    )

    # Applying the result persists the carried leads to the backlog.
    agent_result_evidence_mod.apply_discovery(layout, run_id, prepared, redactor)
    remaining = check_backlog_mod.drain(history, "probe-estate")
    assert {row.item for row in remaining} == {"[R]lead one", "[R]lead two"}


def test_an_admitted_discovery_lead_is_minted_reading_the_repository_it_names(tmp_path):
    """The admitted half of a discovery lead's repository: on a target declaring two repositories, the
    lead naming one is minted as a check carrying it, which is what binds its source checkout; the lead
    naming none could bind no checkout, so the store composed for result application refuses it."""
    from dastlib.domain import artifact_models
    from dastlib.domain.workflow_models import WorkflowJob
    from dastlib.secret_scrub import ProjectRedactor
    from dastlib.workflow import application as application_mod

    run_id = "2026-09-05_qa_deep_source"
    (tmp_path / "runs" / run_id / "plan").mkdir(parents=True)
    # No target in the plan, so no budget is resolved: every admissible lead is admitted this run.
    (tmp_path / "runs" / run_id / "plan" / "check-plan.json").write_text(json.dumps({"floor": []}))
    layout = instance_layout(tmp_path)
    for repository in ("compute", "shared"):
        (tmp_path / "source-target" / repository / ".git").mkdir(parents=True)
    checks = tmp_path / ".claude" / "commands" / "checks"
    checks.mkdir(parents=True)
    (checks / "source-review.md").write_text(
        "---\nname: source-review\narguments: [target_url, source_root]\n---\nrg -n x \"$source_root\"\n",
        encoding="utf-8",
    )
    plan_state_mod.bind_plan_values(layout.runs_dir, run_id, layout, targets_mod.TargetSpec.from_mapping({
        "name": "source", "sources": [{"repo": "compute", "path": "handler"}, {"repo": "shared", "path": "nx"}],
    }))
    store = application_mod.workflow_store(
        layout, load_spec=lambda _name: None, redactor=ProjectRedactor((), ()), validate_authority=False,
    )
    store.ensure_ledger(run_id)
    parent = store.add_job(run_id, WorkflowJob(
        job_id="phase-6-discovery", phase="6", agent_contract="discovery", agent_execution_version=1,
    ))
    lead = {"skill": "source-review", "scope": "api.example.com", "reason": "claims are not verified",
            "status": "pending"}
    discovery = artifact_models.DiscoveryArtifact.model_validate({"new_checks": [
        {**lead, "item": "jwt branch in the shared library", "repository": "shared"},
        {**lead, "item": "the same branch, repository unnamed"},
    ]})

    prepared = agent_result_evidence_mod.prepare_discovery(
        store, layout, run_id, parent, discovery, _MarkingRedactor(), additional_scope=("api.example.com",),
    )

    assert [(job.skill, job.inputs, job.repository) for job in prepared.jobs] == [
        ("source-review", ["jwt branch in the shared library"], "shared"),
    ]
    assert [row.proposal.inputs for row in prepared.rejected] == [["the same branch, repository unnamed"]]
    assert "more than one repository (compute, shared)" in prepared.rejected[0].reason


def test_cmd_plan_build_drains_owed_leads_into_the_explore_section(tmp_path):
    history = _full_schema_db(tmp_path)
    target = "probe-estate"
    owed = check_backlog_mod.BacklogRow(
        target=target,
        check_id="BKL-owed",
        item="carried lead",
        skill="ssrf",
        scope="api.example.com",
        source_run="r0",
        created_at="2026-09-01T00:00:00Z",
        # A lead about one repository of several: the plan row the next run drains it into has to name it,
        # or on such a target the row reads source from no checkout and is settled cannot-perform.
        repository="shared",
    )
    check_backlog_mod.append(history, [owed])

    runs_dir = tmp_path / "runs"
    run_id = "2026-09-05_external_deep_perimeter"
    (runs_dir / run_id / "snapshot").mkdir(parents=True)
    (runs_dir / run_id / "snapshot" / "baseline.json").write_text(
        json.dumps({"run_id": run_id, "target": target, "run_date": "2026-09-05"})
    )
    layout = instance_layout(tmp_path, runs_dir=runs_dir, project_root=TEST_SKILL_PROJECT)
    spec = targets_mod.TargetSpec.from_mapping(
        {
            "name": target,
            "scenario_type": "network",
            "network_checks": [{"skill": "network-services"}],
        }
    )
    args = SimpleNamespace(run_id=run_id, target=target, top=8, assets_file="")
    plan_state_mod.cmd_plan_build(
        args,
        layout=layout,
        load_spec=lambda _name: spec,
        # The production resolver over the public check inputs: `ssrf` and `network-services` are
        # checks, so their rows stay performable and the drained lead reaches the explore section. A
        # resolver that found neither would settle both rows `cannot-perform` instead.
        history_db=history,
        check_skill_path=lambda skill: skill_arguments_mod.check_skill_path(str(TEST_SKILL_PROJECT), skill),
    )

    plan = json.loads((runs_dir / run_id / "plan" / "check-plan.json").read_text())
    explore_ids = [row["id"] for row in plan["explore"]]
    # The owed lead is drained in and leads the explore section (it carries its stable id for reconcile).
    assert explore_ids and explore_ids[0] == "BKL-owed"
    assert plan["explore"][0]["repository"] == "shared"
