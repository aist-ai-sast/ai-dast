"""Per-run check budget and the carry-forward backlog.

These exercise the real engine functions — budget resolution, the total-cap trim that outranks the
floor, the audit's accountable-floor computation, and the durable backlog's drain/reconcile — each
against real inputs, not stand-ins for them.
"""

import dataclasses
import json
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
)

from tests.conftest import instance_layout

REPO_ROOT = Path(__file__).resolve().parents[2]


def _row(row_id, *, status="pending", last_tested="", origin="floor"):
    return plan_models_mod.PlanRow(id=row_id, status=status, last_tested=last_tested, origin=origin)


def _full_schema_db(tmp_path):
    path = tmp_path / "history.db"
    connection = sqlite3.connect(path)
    db_schema_mod.apply_schema(connection, project_root=str(REPO_ROOT))
    connection.close()
    return history_store_mod.HistoryDatabase(str(path), lambda: sqlite3.connect(str(path)))


def _carried_by_an_earlier_engine(history, rows):
    """Rows as the engine wrote them before it carried a proposed check's whole work order."""
    connection = history.connect()
    for row in rows:
        values = dataclasses.asdict(row)
        connection.execute(
            f"INSERT INTO check_backlog({', '.join(values)}) VALUES ({', '.join('?' for _ in values)})",
            tuple(values.values()),
        )
    connection.commit()
    connection.close()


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

    plan_state_mod._budget_worklist(floor, explore, [], target_spec=spec, parameters={}, org_default=None)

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
    _carried_by_an_earlier_engine(history, [carried, settled])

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
    _carried_by_an_earlier_engine(history, [lead])
    connection = history.connect()
    connection.execute(
        "INSERT INTO check_results(run_id, target, item, status, check_id, verdict_id) VALUES (?,?,?,?,?,?)",
        ("r1", "t", "lead", "not-tested", "BKL-untested", "untested-backlog-verdict"),
    )
    connection.commit()
    connection.close()

    remaining = check_backlog_mod.drain(history, "t")
    assert [row.check_id for row in remaining] == ["BKL-untested"]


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


def test_the_room_for_proposed_checks_counts_the_floor_and_what_was_already_admitted(tmp_path):
    # The plan runs three floor rows and one explore row, and one proposed check was already handed out.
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
    ledger = SimpleNamespace(jobs=[SimpleNamespace(origin="agent", purpose="check", plan_rows=[])])

    def room(limit):
        spec = targets_mod.TargetSpec.from_mapping({"checks": {"max_per_run": limit}})
        return check_backlog_mod.remaining_capacity(str(tmp_path), "run-1", ledger, spec=spec, plan=plan)

    assert room(5) == 0
    assert room(8) == 3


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
