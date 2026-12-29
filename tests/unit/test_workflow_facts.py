"""The facts that decide whether a stage applies to a run, and whether it did what it owes."""

import dataclasses
import json

import pytest
from dastlib.domain import launch_models
from dastlib.domain.artifact_models import TrackerSyncStatus
from dastlib.run import artifact_facts
from dastlib.workflow import facts as facts_mod
from dastlib.workflow.stage_facts import SkillGrowthOutcome, StageFacts

from tests.conftest import write_check_plan, write_sealed_launch


def _run(tmp_path, run_id="2026-08-20_qa_deep_facts"):
    runs_dir = tmp_path / "runs"
    (runs_dir / run_id / "snapshot").mkdir(parents=True)
    (runs_dir / run_id / "plan").mkdir(parents=True)
    (runs_dir / run_id / "artifacts").mkdir(parents=True)
    return runs_dir, run_id


def _write(path, payload):
    path.write_text(json.dumps(payload), encoding="utf-8")


def _write_launch(runs_dir, run_id, prepared):
    (runs_dir / run_id / "work").mkdir(parents=True, exist_ok=True)
    write_sealed_launch(runs_dir, run_id, prepared=prepared)


def test_the_tracker_stage_applies_exactly_when_the_sync_command_would_accept_the_run(tmp_path):
    """The gate and the command have to agree: a stage that applies where `tracker-sync` refuses with 3
    blocks the run, and one that skips where the command would work drops the run's known-issue input.
    `cmd_tracker_sync` reads an absent `enabled` as disabled, so this reads it the same way.
    """
    runs_dir, run_id = _run(tmp_path)
    armed = runs_dir / run_id / "snapshot" / "target-spec.armed.json"

    _write(armed, {"name": "t", "tracker": {"enabled": True, "queries": []}})
    assert facts_mod.tracker_is_enabled(str(runs_dir), run_id) is True

    _write(armed, {"name": "t", "tracker": {"queries": []}})
    assert facts_mod.tracker_is_enabled(str(runs_dir), run_id) is False

    _write(armed, {"name": "t", "tracker": {"enabled": False}})
    assert facts_mod.tracker_is_enabled(str(runs_dir), run_id) is False

    _write(armed, {"name": "t"})
    assert facts_mod.tracker_is_enabled(str(runs_dir), run_id) is False


def test_the_tracker_status_is_the_one_the_sync_recorded(tmp_path):
    """`partial` and `failed` are degraded inputs the run records rather than an empty successful source,
    and an artifact that is absent answers with no status at all rather than with a passing one."""
    runs_dir, run_id = _run(tmp_path)
    issues = runs_dir / run_id / "artifacts" / "jira-known-issues.json"

    assert artifact_facts.tracker_status(str(runs_dir), run_id) is None

    _write(issues, {"status": "partial", "issues": []})
    assert artifact_facts.tracker_status(str(runs_dir), run_id) is TrackerSyncStatus.PARTIAL

    _write(issues, {"status": "complete", "issues": []})
    assert artifact_facts.tracker_status(str(runs_dir), run_id) is TrackerSyncStatus.COMPLETE

    # A word the sync never writes is a damaged artifact, not a degradation the run can name, so the
    # stage must read it as no status at all rather than pass on it.
    _write(issues, {"status": "mostly", "issues": []})
    assert artifact_facts.tracker_status(str(runs_dir), run_id) is None

    # Including the words that ARE in the vocabulary but belong to the plan rather than to the sync:
    # the field carries both, and a reader validating by membership of the whole type would read a
    # damaged artifact as a degradation the tracker stage may continue on.
    for plan_side in (TrackerSyncStatus.MISSING, TrackerSyncStatus.DISABLED):
        _write(issues, {"status": plan_side.value, "issues": []})
        assert artifact_facts.tracker_status(str(runs_dir), run_id) is None


@pytest.mark.parametrize(("rules", "depends_on", "needed"), [
    ("full", [], True),
    ("controlled-write", [{"target": "catalog"}], True),
    ("controlled-write", [], False),
    ("read-only", [], False),
])
def test_a_run_prepares_its_environment_when_its_rules_or_its_dependencies_call_for_it(
        tmp_path, rules, depends_on, needed):
    """Skipped, a production-tier target's checks would meet a dependency nobody prepared or explained."""
    runs_dir, run_id = _run(tmp_path)
    (runs_dir / run_id / "work").mkdir(exist_ok=True)
    _write(runs_dir / run_id / "work" / "launch.json", {"run_id": run_id, "prepared": {"env_rules": rules}})
    _write(runs_dir / run_id / "snapshot" / "resolved-target.json", {"target_name": "t", "depends_on": depends_on})

    assert facts_mod.needs_environment_preparation(str(runs_dir), run_id) is needed


def test_missing_accounts_are_read_from_the_immutable_launch_preparation(tmp_path):
    runs_dir, run_id = _run(tmp_path)
    work = runs_dir / run_id / "work"
    work.mkdir()
    _write_launch(runs_dir, run_id, {"auth": {
        "missing_account_refs": ["secondary-admin", "read-only-user"],
    }})

    assert facts_mod.missing_account_refs(str(runs_dir), run_id) == (
        "secondary-admin", "read-only-user")
    assert facts_mod.initial(str(runs_dir), run_id).missing_account_refs == (
        "secondary-admin", "read-only-user")

    _other_runs_dir, other_run_id = _run(tmp_path, "2026-08-20_qa_deep_no_missing_accounts")
    (runs_dir / other_run_id / "work").mkdir()
    _write_launch(runs_dir, other_run_id, {"auth": {"missing_account_refs": []}})
    assert facts_mod.initial(str(runs_dir), other_run_id).missing_account_refs == ()


def test_the_worklist_counts_separate_the_floor_from_the_rest_of_the_plan(tmp_path):
    """A plan with rows but no floor is a run whose required checks are missing, which the plan-build
    stage refuses; counting every row together would pass it on change-driven rows alone."""
    runs_dir, run_id = _run(tmp_path)

    facts = StageFacts(runs_dir=str(runs_dir), run_id=run_id)

    # Through the product's writer, whose key for `origin` is `from`.
    write_check_plan(runs_dir / run_id, change_driven=[{"id": "CHG-1", "status": "pending"}])
    facts_mod.record_plan_rows(facts, str(runs_dir), run_id)
    assert (facts.plan_rows, facts.floor_rows) == (1, 0)

    write_check_plan(
        runs_dir / run_id,
        [{"id": "AUTH", "status": "pending"}],
        explore=[{"id": "XPL-1", "status": "pending"}],
    )
    facts_mod.record_plan_rows(facts, str(runs_dir), run_id)
    assert (facts.plan_rows, facts.floor_rows) == (2, 1)


#: One value per field of `StageFacts`, none of them that field's default. A structure built from
#: this disagrees with a default-built one about everything, which is what lets a single assertion
#: below say exactly which half `refresh` moved.
_EVERY_FACT_CHANGED = {
    "runs_dir": "/runs",
    "run_id": "2026-08-20_qa_deep_after",
    "has_workflow_launch": True,
    "owes_research": False,
    "owes_required_checks": False,
    "owes_coverage": False,
    "durability_required": False,
    "has_tracker": True,
    "needs_environment_preparation": True,
    "needs_envelope": True,
    "missing_account_refs": ("secondary-admin",),
    "account_preconditions_ready": True,
    "scenario_stage_ids": ("phase-3-environment-preparation",),
    "changeset_built": True,
    "scenario_counts_surface": False,
    "tracker_status": "partial",
    "report_tracker_required": True,
    "coverage_current": False,
    "plan_rows": 7,
    "floor_rows": 3,
    "envelope_assembled": True,
    "run_report_published": True,
    "skill_growth": SkillGrowthOutcome.APPLIED,
    "teardown_complete": True,
    "phase_nine_closed": True,
}


def test_a_refresh_takes_the_artifact_facts_again_and_leaves_what_a_stage_recorded():
    """Artifact owners run partway through a dispatch, so the facts read before them go stale and
    `refresh` takes those again. What a stage recorded about its own work is held in nothing else, so
    taking it again would erase it, and the run's own identity must not move at all.

    The two structures disagree about every field, so the one assertion below sees a refresh that
    copied too much, too little, or the wrong half.
    """
    declared = {field.name for field in dataclasses.fields(StageFacts)}
    assert set(_EVERY_FACT_CHANGED) == declared, "every fact has to be held against the refresh"
    stale, fresh = StageFacts(), StageFacts(**_EVERY_FACT_CHANGED)
    assert all(getattr(stale, name) != getattr(fresh, name) for name in declared)

    stale.refresh(fresh)

    # Written out rather than derived from `ArtifactFacts`, which is what `refresh` itself iterates:
    # taken from there, moving a field between the two classes moves expectation and implementation
    # together and this stays green — and a misclassified fact is exactly what the split prevents.
    assert {name for name in declared if getattr(stale, name) == getattr(fresh, name)} == {
        "has_workflow_launch", "durability_required", "has_tracker",
        "needs_environment_preparation", "needs_envelope", "missing_account_refs",
        "report_tracker_required", "coverage_current", "owes_research",
        "owes_required_checks", "owes_coverage",
    }


def test_one_unreadable_value_in_a_launch_record_costs_that_value_and_nothing_else(tmp_path):
    """The refs admission recorded are read through the same model as every other launch field, and
    the chain `prepared.auth.missing_account_refs` → the fact → `phase-1-provision-accounts` is gated
    on that one tuple — the provisioning job and the stage that verifies it read the same value, so
    emptying it skips both and the run tests unauthenticated with nothing failing. A damaged value
    elsewhere in the document must therefore not reach it.

    One writer still builds this file by hand and the seal hashes whatever Phase 0 wrote, so a
    document written wrong seals and validates cleanly: this is reachable, not hypothetical.
    """
    runs_dir, run_id = _run(tmp_path, "2026-08-20_qa_deep_damaged")
    (runs_dir / run_id / "work").mkdir(parents=True)
    _write(runs_dir / run_id / "work" / "launch.json", {
        "version": "not a number", "mode": "attended", "scenario_inputs": "junk",
        "prepared": {"env_rules": "full", "auth": {"missing_account_refs": ["secondary-admin"]}},
    })

    assert facts_mod.missing_account_refs(str(runs_dir), run_id) == ("secondary-admin",)
    assert facts_mod.initial(str(runs_dir), run_id).missing_account_refs == ("secondary-admin",)
    assert facts_mod.needs_environment_preparation(str(runs_dir), run_id) is True
    assert facts_mod.launch_mode(str(runs_dir), run_id) == "attended"


def test_a_run_with_no_launch_mode_carries_an_empty_one_into_job_authority(tmp_path):
    """`launch_mode` answers `None` for a record naming no mode this engine knows, and the authority a
    job is minted with declares the field as text. Carried through unconverted, `None` reaches a typed
    string field and minting raises instead of handing the job an empty mode."""
    runs_dir = tmp_path / "runs"
    run_id = "2026-08-20_qa_deep_modeless"
    (runs_dir / run_id / "work").mkdir(parents=True)
    (runs_dir / run_id / "work" / "launch.json").write_text(json.dumps({"run_id": run_id}))

    assert facts_mod.launch_mode(str(runs_dir), run_id) is None
    assert facts_mod.authority(str(runs_dir), run_id).launch_mode == ""


def test_a_launch_field_declared_without_a_tolerant_type_is_a_refusal_the_cli_can_classify(tmp_path):
    """`WorkflowLaunch` is tolerant field by field, so no document reaches this. The backstop exists
    for a field added later without one, and it must refuse rather than answer an empty record: the
    readers below decide the run's tier and its engagement boundary, and the CLI's refusal table
    knows `UnreadableAuthority` but could not classify a bare `ValidationError`.
    """
    runs_dir, run_id = _run(tmp_path, "2026-08-20_qa_deep_intolerant")
    (runs_dir / run_id / "work").mkdir(parents=True)
    _write(runs_dir / run_id / "work" / "launch.json", {"version": 1, "mode": "attended"})

    class Intolerant(launch_models.WorkflowLaunch):
        strict: int = 0

    monkey = launch_models.WorkflowLaunch
    try:
        launch_models.WorkflowLaunch = Intolerant
        artifact_facts.WorkflowLaunch = Intolerant
        _write(runs_dir / run_id / "work" / "launch.json", {"strict": "not a number"})
        with pytest.raises(artifact_facts.UnreadableLaunch):
            artifact_facts.launch(str(runs_dir), run_id)
        with pytest.raises(facts_mod.UnreadableAuthority):
            facts_mod.authority(str(runs_dir), run_id)
    finally:
        launch_models.WorkflowLaunch = monkey
        artifact_facts.WorkflowLaunch = monkey


def test_a_launch_claiming_phase_zero_without_a_preparation_gets_the_narrow_authority(tmp_path):
    """`phase_0_prepared` alone does not make a launch an authority record: the branch exists to use
    the preparation the launch carries, and the blank authority below it is there to narrow what an
    unresolved launch may do. The model supplies a default `prepared`, so the presence of the key has
    to be asked for rather than inferred from the object.
    """
    runs_dir, run_id = _run(tmp_path, "2026-08-20_qa_deep_unprepared")
    (runs_dir / run_id / "work").mkdir(parents=True)
    _write_launch(runs_dir, run_id, {"env_rules": "full"})
    assert facts_mod.authority(str(runs_dir), run_id).env_rules == "full"

    _write(runs_dir / run_id / "work" / "launch.json", {
        "version": 1, "run_id": run_id, "mode": "attended", "phase_0_prepared": True,
    })

    narrow = facts_mod.authority(str(runs_dir), run_id)
    assert narrow.env_rules == ""
