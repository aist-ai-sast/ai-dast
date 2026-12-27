"""How the CLI registry composes one run's mechanical stages, and what each one records.

The dispatcher decides WHICH stage runs; this module is about the other half — that the callable a
handler names exists, that it calls the command it claims to, and that it writes the one fact its
postcondition reads. The two were one module, and a change to the registry's composition and a change
to dispatch decisions both edited it, with neither reader able to tell from the name that the other
lived there.
"""

import argparse
import json
import pathlib
import sys

import pytest
from dastlib import kernel, run_folder
from dastlib.cli import registry as registry_mod
from dastlib.credentials_store import absent_credentials
from dastlib.domain.artifact_models import TrackerSyncStatus
from dastlib.domain.plan_models import PHASES
from dastlib.domain.workflow_models import JobLedger, WorkflowJob
from dastlib.registry.targets import TargetSpec
from dastlib.run import skill_updates as skill_updates_mod
from dastlib.workflow import engine as engine_mod, handlers as handlers_mod
from dastlib.workflow.stage_facts import SkillGrowthOutcome
from dastlib.workflow.store import HostRefusal, JobConflict, WorkflowStore

from tests.conftest import (
    instance_layout,
    prepare_registry_run as _prepare_registry_run,
    registry_runtime as _registry_runtime,
    write_closer_evidence,
    write_closing_run,
    write_unreachable_object_run,
)
from tests.unit.test_workflow_dispatcher import (
    _armed,
    _write_plan,
)


def test_phase_one_refuses_an_empty_secret_until_the_credential_store_is_filled(tmp_path):
    from dastlib.cli import registry as registry_mod
    from dastlib.credentials_store import CredentialChanges, apply_credentials

    from tests.conftest import write_sealed_launch

    runtime = _registry_runtime(tmp_path)
    run_id = "account-preconditions"
    _prepare_registry_run(runtime, run_id)
    write_sealed_launch(runtime.layout.runs_dir, run_id, target="target",
                        prepared={"auth": {"missing_account_refs": ["customer@test"]}})
    credentials = tmp_path / "credentials.json"
    empty = {"email": "customer@example.test", "password": ""}
    credentials.write_text(json.dumps({"customer@test": empty}))
    runtime.settings.org["creds_path"] = str(credentials)
    callables, facts = registry_mod._stage_callables(runtime, run_id, "target")
    assert callables["account_preconditions"]() == 4
    assert facts.account_preconditions_ready is False
    apply_credentials(credentials, CredentialChanges(
        updates={"customer@test": {**empty, "password": "test-password"}}, expected={"customer@test": empty},
    ))
    assert callables["account_preconditions"]() == 0
    assert facts.account_preconditions_ready is True


def test_the_registry_supplies_exactly_the_callables_the_stages_name(tmp_path):
    """The registry builds the callables and the handler registry names the keys. A key on one side and
    not the other is a `KeyError` mid-walk with a held claim — which is how the row's own argument bug
    shipped — so this reads the real mapping rather than re-deriving one side from the other."""
    from dastlib.cli import registry as registry_mod

    runtime = _registry_runtime(tmp_path)
    callables, _facts = registry_mod._stage_callables(runtime, "2026-08-20_qa_deep_x", "x")

    assert set(callables) == set(handlers_mod.CALLABLE_NAMES) | {
        engine_mod.ANNOUNCE_PHASE,
        engine_mod.WAVE_BARRIER,
        # Not stages: the dispatch loop invokes these two itself rather than resolving a handler id.
        engine_mod.REFRESH_ARTIFACT_FACTS,
        engine_mod.RECONCILE_BACKLOG,
        engine_mod.WITHDRAW_REPORTS,
    }
    assert all(phase in PHASES for phase in {handler.phase for handler in handlers_mod.STAGES})


def test_an_engine_operation_named_like_a_stage_callable_is_refused_instead_of_replacing_it(
    monkeypatch, tmp_path
):
    """The two operations the dispatch loop performs itself are installed AFTER the wrapping that
    records a stage's run, so a stage whose `callable_name` equalled one of them would be replaced by
    the operation: the dispatcher would perform the wrong work, outside `run_operator` so the ledger
    carries no stage event, and then judge the replaced stage's postcondition anyway.
    """
    from dastlib.cli import registry as registry_mod, stage_callables as stage_callables_mod

    runtime = _registry_runtime(tmp_path)
    run_id = "2026-08-20_qa_deep_x"
    _prepare_registry_run(runtime, run_id)
    monkeypatch.setattr(stage_callables_mod.workflow_engine_mod, "REFRESH_ARTIFACT_FACTS", "teardown")

    with pytest.raises(ValueError, match="teardown"):
        registry_mod._stage_callables(runtime, run_id, "x")


def _tracker_run(tmp_path, *, mode="attended"):
    """A run whose scenario declares a tracker record, armed with a tracker-enabled spec."""
    runtime = _registry_runtime(tmp_path)
    run_id = "2026-08-20_qa_deep_x"
    _prepare_registry_run(runtime, run_id)
    runs_dir = pathlib.Path(runtime.layout.runs_dir)
    spec = TargetSpec.from_mapping({
        "name": "net", "description": "d", "component_type": "c", "product_family": "p",
        "scenario_type": "network", "tracker": {"enabled": True, "queries": []},
    })
    runtime.load_spec = lambda _name: spec
    # A real scenario is resolved here, so the builder reaches the scenario-command seams a minimal
    # composition root leaves off.
    runtime.open_connection = lambda *_a, **_k: None
    runtime.layout = instance_layout(tmp_path, target_specs_dir=tmp_path / "specs")
    runtime.settings.repos = {}
    _armed(runs_dir, run_id, spec.to_dict())
    (runs_dir / run_id / "work").mkdir(parents=True, exist_ok=True)
    (runs_dir / run_id / "work" / "launch.json").write_text(
        json.dumps({"version": 1, "run_id": run_id, "mode": mode, "prepared": {}}), encoding="utf-8"
    )
    return runtime, run_id, runs_dir


def test_the_facts_record_whether_this_run_s_report_work_owes_a_tracker_record(tmp_path):
    """`report_tracker_required` is read when the report queue is minted. Lost, the scheduler plans
    report work without the tracker-record output while the operator queue computes the requirement
    independently and shows it WITH one. It is true only for an ATTENDED run, so both directions are
    driven here — asserting the true one alone is satisfied by a constant."""
    from dastlib.cli import registry as registry_mod

    runtime, run_id, _runs_dir = _tracker_run(tmp_path)
    _callables, attended = registry_mod._stage_callables(runtime, run_id, "net")

    unattended_runtime, unattended_run, _ = _tracker_run(tmp_path / "unattended", mode="unattended")
    _unattended_callables, unattended = registry_mod._stage_callables(
        unattended_runtime, unattended_run, "net"
    )

    assert attended.report_tracker_required is True
    assert unattended.report_tracker_required is False


def test_a_refresh_does_not_erase_the_facts_no_stage_will_establish_again(tmp_path):
    """The per-phase refresh takes the artifact half and leaves the rest. Driven through the real
    operation, not through `StageFacts.refresh`, because the wipe that matters is written at this
    call site: `scenario_stage_ids` is established once when the builder resolves the scenario and by
    no stage ever again, and the refresh runs before `applies_to` selects each phase's stages. Erased,
    `phase-4-changeset` silently stops applying, a source-driven run never builds its change
    intelligence, and no postcondition fires — a stage that does not apply is not a stage that failed.
    """
    from dastlib.cli import registry as registry_mod

    runtime, run_id, runs_dir = _tracker_run(tmp_path)
    callables, facts = registry_mod._stage_callables(runtime, run_id, "net")
    # Every fact no stage establishes a second time, so a wipe of any of them is caught here.
    # `scenario_stage_ids` is settled once when the builder resolves the scenario; `teardown_complete`
    # and `phase_nine_closed` are settled by the stage that tore the run down and by nothing after it.
    recorded = {
        "scenario_stage_ids": ("phase-4-changeset",),
        "changeset_built": True,
        "plan_rows": 7,
        "floor_rows": 3,
        "teardown_complete": True,
        "phase_nine_closed": True,
    }
    for name, value in recorded.items():
        setattr(facts, name, value)
    assert facts.needs_envelope is False
    # An artifact fact that must move, so a refresh that became a no-op is caught by the same case.
    (runs_dir / run_id / "integration-context.json").write_text('{"request": "waiting"}', encoding="utf-8")

    callables[engine_mod.REFRESH_ARTIFACT_FACTS](facts)

    assert facts.needs_envelope is True, "the artifact half was not taken again"
    assert {name: getattr(facts, name) for name in recorded} == recorded


def test_an_export_that_wrote_nothing_does_not_inherit_an_earlier_attempt_s_envelope(monkeypatch, tmp_path):
    """`envelope_assembled` is the discriminator that lets a short delivery settle instead of stopping
    the run. Read as "a file exists at that address", a retry that refused BEFORE writing settles on the
    previous attempt's envelope — the stage reports it assembled something it did not."""
    from dastlib.cli import registry as registry_mod

    runtime = _registry_runtime(tmp_path)
    run_id = "2026-08-20_qa_deep_x"
    _prepare_registry_run(runtime, run_id)
    envelope = pathlib.Path(runtime.layout.runs_dir, run_id, "generic-aist-report.json")
    envelope.write_text(json.dumps({"type": "DAST", "findings": []}), encoding="utf-8")
    callables, facts = registry_mod._stage_callables(runtime, run_id, "")

    monkeypatch.setattr(registry_mod, "_run_export_findings", lambda _args, _runtime: 1)
    assert callables["export_findings"]() == 1
    assert facts.envelope_assembled is False

    def writes(_args, _runtime):
        envelope.write_text(json.dumps({"type": "DAST", "findings": [{"title": "t"}]}), encoding="utf-8")
        return 1

    monkeypatch.setattr(registry_mod, "_run_export_findings", writes)
    assert callables["export_findings"]() == 1
    assert facts.envelope_assembled is True


def test_the_publish_stage_tags_the_snapshot_with_this_run(monkeypatch, tmp_path):
    """Without `run=`, `cmd_sync` falls back to whatever run is armed, so a dispatcher-driven run's
    durable snapshot would carry another run's tag — the one thing that makes it findable again."""
    from dastlib.cli import registry as registry_mod

    seen = {}
    monkeypatch.setattr(registry_mod, "_run_publish", lambda args, _runtime: seen.update(vars(args)))
    monkeypatch.setattr(registry_mod, "_run_plan_build", lambda args, _runtime: seen.update(vars(args)))
    runtime = _registry_runtime(tmp_path)
    _prepare_registry_run(runtime, "2026-08-20_qa_deep_x")
    callables, _facts = registry_mod._stage_callables(runtime, "2026-08-20_qa_deep_x", "twostand")

    callables["publish"]()
    assert seen["run"] == "2026-08-20_qa_deep_x"
    assert seen["target"] == "twostand"


def test_workflow_next_resolves_target_from_the_run_and_refuses_an_override(monkeypatch, tmp_path, capsys):
    """The sealed launch names the run's target; a `--target` naming another product is refused before
    any stage runs, so a caller cannot drive one run's composition for a different target."""
    from dastlib.cli import registry as registry_mod
    from dastlib.run import driver_authority

    from tests.conftest import write_sealed_launch

    runtime = _registry_runtime(tmp_path)
    run_id = "2026-08-20_qa_deep_x"
    _prepare_registry_run(runtime, run_id)
    write_sealed_launch(runtime.layout.runs_dir, run_id, target="durable-target")
    monkeypatch.setattr(
        registry_mod.workflow_engine_mod,
        "advance",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("stage executed")),
    )

    lease = driver_authority.acquire(runtime.layout.project_root, run_id)
    assert lease is not None
    try:
        status = registry_mod._run_workflow_next(
            argparse.Namespace(
                run_id=run_id, target="other-target", mode="attended", closing=False, json=True,
                authority_fd=lease.fileno(),
            ),
            runtime,
        )
    finally:
        lease.close()

    assert status == 4
    assert "differs from run target 'durable-target'" in capsys.readouterr().err


def test_workflow_next_refuses_a_run_without_an_immutable_launch_mode(monkeypatch, tmp_path, capsys):
    """A workflow run with no admitted mode is malformed rather than inferred from nearby files."""
    from dastlib.cli import registry as registry_mod

    runtime = _registry_runtime(tmp_path)
    runtime.load_spec = lambda _name: argparse.Namespace(
        to_dict=lambda: {"name": "malformed-blackbox", "scenario_type": "blackbox"}
    )
    run_id = "2026-08-20_qa_deep_malformed-blackbox"
    _prepare_registry_run(runtime, run_id)
    run_dir = __import__("pathlib").Path(runtime.layout.runs_dir) / run_id
    (run_dir / "work").mkdir()
    (run_dir / "work" / "launch.json").write_text(
        json.dumps({"run_id": run_id, "target": "malformed-blackbox"}), encoding="utf-8"
    )
    monkeypatch.setattr(
        registry_mod.workflow_engine_mod,
        "advance",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("stage executed")),
    )

    from dastlib.run import driver_authority

    lease = driver_authority.acquire(runtime.layout.project_root, run_id)
    assert lease is not None
    try:
        status = registry_mod._run_workflow_next(
            argparse.Namespace(
                run_id=run_id, target="", mode="unattended", closing=False, json=True, authority_fd=lease.fileno()
            ),
            runtime,
        )
    finally:
        lease.close()

    captured = capsys.readouterr()
    assert status == 3
    # The driver reads its answer from stdout, and the operator's issue carries the reason it finds there.
    assert "has no complete Phase 0 launch authority" in json.loads(captured.out)["refusal"]
    assert "has no complete Phase 0 launch authority" in captured.err


@pytest.mark.parametrize(("refusal", "classification"), [
    (HostRefusal("the host could not end a command"), "infrastructure"),
    (JobConflict("the job is held"), "engine_defect"),
])
def test_a_refusal_says_whether_the_host_or_the_engine_needs_a_person(refusal, classification, capsys):
    status = registry_mod._workflow_refusal("workflow-next", "run-1", refusal, as_json=True)

    assert status == 4
    assert json.loads(capsys.readouterr().out)["classification"] == classification


def test_every_stage_callable_calls_the_command_it_names_and_records_what_it_learned(monkeypatch, tmp_path):
    """The key-set test proves a `KeyError` cannot happen mid-walk and nothing else: a callable that calls
    the wrong command, or forgets the fact its own postcondition reads, passes it. A `plan_build` that
    records no row count fails every run's `phase-4-plan-build`; a `record_coverage` that records the wrong
    fact passes a run that measured nothing."""
    from dastlib.cli import registry as registry_mod

    called = []
    for name in (
        "_run_selftest",
        "_run_tracker_sync",
        "_run_plan_build",
        "_run_reindex",
        "_run_audit",
        "_run_publish",
        "_run_export_findings",
        "_run_changeset",
    ):
        monkeypatch.setattr(
            registry_mod, name, (lambda label: lambda args, _runtime: called.append((label, vars(args))))(name)
        )
    monkeypatch.setattr(
        registry_mod.workflow_application_mod,
        "restore_and_prepare",
        lambda _runtime, run_id: called.append(("restore_and_prepare", {"run_id": run_id})),
    )
    monkeypatch.setattr(
        registry_mod.workflow_application_mod,
        "arm_snapshot",
        lambda _runtime, run_id: called.append(("arm_snapshot", {"run_id": run_id})),
    )
    monkeypatch.setattr(
        registry_mod.skill_updates_mod,
        "land",
        lambda **kwargs: (
            called.append(("skill_growth_apply", {"run_id": kwargs["run_id"]}))
            or skill_updates_mod.SkillGrowthResult(run_id=kwargs["run_id"])
        ),
    )
    runtime = _registry_runtime(tmp_path)
    run_id = "2026-08-20_qa_deep_x"
    _prepare_registry_run(runtime, run_id)
    # Every fact below is given a state whose value is NOT the field's default, so each assertion
    # measures what the stage recorded. Asserting a default would hold with the stage deleted.
    runs_dir = pathlib.Path(runtime.layout.runs_dir)
    _write_plan(runs_dir, run_id, {"floor": [{"id": "AUTH", "item": "a floor row"}],
                                   "explore": [{"id": "EXP", "item": "an explored row"}]})
    artifacts = runs_dir / run_id / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    (artifacts / "jira-known-issues.json").write_text(json.dumps({"status": "complete"}), encoding="utf-8")
    (artifacts / "change-intelligence.json").write_text(json.dumps({"changed": []}), encoding="utf-8")
    monkeypatch.setattr(
        registry_mod.plan_state_mod, "record_coverage",
        lambda *_args, **_kwargs: registry_mod.plan_state_mod.COUNTS_NO_SURFACE,
    )
    callables, facts = registry_mod._stage_callables(runtime, run_id, "acme-web")

    for name in handlers_mod.CALLABLE_NAMES:
        callables[name]()

    assert [label for label, _args in called] == [
        "restore_and_prepare",
        "arm_snapshot",
        "_run_selftest",
        "_run_changeset",
        "_run_tracker_sync",
        "_run_plan_build",
        "_run_export_findings",
        "_run_reindex",
        "_run_audit",
        "_run_publish",
        "skill_growth_apply",
    ]
    # Each fact its own postcondition reads, established by the stage that learned it. Every value
    # here differs from the field's default, so deleting the stage's record turns the line red.
    assert facts.scenario_counts_surface is False
    assert (facts.plan_rows, facts.floor_rows) == (2, 1)
    assert facts.tracker_status is TrackerSyncStatus.COMPLETE
    assert facts.changeset_built is True
    assert facts.account_preconditions_ready is True
    assert facts.skill_growth is SkillGrowthOutcome.APPLIED

    # The other side of the coverage write. The walk above pins `record_coverage` to the no-surface
    # return, so on its own it is satisfied by a stage that writes `False` whatever it measured —
    # which is the run that counts surface, records none, and passes its own postcondition.
    monkeypatch.setattr(
        registry_mod.plan_state_mod, "record_coverage", lambda *_args, **_kwargs: {"unit": "check", "analysed": 2}
    )
    callables["record_coverage"]()

    assert facts.scenario_counts_surface is True

    # The other direction for the two remaining one-sided facts. Asserting only the true one leaves
    # "the stage writes True whatever it read" alive, and for `changeset_built` that mutant is a run
    # whose drift was never computed passing its own postcondition.
    (artifacts / "change-intelligence.json").unlink()
    (artifacts / "jira-known-issues.json").write_text(json.dumps({"status": "partial"}), encoding="utf-8")
    callables["changeset"]()
    callables["tracker_sync"]()

    assert facts.changeset_built is False
    assert facts.tracker_status is TrackerSyncStatus.PARTIAL


def test_a_preserved_landing_is_a_settled_phase_the_postcondition_can_tell_apart(monkeypatch, tmp_path):
    """A run that preserved its growth has reached an outcome, and a different one from writing it.

    The stage may carry on past the reduced effect only where its postcondition can tell that case
    from no effect at all, so the fact it records is the outcome rather than a flag — and a run that
    wrote nothing must not read like a run that updated the corpus.
    """
    from dastlib.cli import registry as registry_mod

    runtime = _registry_runtime(tmp_path)
    run_id = "2026-08-20_qa_deep_x"
    _prepare_registry_run(runtime, run_id)
    monkeypatch.setattr(
        registry_mod.skill_updates_mod, "land",
        lambda **_kwargs: skill_updates_mod.SkillGrowthResult(
            run_id=run_id, skipped_reason="a proposed skill has uncommitted changes: x.md"),
    )
    callables, facts = registry_mod._stage_callables(runtime, run_id, "acme-web")

    assert callables["skill_growth_apply"]() == 0
    assert facts.skill_growth is SkillGrowthOutcome.PRESERVED
    settled = handlers_mod.HANDLERS_BY_ID["phase-9-skill-growth-proposal-finalize"].postcondition(
        None, facts)
    assert settled.ok is True and "preserved" in settled.detail


def test_audit_output_is_redacted_durable_and_never_leaks_to_protocol_stdout(monkeypatch, tmp_path, capsys):
    from dastlib.cli import registry as registry_mod

    runtime = _registry_runtime(tmp_path)
    run_id = "2026-08-20_qa_deep_x"
    _prepare_registry_run(runtime, run_id)
    monkeypatch.setattr(registry_mod, "_run_reindex", lambda _args, _runtime: 0)

    def failing_audit(_args, _runtime):
        print("FLOOR FAIL: AUTH has no verdict")
        print("FAIL: seq-gaps=4")
        print("probe token eyJabcdefg.abcdefgh.abcdefghij")
        raise SystemExit(1)

    monkeypatch.setattr(registry_mod, "_run_audit", failing_audit)
    callables, facts = registry_mod._stage_callables(runtime, run_id, "x")

    assert callables["reindex_and_audit"]() == 1

    assert capsys.readouterr().out == ""
    artifact = json.loads(
        (__import__("pathlib").Path(runtime.layout.runs_dir) / run_id / "artifacts" / "audit-result.json").read_text(
            encoding="utf-8"
        )
    )
    assert artifact["ok"] is False
    assert artifact["agent_fixes"] == ["FLOOR FAIL: AUTH has no verdict"]
    assert artifact["blockers"] == ["FAIL: seq-gaps=4"]
    assert "eyJabcdefg.abcdefgh.abcdefghij" not in json.dumps(artifact)
    events = WorkflowStore(runtime.layout.runs_dir).ledger(run_id).events
    audit_events = [event for event in events if event.message.startswith("audit:")]
    assert len(audit_events) == 3
    assert all(event.level == "WARN" for event in audit_events)


def test_every_existing_mechanical_stage_writes_its_output_to_aist_not_protocol_streams(monkeypatch, tmp_path, capsys):
    """The stage registry is the observability boundary for existing command handlers.

    A handler which still prints must not corrupt ``workflow-next --json`` or create a third operator-log
    source on the machine.  Until that handler accepts the event sink natively, both streams are copied to
    the durable, redacted run journal and suppressed at the process boundary.
    """
    from dastlib.cli import registry as registry_mod

    runtime = _registry_runtime(tmp_path)
    run_id = "2026-08-20_qa_deep_x"
    _prepare_registry_run(runtime, run_id)

    def noisy_selftest(_args, _runtime):
        print("selftest detail")
        print("selftest warning", file=sys.stderr)
        return 0

    monkeypatch.setattr(registry_mod, "_run_selftest", noisy_selftest)
    callables, _facts = registry_mod._stage_callables(runtime, run_id, "x")

    assert callables["selftest"]() == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""

    events = WorkflowStore(runtime.layout.runs_dir).ledger(run_id).events
    messages = [event.message for event in events if event.operation == "stage-progress"]
    assert "selftest: selftest detail" in messages
    assert "selftest: selftest warning" in messages
    assert {event.level for event in events if event.message == "selftest: selftest warning"} == {"WARN"}


def test_teardown_releases_a_run_whose_closer_could_not_reach_a_resource_and_tells_a_person(tmp_path):
    """The closer touched nothing it could not reach, so the run's cleanup holds and teardown completes —
    the run is delivered degraded, not failed — and the untouched resource is an operator action, which is
    what the finalizer reads that degradation from."""
    from dastlib import run_folder
    from dastlib.cli import registry as registry_mod
    from dastlib.domain.workflow_models import JobLedger, WorkflowJob
    from dastlib.run import operator_actions as operator_actions_mod

    runtime = _registry_runtime(tmp_path)
    run_id = "2026-08-20_qa_deep_unreachable"
    _prepare_registry_run(runtime, run_id)
    runs_dir = runtime.layout.runs_dir
    closer = engine_mod.SKILL_GROWTH_JOB
    write_unreachable_object_run(runs_dir, run_id, outcome="unverified", owner_account="333333333333")
    pathlib.Path(run_folder.workflow_jobs_file(runs_dir, run_id)).write_text(JobLedger(run_id=run_id, jobs=[
        WorkflowJob(job_id=closer, attempt=1, phase="9", status="completed"),
    ]).model_dump_json(), encoding="utf-8")
    callables, facts = registry_mod._stage_callables(runtime, run_id, "acme-web")

    status = callables["teardown"]()

    assert (status, facts.teardown_complete) == (0, True)
    issues = operator_actions_mod.records(runs_dir, run_id)
    assert [(row["classification"], row["impact"], row["job_id"]) for row in issues] == [
        ("authority_required", "cleanup", closer),
    ]
    assert "upload:object" in issues[0]["action_summary"]
    # The organisation here declares no AWS profile, so the person is told which account needs access
    # rather than sent to a login that cannot reach it.
    assert "AWS account 333333333333, which no declared AWS profile is known to reach" in issues[0]["action_summary"]


@pytest.mark.parametrize(("store_readable", "closed", "last_attempt"),
                         [(True, True, 1), (False, True, 1), (True, False, 1), (True, False, 2)],
                         ids=["closed", "unreadable-store", "another-removal-failed", "retry-lost-its-session"])
def test_teardown_frees_the_credential_key_of_an_account_the_closer_removed(
    tmp_path, store_readable, closed, last_attempt,
):
    """The next run then provisions an account that works. Only a key the target declares is touched, a store
    that cannot be written leaves the cleanup standing and hands a person the stale key, and a close that
    failed over another resource still frees the account it did remove, also when a later attempt ended
    without an answer of its own."""
    from dastlib.run import operator_actions as operator_actions_mod

    runtime = _registry_runtime(tmp_path)
    run_id = "2026-08-20_qa_deep_removed_account"
    _prepare_registry_run(runtime, run_id)
    runs_dir = runtime.layout.runs_dir
    names = ("customer@test", "undeclared@test")
    outcomes = {name: ("account", "cleaned") for name in names}
    if not closed:
        outcomes["upload:object"] = ("object", "failed")
    write_closing_run(
        runs_dir, run_id, env_rules="full",
        runbook={"resources": [{
            "resource": name, "resource_id": f"id-{name}", "kind": kind, "status": "ready",
            "created_this_run": True, "ownership_marker": "run-marker",
        } for name, (kind, _outcome) in outcomes.items()]},
        cleanup={"resources": [{
            "resource": name, "resource_id": f"id-{name}", "ownership_verified": True, "outcome": outcome,
            "evidence_seqs": [1],
        } for name, (_kind, outcome) in outcomes.items()]},
    )
    write_closer_evidence(runs_dir, run_id)
    kernel.jdump(run_folder.resolved_target_file(runs_dir, run_id), {"account_refs": ["customer@test"]})
    kernel.jdump(run_folder.workflow_jobs_file(runs_dir, run_id), JobLedger(run_id=run_id, jobs=[
        WorkflowJob(job_id=engine_mod.SKILL_GROWTH_JOB, attempt=last_attempt, phase="9",
                    status="completed" if closed else "failed"),
    ]).model_dump(mode="json"))
    held = {name: {"secret": f"secret-of-{name}"} for name in names}
    credentials = tmp_path / "credentials.json"
    credentials.write_text(json.dumps(held) if store_readable else "{")
    runtime.settings.org["creds_path"] = str(credentials)
    callables, facts = registry_mod._stage_callables(runtime, run_id, "acme-web")

    assert (callables["teardown"](), facts.teardown_complete) == ((0, True) if closed else (4, False))

    if store_readable:
        assert absent_credentials(names, credentials)[0] == ("customer@test",)
    else:
        assert credentials.read_text() == "{"
        (owed,) = operator_actions_mod.records(runs_dir, run_id)
        assert owed["impact"] == "cleanup" and "customer@test" in owed["action_summary"]
        assert "undeclared@test" not in owed["action_summary"]


def test_teardown_hands_each_unreachable_resource_to_a_person_as_its_own_action(tmp_path):
    """The closer describes every object in one unreachable bucket in the same words, so the resource is
    the only thing telling the hand-offs apart. Folded into one action, every object after the first is
    never handed to anyone and stays standing in an account nobody was told about."""
    from dastlib import run_folder
    from dastlib.cli import registry as registry_mod
    from dastlib.domain.workflow_models import JobLedger, WorkflowJob
    from dastlib.run import operator_actions as operator_actions_mod

    runtime = _registry_runtime(tmp_path)
    run_id = "2026-08-20_qa_deep_two_unreachable"
    _prepare_registry_run(runtime, run_id)
    runs_dir = runtime.layout.runs_dir
    write_unreachable_object_run(runs_dir, run_id, outcome="unverified", objects=("first", "second"))
    pathlib.Path(run_folder.workflow_jobs_file(runs_dir, run_id)).write_text(JobLedger(run_id=run_id, jobs=[
        WorkflowJob(job_id=engine_mod.SKILL_GROWTH_JOB, attempt=1, phase="9", status="completed"),
    ]).model_dump_json(), encoding="utf-8")
    callables, facts = registry_mod._stage_callables(runtime, run_id, "acme-web")

    assert (callables["teardown"](), facts.teardown_complete) == (0, True)
    summaries = [row["action_summary"] for row in operator_actions_mod.records(runs_dir, run_id)]
    assert len(summaries) == 2, summaries
    assert ["upload:first" in summaries[0], "upload:second" in summaries[1]] == [True, True], summaries
