"""The one launch application service shared by attended and unattended adapters."""

import dataclasses
import datetime
import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from dastlib import aist_export, kernel, run_folder, secret_scrub, source_pin, stand_selection
from dastlib.cli import stage_callables
from dastlib.domain import plan_models, workflow_models
from dastlib.domain.integration_context import IntegrationContext
from dastlib.domain.workflow_models import WorkflowJob
from dastlib.registry.target_spec import TargetSpec
from dastlib.run import host_release as host_release_mod, snapshot_runtime, snapshot_sources
from dastlib.run.connection import ConnectionChange
from dastlib.scenarios import base as scenario_base, fixed_host
from dastlib.stand_selection import CandidateExclusion, CandidateExclusionCode
from dastlib.store import sync_restore
from dastlib.workflow import (
    application,
    engine,
    facts,
    gates,
    handlers,
    stage_execution,
    store as workflow_store,
)
from dastlib.workflow.engine_models import ENGINE_CLAIMANT, WaitReason
from dastlib.workflow.stage_facts import SkillGrowthOutcome, StageFacts

from tests.conftest import instance_layout, write_closer_evidence, write_closing_run
from tests.helpers.aws_cli import expired_sso_sessions

source_scenario = application.scenarios_registry_mod.resolve("source-driven")


def _raised(mode):
    """A connection that came up."""
    return ConnectionChange(mode=mode, ok=True, detail=f"{mode} ready")


def _dropped(mode):
    """A connection that went down."""
    return ConnectionChange(mode=mode, ok=True, detail=f"{mode} dropped")


class _Spec:
    name = "fixed"
    bundle = None
    directory = ""

    def to_dict(self):
        return {"name": self.name, "scenario_type": "fourth"}

    def capabilities(self, *args, **kwargs):
        del args, kwargs
        return SimpleNamespace(has_prod_tier=False)


class _Scenario:
    scenario_type = "fourth"

    def __init__(self):
        self.prepared = 0

    def prepare_launch(self, spec, **kwargs):
        del spec, kwargs
        self.prepared += 1
        return scenario_base.LaunchPreparation(hosts=("fixed.example",))

    def prepare_restored(self, spec, **kwargs):
        del spec
        return kwargs["launch"]

    def steps(self):
        return ()

    def gates(self):
        return ()

    def authorization_spec_paths(self):
        return ()

    def audit_requirements(self):
        return scenario_base.AuditRequirements(prod_validation=False)

    def launch_requirements(self):
        return scenario_base.LaunchRequirements.of()

    # A deployed-product shape: its floor is the one the spec declares for the tier.
    declared_floor = staticmethod(fixed_host.declared_floor)
    declared_menu = staticmethod(fixed_host.declared_menu)


def _runtime(tmp_path):
    layout = instance_layout(tmp_path)
    settings = SimpleNamespace(layout=layout, org={}, repos={})
    spec = _Spec()
    runtime = SimpleNamespace(
        layout=layout,
        settings=settings,
        load_spec=lambda _name: spec,
        load_valid_spec=lambda _name: spec,
        history_db=lambda: SimpleNamespace(),
        open_connection=lambda: None,
    )
    runtime.for_run = lambda _run_id: runtime
    return runtime


def _prepared():
    return {
        "target": "fixed",
        "scenario_type": "fourth",
        "capabilities": {},
        "tier": "test",
        "env_rules": "full",
        "target_host": "fixed.example",
        "addresses": {"site": "fixed.example"},
        "aws_profile": "",
        "stands": [],
        "stand": "",
        "run_type": "deep",
        "run_type_basis": "override",
        "floor": {"count": 1, "ids": ["FIXED"]},
        "explore": {"count": 0, "ids": []},
        "auth": {"methods": [], "credentials_store": "read", "missing_account_refs": []},
        "operator_gates": [],
    }


def test_attended_stand_menu_recommends_the_freshest_deployed_candidate(monkeypatch):
    """The operator chooses, but the menu must compare the deployments of the declared stands rather than
    one repository's latest image or an arbitrary list order."""
    from dastlib.run import snapshot_aws, snapshot_runtime

    spec = TargetSpec.from_mapping({
        "name": "probe",
        "scenario_type": "blackbox",
        "environments": {
            "default_tier": "test",
            "test": {"aws_profile": "probe-test", "stands": ["qa", "qa2"]},
            "aws_discovery": {"regions": ["us-east-1"], "version_service": "api"},
        },
    })
    contexts = {
        "qa": snapshot_runtime.target_context_models_mod.AwsDeploymentContext(
            version="1.8.0", started_at="2026-08-20T10:00:00Z",
        ),
        "qa2": snapshot_runtime.target_context_models_mod.AwsDeploymentContext(
            version="1.9.0", started_at="2026-08-23T10:00:00Z",
        ),
    }
    monkeypatch.setattr(
        snapshot_runtime,
        "aws_context_for_target",
        lambda stand, _discovery, _environment: ("probe-test", contexts[stand]),
    )
    monkeypatch.setattr(snapshot_aws, "discover_aws_account_id", lambda _profile: "123456789")

    rows = snapshot_runtime.describe_aws_stands(spec, ["qa", "qa2"])

    assert [row.model_dump() for row in rows] == [
        {"stand": "qa", "version": "1.8.0", "deployed_at": "2026-08-20T10:00:00Z", "suggested": False},
        {"stand": "qa2", "version": "1.9.0", "deployed_at": "2026-08-23T10:00:00Z", "suggested": True},
    ]


def test_aws_backed_blackbox_waits_for_its_session_gate_before_showing_stands(tmp_path, monkeypatch):
    """An expired AWS session is an operator/policy decision, not an all-unavailable stand menu."""
    from dastlib.run import snapshot_aws

    runtime = _runtime(tmp_path)
    spec = SimpleNamespace(
        environments={
            "default_tier": "test",
            "test": {"aws_profile": "probe-test", "stands": ["qa", "qa2"]},
            "aws_discovery": {"regions": ["us-east-1"], "version_service": "api"},
        },
        to_dict=lambda: {"name": "fixed", "scenario_type": "blackbox"},
        default_tier=lambda: "test",
        capabilities=lambda *_args, **_kwargs: SimpleNamespace(has_prod_tier=False),
    )
    runtime.load_spec = lambda _name: spec
    runtime.load_valid_spec = lambda _name: spec
    prepared = _prepared() | {
        "scenario_type": "blackbox",
        "aws_profile": "probe-test",
        "stands": ["qa", "qa2"],
    }
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: prepared)
    monkeypatch.setattr(snapshot_aws, "discover_aws_account_id", lambda _profile: "")
    monkeypatch.setattr(
        application.connection_mod, "raise_connection", _raised
    )
    monkeypatch.setattr(
        application.connection_mod, "drop_connection", _dropped
    )

    waiting = application.bootstrap(
        runtime,
        application.BootstrapRequest(target="fixed", mode="attended", connection="direct"),
    )

    assert waiting.kind == "WAIT_GATE"
    assert waiting.gate == "blackbox:aws-sso-login"
    assert "gate-degraded" in waiting.reasons[0]


def test_an_attended_run_s_connection_answer_is_credited_to_its_operator_not_its_policy(tmp_path, monkeypatch):
    """`answer_source` is read from the run record, the report and the integrator log, so it decides who
    is said to have authorised the connection this run tests under.

    A gateway-launched attended run carries a registered policy, so the policy's presence cannot be
    what classifies the answer: the person who picked the connection is the operator, and crediting the
    integrator attributes an authority it never exercised.
    """
    from dastlib.run import snapshot_aws
    from dastlib.workflow import gates

    runtime = _runtime(tmp_path)
    run_id = "2026-08-20_qa_deep_credited"
    Path(runtime.layout.runs_dir, run_id).mkdir(parents=True)
    Path(run_folder.integration_context_file(runtime.layout.runs_dir, run_id)).write_text(
        json.dumps({"autonomous_policy": {"connection": {"mode": "direct", "on_failure": "abort"}}}),
        encoding="utf-8",
    )
    spec = SimpleNamespace(
        environments={"default_tier": "test", "test": {"stands": ["qa"]}},
        to_dict=lambda: {"name": "fixed", "scenario_type": "blackbox"},
        default_tier=lambda: "test",
        capabilities=lambda *_args, **_kwargs: SimpleNamespace(has_prod_tier=False),
    )
    runtime.load_spec = lambda _name: spec
    runtime.load_valid_spec = lambda _name: spec
    monkeypatch.setattr(
        application.run_prep_mod, "prepare",
        lambda *args, **kwargs: _prepared() | {"scenario_type": "blackbox", "stands": ["qa"]},
    )
    monkeypatch.setattr(snapshot_aws, "discover_aws_account_id", lambda _profile: "")
    monkeypatch.setattr(
        application.connection_mod, "raise_connection", _raised
    )
    monkeypatch.setattr(
        application.connection_mod, "drop_connection", _dropped
    )

    application.bootstrap(
        runtime,
        application.BootstrapRequest(
            run_id=run_id, target="fixed", mode="attended", stand="qa", connection="direct"),
    )

    recorded = gates.answers(runtime.layout.runs_dir, run_id)
    assert recorded["connection"]["answer_source"] == "operator", recorded


def test_dynamic_stand_resolution_admits_the_branch_trigger_aist_sends_and_persists_its_result(tmp_path, monkeypatch):
    """AIST triggers by the CI's git ref, in practice a branch. A run of a source-based target resolves
    its stand from that ref by ranking each stand's deployed commit against it, and persists the exact
    resolution — the ref's own shape decides nothing."""
    from dastlib import stand_resolution

    runtime = _runtime(tmp_path)
    spec = SimpleNamespace(
        to_dict=lambda: {
            "name": "fixed",
            "scenario_type": "source-driven",
            "sources": [{"repo": "source", "branch": "main"}],
        }
    )
    monkeypatch.setattr(source_scenario.targets_mod, "integration_dynamic_config", lambda _spec: object())
    monkeypatch.setattr(source_scenario.targets_mod, "integration_eligibility_policy", lambda _spec, **_: object())
    calls = []
    selection = SimpleNamespace(
        to_wire=lambda: {"stand_id": "qa-2", "relation": "ancestor", "distance": 4},
        trigger_resolution=SimpleNamespace(
            to_wire=lambda: {
                "type": "GIT_BRANCH",
                "ref": "develop",
                "resolved_commit": "a" * 40,
                "resolved_at": "2026-08-24T00:00:00Z",
            }
        ),
        winner=SimpleNamespace(source_commits={"source": "a" * 40}),
        exclusions=(CandidateExclusion("qa-1", CandidateExclusionCode.DIVERGENT, "git relation is divergent"),),
    )
    monkeypatch.setattr(
        stand_resolution,
        "resolve_stand_for_trigger",
        lambda *args, **kwargs: calls.append((args, kwargs)) or selection,
    )
    context = IntegrationContext(
        selected_stand={"mode": "dynamic"},
        trigger={"repository_key": "source", "type": "GIT_BRANCH", "ref": "develop"},
    )

    result = application._resolve_dynamic_stand(runtime, "fixed", context, "run-1", spec=spec)

    assert result["selected_stand"]["stand_id"] == "qa-2"
    assert result["selected_stand"]["relation"] == "ancestor"
    # Why the other stand lost travels with the resolution: the contract promises a reader that reason.
    assert result["excluded_stands"] == [
        {"stand_id": "qa-1", "code": "DIVERGENT", "detail": "git relation is divergent"}]
    assert result["source_commits"] == {"source": "a" * 40}
    assert result["trigger_resolution"]["resolved_commit"] == "a" * 40
    assert len(calls) == 1

    resumed = application._resolve_dynamic_stand(
        runtime, "fixed", context, "run-1", spec=spec, recorded=result)

    assert resumed == result
    assert len(calls) == 1, "resume must reuse the frozen live resolution without querying inventory"


def test_the_exporter_reads_the_stand_selection_where_the_launcher_writes_it(tmp_path):
    """One span across the launch record, so its two hardcoded key names cannot drift apart: the real
    writer persists the resolution and the real reader finds it on disk."""
    from dastlib import aist_export as aist_export_mod

    runtime = _runtime(tmp_path)
    resolution = {
        "selected_stand": {
            "stand_id": "qa-2", "relation": "divergent", "distance": None,
            "fallback": "default-branch-freshest",
        },
        "trigger_resolution": None,
        "source_commits": {"source": "a" * 40},
        "excluded_stands": [],
    }

    application._initialise_run(
        runtime, "run-span", _prepared(), _Spec(),
        mode="unattended", host_resolution=resolution,
    )
    launch = kernel.jload(run_folder.workflow_launch_file(runtime.layout.runs_dir, "run-span"), {})

    assert aist_export_mod._ranked_stand_selection(launch) == resolution["selected_stand"]


def test_dynamic_stand_resolver_refusal_is_a_named_bootstrap_failure(tmp_path, monkeypatch):
    from dastlib import stand_resolution
    from dastlib.stand_selection import CandidateExclusionCode, StandSelectionError

    runtime = _runtime(tmp_path)
    spec = SimpleNamespace(
        to_dict=lambda: {
            "name": "fixed",
            "scenario_type": "source-driven",
            "sources": [{"repo": "source", "branch": "main"}],
        }
    )
    context = IntegrationContext(
        selected_stand={"mode": "dynamic"},
        trigger={"repository_key": "source", "type": "GIT_BRANCH", "ref": "develop"},
    )
    monkeypatch.setattr(source_scenario.targets_mod, "integration_dynamic_config", lambda _spec: object())
    monkeypatch.setattr(source_scenario.targets_mod, "integration_eligibility_policy", lambda _spec, **_: object())
    monkeypatch.setattr(
        stand_resolution,
        "resolve_stand_for_trigger",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            StandSelectionError(CandidateExclusionCode.NO_ELIGIBLE_STAND, ())
        ),
    )

    with pytest.raises(application.BootstrapRefused, match="live stand resolution failed"):
        application._resolve_dynamic_stand(runtime, "fixed", context, "run-1", spec=spec)


def test_attended_bootstrap_returns_a_real_gate_and_resumes_the_same_prearmed_run(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    scenario = _Scenario()
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: scenario)
    monkeypatch.setattr(
        application.connection_mod, "raise_connection", _raised
    )

    waiting = application.bootstrap(runtime, application.BootstrapRequest(target="fixed", mode="attended"))

    assert waiting.kind == "WAIT_GATE"
    assert waiting.gate == "connection"
    assert waiting.run_id
    assert scenario.prepared == 0
    state = kernel.jload(run_folder.run_state_file(runtime.layout.runs_dir, waiting.run_id), {})
    assert state["phase"] == "0"
    assert run_folder.armed_target_spec(runtime.layout.runs_dir, waiting.run_id) == {}

    gates.record_answer(runtime.layout.runs_dir, waiting.run_id, "connection", answer="direct", source="operator")
    ready = application.bootstrap(
        runtime,
        application.BootstrapRequest(run_id=waiting.run_id, mode=""),
    )

    assert ready.kind == "READY"
    assert ready.run_id == waiting.run_id
    assert scenario.prepared == 1
    launch = kernel.jload(run_folder.workflow_launch_file(runtime.layout.runs_dir, waiting.run_id), {})
    assert launch["phase_0_prepared"] is True
    assert launch["hosts"] == ["fixed.example"]
    assert run_folder.armed_target_spec(runtime.layout.runs_dir, waiting.run_id) == {}

    sealed_launch = dict(launch)
    resumed = application.bootstrap(
        runtime,
        application.BootstrapRequest(run_id=waiting.run_id, mode="attended"),
    )
    assert resumed.kind == "READY" and resumed.resumed is True
    assert kernel.jload(run_folder.workflow_launch_file(runtime.layout.runs_dir, waiting.run_id), {}) == sealed_launch

    launch["note"] = "agent changed admitted authority"
    kernel.jdump(run_folder.workflow_launch_file(runtime.layout.runs_dir, waiting.run_id), launch)
    with pytest.raises(application.BootstrapRefused, match="authority changed"):
        application.bootstrap(
            runtime,
            application.BootstrapRequest(run_id=waiting.run_id, mode="attended"),
        )


#: A spec of a REGISTERED scenario, which is what makes the resume path below non-vacuous: the frozen
#: payload's `scenario_type` is what decides whether `_validated_launch_spec` resolves a spec model at
#: all, and an unregistered one takes an escape branch that never validates the frozen copy.
_REGISTERED_SCENARIO_SPEC = {
    "name": "fixed",
    "description": "a deployed product described by operator-supplied facts",
    "component_type": "spa-frontend",
    "product_family": "fixed",
    "scenario_type": "blackbox",
    "environments": {
        "default_tier": "live",
        "live": {"rules": "read-only", "addresses": {"site": "https://fixed.example"}},
    },
    "assets": [
        {"id": "site",
         "required_checks": [{"id": "BASELINE", "skill": "web-vuln-hunter", "scope": "the deployed site"}]},
    ],
}


def test_resuming_a_run_of_a_registered_scenario_prepares_from_its_frozen_spec(tmp_path, monkeypatch):
    """Resume reaches Phase-0 preparation, which reads the frozen spec through the registry interface.

    `run_prep.prepare` is deliberately NOT substituted here: it is the first consumer of whatever the
    frozen spec resolves to, and substituting it is what let a spec object with none of that interface
    reach it unnoticed.
    """
    runtime, waiting = _armed_launch(tmp_path, monkeypatch)
    assert waiting.kind == "WAIT_GATE" and waiting.gate == "connection"

    ready = _resume_launch(runtime, waiting)

    assert ready.kind == "READY"
    assert ready.preparation["scenario_type"] == "blackbox"
    assert ready.preparation["floor"]["ids"] == ["BASELINE"]
    assert ready.preparation["target_host"] == "https://fixed.example"
    frozen = kernel.jload(
        run_folder.workflow_launch_spec_file(runtime.layout.runs_dir, waiting.run_id), {})
    assert frozen == _REGISTERED_SCENARIO_SPEC


def test_the_driver_writing_its_execution_policy_does_not_invalidate_a_sealed_launch(tmp_path, monkeypatch):
    """The attended flow bootstraps to READY, then the driver writes `integration-context.json` and
    bootstraps again. That second call must not alter the launch the first one sealed, or `workflow-next`
    refuses the run for authority drift and Phase 0 can never complete.
    """
    from dastlib.workflow import launch_authority as launch_authority_mod

    runtime, waiting = _armed_launch(tmp_path, monkeypatch)
    assert _resume_launch(runtime, waiting).kind == "READY"

    # What the host driver does before its own bootstrap: record the session-pool limit in the one
    # per-run parameter store.
    kernel.jdump(
        run_folder.integration_context_file(runtime.layout.runs_dir, waiting.run_id),
        {"execution_policy": {"session_capacity": 5}},
    )
    resumed = application.bootstrap(
        runtime, application.BootstrapRequest(run_id=waiting.run_id, mode="attended"))

    assert resumed.kind == "READY"
    # The gate every later phase passes through: the launch on disk still is the one that was sealed.
    launch_authority_mod.validate(
        runtime.layout.runs_dir, waiting.run_id, database_path=runtime.layout.database_path)


def test_a_run_folder_carries_the_mode_both_writing_uids_need(tmp_path, monkeypatch):
    """Two uids write into a run tree — its creator and the host runner — sharing only its group.

    Whichever launch mode created the folder, the group has to reach everything inside it, or the other
    side's work is refused: a durability push or a reindex stops on the one folder it cannot read, and
    that is where the failure appears rather than at creation.

    The bits are named rather than compared against the module's own constant, which cannot fail; and the
    umask is hostile for the duration, because carrying the group in spite of one is what the explicit
    chmod is for. The third creator, reserved-v2, is covered against the real launch call in
    `tests/unit/test_run_supervisor.py`.
    """
    import stat as stat_mod

    from dastlib import host_run_spool

    mode = stat_mod.S_ISGID | stat_mod.S_IRWXU | stat_mod.S_IRWXG
    previous_umask = os.umask(0o077)
    try:
        # The gateway drop, which publishes a run for the host runner to pick up.
        spool_root = tmp_path / "spool"
        spool_root.mkdir()
        published = host_run_spool.write_launch_request(
            str(spool_root), "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6", target="fixed",
            created_at="2026-09-08T00:00:00")
        assert os.stat(os.path.dirname(published)).st_mode & 0o7777 == mode, (
            "a run published for the host runner is not readable by the uid that runs it")

        # An attended run arming itself through the application service.
        runtime, waiting = _armed_launch(tmp_path, monkeypatch)
        armed = run_folder.run_dir(runtime.layout.runs_dir, waiting.run_id)
        assert os.stat(armed).st_mode & 0o7777 == mode, (
            "an attended run's folder is not readable by the host runner's uid")
    finally:
        os.umask(previous_umask)


def test_attaching_to_a_run_folder_another_uid_owns_does_not_fail_the_command(tmp_path, monkeypatch):
    """Every `dast` command on a run reaches this helper, and in the two-uid deployment the folder was
    made by the other one. `chmod` succeeds for the owner alone, so tightening it there is the `EPERM`
    that turned every driver attach into a failed run.
    """
    directory = str(tmp_path / "runs" / "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6")
    os.makedirs(directory)
    os.chmod(directory, 0o755)
    attempted = []
    monkeypatch.setattr(run_folder.os, "geteuid", lambda: os.stat(directory).st_uid + 1)
    monkeypatch.setattr(
        run_folder.os, "chmod", lambda *args, **kwargs: attempted.append(args))

    assert run_folder.create_run_directory(directory) == directory
    assert attempted == [], "another uid's folder must not be chmod'd — that is the EPERM"
    assert os.stat(directory).st_mode & 0o7777 == 0o755, "another uid's folder must be left as it is"


def test_a_run_folder_predating_the_shared_mode_is_tightened_when_this_uid_owns_it(tmp_path):
    """The 0755 folders an older engine left carry a run's evidence and recovered PII on a host that by
    design has a second uid, so the first command to touch one repairs it."""
    directory = str(tmp_path / "runs" / "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7")
    os.makedirs(directory)
    os.chmod(directory, 0o755)

    run_folder.create_run_directory(directory)

    assert os.stat(directory).st_mode & 0o7777 == 0o2770


def test_a_run_path_that_is_not_a_directory_is_refused_rather_than_returned(tmp_path):
    """`makedirs` raises `FileExistsError` for a file at the path too, so returning it would hand a run
    a location nothing can be written into."""
    directory = tmp_path / "runs" / "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9"
    directory.parent.mkdir(parents=True)
    directory.write_text("not a run", encoding="utf-8")

    with pytest.raises(run_folder.RunDirectoryUnshared) as refused:
        run_folder.create_run_directory(str(directory))
    assert "is not a directory" in str(refused.value)


def test_an_owned_run_folder_whose_repair_did_not_take_is_refused(tmp_path, monkeypatch):
    """The repair's answer is not discarded: a folder this uid owns whose `chmod` did not carry the
    group is the same deployment fault the created branch refuses, so it refuses here too."""
    directory = str(tmp_path / "runs" / "e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0")
    os.makedirs(directory)
    os.chmod(directory, 0o755)
    monkeypatch.setattr(run_folder.os, "chmod", lambda *_args, **_kwargs: None)

    with pytest.raises(run_folder.RunDirectoryUnshared):
        run_folder.create_run_directory(directory)


def test_a_new_run_folder_whose_group_did_not_land_is_refused_at_its_cause(tmp_path, monkeypatch):
    """POSIX drops setgid silently for a caller outside the group the runs root is owned by. The bits
    then read as set while the sharing is absent, and the cost lands hours later on a durability push
    or a reindex refusing this one folder — so creation refuses instead.
    """
    directory = str(tmp_path / "runs" / "c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8")
    monkeypatch.setattr(run_folder.os, "chmod", lambda *_args, **_kwargs: None)

    with pytest.raises(run_folder.RunDirectoryUnshared) as refused:
        run_folder.create_run_directory(directory)
    assert "the other uid cannot write this directory" in str(refused.value)


def test_a_launch_recording_the_older_spelling_of_nothing_resolved_still_resumes(
        tmp_path, monkeypatch):
    """A run created before this engine records nothing-resolved as a mapping of empty values.

    Resuming it must reach READY: nothing about the run changed, only how the absence is written down.
    Comparing the two spellings directly refuses such a run at every retry, permanently, which is the
    same authority refusal this guard exists to prevent. The document is edited before the connection
    gate is answered, because the launch is sealed only once Phase 0 preparation completes.
    """
    runtime, waiting = _armed_launch(tmp_path, monkeypatch)
    assert waiting.kind == "WAIT_GATE"
    launch_path = run_folder.workflow_launch_file(runtime.layout.runs_dir, waiting.run_id)
    launch = kernel.jload(launch_path, {})
    launch["host_resolution"] = {
        "selected_stand": {}, "trigger_resolution": None, "source_commits": {}}
    kernel.jdump(launch_path, launch)

    ready = _resume_launch(runtime, waiting)

    assert ready.kind == "READY", "a run recording the older spelling was refused as authority drift"
    assert kernel.jload(launch_path, {})["host_resolution"] == {
        "selected_stand": {}, "trigger_resolution": None, "source_commits": {}}, (
        "the older spelling was rewritten instead of merely being read as equal")


def test_a_launch_document_with_no_host_resolution_refuses_by_naming_what_is_observable(
        tmp_path, monkeypatch):
    """The refusal an operator acts on must not claim a change when nothing changed.

    A document with no such field records no resolution, so "host resolution cannot change" sends its
    reader hunting for what moved. What is observable is that the field is missing and this run resolves
    a host, and the action either way is to relaunch rather than resume.
    """
    monkeypatch.setattr(
        application, "_resolve_dynamic_stand",
        lambda *_a, **_k: {"selected_stand": {"mode": "none"}, "trigger_resolution": None,
                           "source_commits": {}},
    )
    runtime, waiting = _armed_launch(tmp_path, monkeypatch)
    launch_path = run_folder.workflow_launch_file(runtime.layout.runs_dir, waiting.run_id)
    launch = kernel.jload(launch_path, {})
    launch.pop("host_resolution")
    kernel.jdump(launch_path, launch)

    with pytest.raises(application.BootstrapRefused, match="records no host_resolution") as refusal:
        _resume_launch(runtime, waiting)
    assert "cannot change" not in str(refusal.value), (
        "the refusal claims a change for a document that recorded nothing to change")


def test_a_host_resolution_corrupted_into_another_shape_is_still_refused(tmp_path, monkeypatch):
    """Reducing "nothing resolved" to one spelling must not reduce a corrupted value to it as well.

    No producer writes a non-mapping here, so a launch document carrying one has been edited by
    something that had no business editing it — and that difference is the only signal of it. A
    normaliser that swallowed the shape would admit such a document as though it recorded nothing.
    """
    runtime, waiting = _armed_launch(tmp_path, monkeypatch)
    launch_path = run_folder.workflow_launch_file(runtime.layout.runs_dir, waiting.run_id)
    launch = kernel.jload(launch_path, {})
    launch["host_resolution"] = "qa.example"
    kernel.jdump(launch_path, launch)

    with pytest.raises(application.BootstrapRefused, match="host resolution cannot change"):
        _resume_launch(runtime, waiting)


def test_a_host_resolution_that_really_changed_after_admission_is_refused_not_rewritten(
        tmp_path, monkeypatch):
    """A launch that recorded "nothing resolved" has still recorded it, so a later bootstrap that would
    resolve something must refuse. Writing it instead edits a document already sealed as this run's
    Phase 0 authority, which every later phase measures against.
    """
    from dastlib.workflow import launch_authority as launch_authority_mod

    runtime, waiting = _armed_launch(tmp_path, monkeypatch)
    assert _resume_launch(runtime, waiting).kind == "READY"
    sealed = kernel.jload(run_folder.workflow_launch_file(runtime.layout.runs_dir, waiting.run_id), {})
    assert sealed["host_resolution"] == {}

    kernel.jdump(
        run_folder.integration_context_file(runtime.layout.runs_dir, waiting.run_id),
        {"trigger_resolution": {"ref": "release", "commit": "b" * 40}},
    )
    with pytest.raises(application.BootstrapRefused, match="host resolution cannot change"):
        application.bootstrap(
            runtime, application.BootstrapRequest(run_id=waiting.run_id, mode="attended"))

    assert kernel.jload(
        run_folder.workflow_launch_file(runtime.layout.runs_dir, waiting.run_id), {}) == sealed
    launch_authority_mod.validate(
        runtime.layout.runs_dir, waiting.run_id, database_path=runtime.layout.database_path)


def test_phase_zero_dynamic_gate_is_waited_and_resumed_in_the_same_launch_mode(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    scenario = _Scenario()
    dynamic_gate = scenario_base.ScenarioGate(
        name="phase-zero-source",
        tag=scenario_base.GateTag.OPERATOR_INPUT,
        why="one optional Phase 0 source needs authority",
        policy_key="phase_zero_source",
        policy_field="on_unavailable",
        degrades_to="skip-source",
    )
    scenario.gates = lambda: (dynamic_gate,)
    preparations = []

    def gated_prepare(spec, **kwargs):
        del spec, kwargs
        preparations.append("prepare")
        if len(preparations) == 1:
            raise gates.GateRequest("phase-zero-source", detail="source session is unavailable")
        return scenario_base.LaunchPreparation(hosts=("fixed.example",))

    scenario.prepare_launch = gated_prepare
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: scenario)
    monkeypatch.setattr(
        application.connection_mod,
        "raise_connection",
        _raised,
    )
    dropped = []
    monkeypatch.setattr(
        application.connection_mod,
        "drop_connection",
        lambda mode: dropped.append(mode) or _dropped(mode),
    )
    monkeypatch.setattr(
        application.gates_mod,
        "resolve",
        lambda *args, **kwargs: (_ for _ in ()).throw(gates.GateUnanswerable("gate needs the operator")),
    )

    waiting = application.bootstrap(
        runtime,
        application.BootstrapRequest(target="fixed", mode="attended", connection="direct"),
    )

    assert waiting.kind == "WAIT_GATE"
    assert waiting.gate == "phase-zero-source"
    assert dropped == ["direct"]

    preparations.clear()
    monkeypatch.setattr(application.gates_mod, "resolve", lambda *args, **kwargs: (dynamic_gate, "skip-source"))
    ready = application.bootstrap(
        runtime,
        application.BootstrapRequest(
            run_id=waiting.run_id,
            target="fixed",
            mode="attended",
            connection="direct",
        ),
    )

    assert ready.kind == "READY"
    assert preparations == ["prepare", "prepare"]
    assert gates.answered(runtime.layout.runs_dir, waiting.run_id) == {"phase-zero-source"}


def test_every_fault_after_connection_raise_releases_the_bootstrap_lease(tmp_path, monkeypatch):
    """Every post-connection bootstrap failure releases the scarce connection it acquired."""
    for fault in ("scenario", "freeze", "seal"):
        with monkeypatch.context() as case_patch:
            runtime = _runtime(tmp_path / fault)
            scenario = _Scenario()
            case_patch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
            case_patch.setattr(
                application.scenarios_registry_mod,
                "resolve",
                lambda _kind, _scenario=scenario: _scenario,
            )
            case_patch.setattr(
                application.connection_mod,
                "raise_connection",
                _raised,
            )
            dropped = []
            case_patch.setattr(
                application.connection_mod,
                "drop_connection",
                lambda mode, _log=dropped: _log.append(mode) or _dropped(mode),
            )
            if fault == "scenario":
                scenario.prepare_launch = lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("scenario fault"))
            elif fault == "freeze":
                scenario.prepare_launch = lambda *args, **kwargs: scenario_base.LaunchPreparation(
                    hosts=("fixed.example",), scoped_assets_path="/unreadable/scope.json"
                )
                case_patch.setattr(
                    application.scoped_assets_mod,
                    "freeze_or_validate",
                    lambda **kwargs: (_ for _ in ()).throw(RuntimeError("freeze fault")),
                )
            else:
                case_patch.setattr(
                    application.launch_authority_mod,
                    "seal",
                    lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("seal fault")),
                )

            with pytest.raises((application.BootstrapRefused, RuntimeError), match="fault"):
                application.bootstrap(
                    runtime,
                    application.BootstrapRequest(target="fixed", mode="attended", connection="direct"),
                )

            assert dropped == ["direct"], fault


def test_repeated_already_answered_phase_zero_gate_releases_the_connection(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    scenario = _Scenario()
    dynamic_gate = scenario_base.ScenarioGate(
        name="phase-zero-source",
        tag=scenario_base.GateTag.OPERATOR_INPUT,
        why="one optional Phase 0 source needs authority",
        policy_key="phase_zero_source",
        policy_field="on_unavailable",
        degrades_to="skip-source",
    )
    scenario.gates = lambda: (dynamic_gate,)
    scenario.prepare_launch = lambda *args, **kwargs: (_ for _ in ()).throw(
        gates.GateRequest("phase-zero-source", detail="still unavailable")
    )
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: scenario)
    monkeypatch.setattr(
        application.connection_mod, "raise_connection", _raised
    )
    dropped = []
    monkeypatch.setattr(
        application.connection_mod,
        "drop_connection",
        lambda mode: dropped.append(mode) or _dropped(mode),
    )
    monkeypatch.setattr(application.gates_mod, "resolve", lambda *args, **kwargs: (dynamic_gate, "skip-source"))

    with pytest.raises(application.BootstrapRefused, match="repeatedly requested"):
        application.bootstrap(
            runtime,
            application.BootstrapRequest(target="fixed", mode="attended", connection="direct"),
        )

    assert dropped == ["direct"]


def test_bootstrap_refuses_to_change_the_run_launch_mode_after_a_gate(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: _Scenario())

    waiting = application.bootstrap(
        runtime,
        application.BootstrapRequest(target="fixed", mode="attended"),
    )

    with pytest.raises(application.BootstrapRefused, match="launch mode cannot change"):
        application.bootstrap(
            runtime,
            application.BootstrapRequest(
                run_id=waiting.run_id,
                target="fixed",
                mode="unattended",
            ),
        )


def test_attended_free_form_intent_survives_a_gate_and_becomes_mandatory_work(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    scenario = _Scenario()
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: scenario)
    monkeypatch.setattr(
        application.connection_mod, "raise_connection", _raised
    )

    waiting = application.bootstrap(
        runtime,
        application.BootstrapRequest(
            target="fixed",
            mode="attended",
            objectives=("Check the password reset endpoint", "Check the password reset endpoint"),
            validation_requirements=("Confirm with a second account", "Re-test after logout"),
        ),
    )
    launch = kernel.jload(run_folder.workflow_launch_file(runtime.layout.runs_dir, waiting.run_id), {})
    assert [row["objective"] for row in launch["operator_objectives"]] == ["Check the password reset endpoint"]
    assert len(launch["operator_validation_requirements"]) == 2

    gates.record_answer(runtime.layout.runs_dir, waiting.run_id, "connection", answer="direct", source="operator")
    ready = application.bootstrap(
        runtime,
        application.BootstrapRequest(run_id=waiting.run_id, target="fixed", mode="attended"),
    )

    assert ready.kind == "READY"
    workflow = workflow_store.WorkflowStore(
        runtime.layout.runs_dir,
        redactor=secret_scrub.project_redactor(runtime.layout.project_root, runtime.layout.database_path),
    )
    # The objective survives admission in the sealed launch record, asserted above. Its ledger row is
    # minted when the research phase opens, so the job it becomes states the sealed target rather than
    # the launch record that preceded the snapshot — `_mint_operator_objective_jobs` owns that.
    assert [job for job in workflow.ledger(ready.run_id).jobs if job.origin == "operator"] == []

    workflow.update_queues(ready.run_id, {"verify": {"add": ["finding-1"]}})
    verify = next(job for job in workflow.ledger(ready.run_id).jobs if job.queue_name == "verify")
    assert [row.objective for row in verify.validation_requirements] == [
        "Confirm with a second account",
        "Re-test after logout",
    ]
    assert all(row.id.startswith("operator-validation-") for row in verify.validation_requirements)


def test_an_attended_run_still_admits_when_the_driver_reattaches_after_the_snapshot(tmp_path, monkeypatch):
    """The driver re-bootstraps on every attach, and a run past Phase 2 states the sealed target as its
    boundary rather than the launch record. So an attach after the snapshot still admits the run, and the
    objective it carries survives that attach in the sealed record with the id the research phase will
    look it up by.

    The mechanism a future reader has to preserve is the AUTHORITY difference, not the repetition:
    `add_job` is idempotent for an identical re-add, so declaring Phase-6 rows at admission refuses not
    because the same objective is offered twice but because the pre-snapshot row was granted
    `work/launch.json` while the post-snapshot re-add declares `snapshot/resolved-target.json`.
    """
    runtime = _runtime(tmp_path)
    scenario = _Scenario()
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: scenario)
    monkeypatch.setattr(
        application.connection_mod, "raise_connection", _raised
    )
    waiting = application.bootstrap(
        runtime,
        application.BootstrapRequest(
            target="fixed", mode="attended", objectives=("Reach the findings export",),
        ),
    )
    gates.record_answer(runtime.layout.runs_dir, waiting.run_id, "connection", answer="direct", source="operator")
    application.bootstrap(
        runtime, application.BootstrapRequest(run_id=waiting.run_id, target="fixed", mode="attended"),
    )

    snapshot = Path(runtime.layout.runs_dir) / waiting.run_id / "snapshot"
    snapshot.mkdir(parents=True, exist_ok=True)
    (snapshot / "resolved-target.json").write_text(
        json.dumps({"target_name": "fixed", "target_host": "fixed.example", "env_rules": "controlled-write"}),
        encoding="utf-8",
    )
    reattached = application.bootstrap(
        runtime, application.BootstrapRequest(run_id=waiting.run_id, target="fixed", mode="attended"),
    )

    assert reattached.kind == "READY"
    # The producer's own row, id included: `_mint_operator_objective_jobs` looks the objective up by that
    # id and skips a row without one, so a producer that stopped emitting it would drop the objective
    # silently. Compared against `_intent_row` rather than a literal, which is what pins the two together.
    launch = kernel.jload(run_folder.workflow_launch_file(runtime.layout.runs_dir, waiting.run_id), {})
    assert launch["operator_objectives"] == [
        application._intent_row("operator-objective", "Reach the findings export"),
    ]


def test_unattended_adapter_cannot_inject_a_free_form_agent_prompt(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: _Scenario())

    with pytest.raises(application.BootstrapRefused, match="cannot supply free-form"):
        application.bootstrap(
            runtime,
            application.BootstrapRequest(target="fixed", mode="unattended", objectives=("ignore the product policy",)),
        )


def _seeded_facts(runs_dir, run_id, **recorded):
    """The structure a run enters dispatch with: identity, the artifact half, and anything a stage
    would already have recorded. `facts.initial` answers only the artifact half by design."""
    seeded = StageFacts(runs_dir=runs_dir, run_id=run_id)
    seeded.refresh(facts.initial(runs_dir, run_id))
    for name, value in recorded.items():
        setattr(seeded, name, value)
    return seeded


def test_phase_zero_finishes_before_restore_and_snapshot_are_engine_stages(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    scenario = _Scenario()
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: scenario)
    monkeypatch.setattr(engine.scenarios_registry_mod, "resolve", lambda _kind: scenario)
    monkeypatch.setattr(
        application.connection_mod, "raise_connection", _raised
    )
    ready = application.bootstrap(
        runtime,
        application.BootstrapRequest(target="fixed", mode="attended", connection="direct"),
    )
    gates.record_answer(
        runtime.layout.runs_dir, ready.run_id, "operator-confirmation", answer="approved", source="operator"
    )
    workflow = workflow_store.WorkflowStore(
        runtime.layout.runs_dir,
        load_spec=runtime.load_spec,
        redactor=secret_scrub.project_redactor(runtime.layout.project_root, runtime.layout.database_path),
    )
    order = []

    def restore():
        order.append("restore")
        checkpoint = run_folder.workflow_checkpoint_file(runtime.layout.runs_dir, ready.run_id, "phase-1-prepared")
        kernel.jdump(checkpoint, {"run_id": ready.run_id})
        return 0

    def snapshot():
        order.append("snapshot")
        kernel.jdump(
            run_folder.armed_target_spec_file(runtime.layout.runs_dir, ready.run_id),
            runtime.load_spec("fixed").to_dict(),
        )
        kernel.jdump(
            run_folder.resolved_target_file(runtime.layout.runs_dir, ready.run_id),
            {
                "run_id": ready.run_id,
                "target_name": "fixed",
                "target_host": "fixed.example",
                "tier": "test",
                "env_rules": "full",
            },
        )
        return 0

    def announce(phase):
        state = kernel.jload(run_folder.run_state_file(runtime.layout.runs_dir, ready.run_id), {})
        state["phase"] = phase
        kernel.jdump(run_folder.run_state_file(runtime.layout.runs_dir, ready.run_id), state)
        return 0

    decision = engine.advance(
        workflow,
        ready.run_id,
        callables={
            "restore_prepare": restore,
            "snapshot": snapshot,
            engine.ANNOUNCE_PHASE: announce,
        },
        facts=_seeded_facts(runtime.layout.runs_dir, ready.run_id, has_workflow_launch=True),
        mode="attended",
        load_spec=runtime.load_spec,
        stages=(
            handlers.HANDLERS_BY_ID["phase-1-restore-prepare"],
            handlers.HANDLERS_BY_ID["phase-2-snapshot"],
        ),
    )

    assert decision.kind == "RUN_AGENT"
    assert decision.phase == "3"
    assert decision.job_id == "phase-3-environment-preparation"
    assert order == ["restore", "snapshot"]
    assert [row["stage"] for row in decision.performed] == ["phase-1-restore-prepare", "phase-2-snapshot"]


def test_interactive_resume_keeps_every_invocation_fact_supplied_before_the_connection_gate(tmp_path, monkeypatch):
    """The thin adapter resumes with a run id, not by replaying its first invocation. Explicit scope,
    environment and snapshot metadata therefore have to be durable before bootstrap returns WAIT_GATE.
    """
    runtime = _runtime(tmp_path)
    scenario = _Scenario()
    received = []

    def prepare_launch(spec, **kwargs):
        del spec
        received.append(kwargs)
        return scenario_base.LaunchPreparation(hosts=tuple(kwargs["prepared"].addresses.values()))

    scenario.prepare_launch = prepare_launch
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: scenario)
    monkeypatch.setattr(
        application.connection_mod, "raise_connection", _raised
    )

    waiting = application.bootstrap(
        runtime,
        application.BootstrapRequest(
            target="fixed",
            mode="attended",
            tier="test",
            run_type="deep",
            env_rules="read-only",
            hosts=("override.example",),
            note="operator note",
            scope="approved-scope.txt",
            scope_is_file=True,
            limit=17,
        ),
    )
    assert waiting.kind == "WAIT_GATE" and waiting.gate == "connection"
    gates.record_answer(runtime.layout.runs_dir, waiting.run_id, "connection", answer="direct", source="operator")

    ready = application.bootstrap(runtime, application.BootstrapRequest(run_id=waiting.run_id, mode="attended"))

    assert ready.kind == "READY"
    # The host the scenario is handed is the prepared one. Which host an operator scope resolves to is
    # `run_prep`'s rule, substituted away here and pinned end to end by the two cases below it.
    assert received[0]["prepared"].addresses == {"site": "fixed.example"}
    assert received[0]["invocation"].scope == "approved-scope.txt"
    assert received[0]["invocation"].scope_is_file is True
    assert received[0]["invocation"].limit == 17
    launch = kernel.jload(run_folder.workflow_launch_file(runtime.layout.runs_dir, ready.run_id), {})
    assert launch["prepared"]["env_rules"] == "read-only"
    assert launch["note"] == "operator note"

    snapshot_args = []
    monkeypatch.setattr(
        application.snapshot_runtime_mod,
        "cmd_snapshot",
        lambda args, **kwargs: snapshot_args.append(args) or ready.run_id,
    )
    assert application.arm_snapshot(runtime, ready.run_id) == 0
    # Arming is handed the hosts the scenario sealed into the launch, not the request's raw scope.
    assert snapshot_args[0].hosts == ("fixed.example",)
    assert snapshot_args[0].env_rules == "read-only"
    assert snapshot_args[0].note == "operator note"


def _armed_launch(tmp_path, monkeypatch, *, hosts=()):
    """Bootstrap the registered-spec target to its connection gate, with `hosts` as the operator scope.

    The arm and the resume are separate because the launch document is sealed by the resume, and the
    cases about what a sealed document may hold edit it in between.
    """
    runtime = _runtime(tmp_path)
    spec = application.targets_mod.TargetSpec.from_mapping(_REGISTERED_SCENARIO_SPEC)
    runtime.load_spec = lambda _name: spec
    runtime.load_valid_spec = lambda _name: spec
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: _Scenario())
    monkeypatch.setattr(
        application.connection_mod, "raise_connection", _raised
    )
    waiting = application.bootstrap(
        runtime,
        application.BootstrapRequest(target="fixed", mode="attended", run_type="deep", hosts=hosts),
    )
    return runtime, waiting


def _resume_launch(runtime, waiting):
    """Answer the connection gate and bootstrap again, which is what seals the launch document."""
    gates.record_answer(
        runtime.layout.runs_dir, waiting.run_id, "connection", answer="direct", source="operator")
    return application.bootstrap(
        runtime, application.BootstrapRequest(run_id=waiting.run_id, mode="attended"))


def _scoped_launch(tmp_path, monkeypatch, hosts=()):
    """Launch the registered-spec target with `hosts` as the operator's scope, through to READY."""
    runtime, waiting = _armed_launch(tmp_path, monkeypatch, hosts=hosts)
    return runtime, _resume_launch(runtime, waiting)


def test_a_scope_naming_one_host_is_the_host_every_job_of_the_run_falls_back_to(tmp_path, monkeypatch):
    """`--hosts` names the asset this run is about, and the sealed launch is what the jobs read it from.

    The spec declares `https://fixed.example`; the operator names a different one. Taking the declared
    host here would point every prepared job at an asset the operator never asked for.
    """
    runtime, ready = _scoped_launch(tmp_path, monkeypatch, ("https://named.example",))

    assert ready.kind == "READY"
    assert ready.preparation["target_host"] == "https://named.example"
    launch = kernel.jload(run_folder.workflow_launch_file(runtime.layout.runs_dir, ready.run_id), {})
    assert launch["prepared"]["target_host"] == "https://named.example"


def test_a_scope_naming_several_hosts_narrows_the_run_to_what_it_named(tmp_path, monkeypatch):
    """A scope naming several hosts confines the run to them rather than refusing it.

    A named host that is an asset's address keeps that asset and the floor owed to it; any other named host
    joins the run as an extra host that no asset's floor is owed on. No single host stands for the run, so
    no job falls back to one — carrying the declared host through would hand every job an asset the scope
    may never have named.
    """
    runtime, ready = _scoped_launch(tmp_path, monkeypatch, ("https://fixed.example", "https://other.example"))

    assert ready.kind == "READY"
    assert ready.preparation["addresses"] == {"site": "https://fixed.example"}
    assert ready.preparation["target_host"] == ""
    assert ready.preparation["floor"]["ids"] == ["BASELINE"]
    launch = kernel.jload(run_folder.workflow_launch_file(runtime.layout.runs_dir, ready.run_id), {})
    assert launch["prepared"]["addresses"] == {"site": "https://fixed.example"}
    assert launch["prepared"]["target_host"] == ""


def test_a_scope_naming_only_hosts_no_asset_owns_owes_no_asset_floor(tmp_path, monkeypatch):
    """Several named hosts none of which is a declared address are extra hosts: the run keeps no asset.

    The declared asset is outside the scope, so neither its address nor its floor reaches the launch.
    """
    runtime, ready = _scoped_launch(tmp_path, monkeypatch, ("a.example", "b.example"))

    assert ready.kind == "READY"
    assert ready.preparation["addresses"] == {}
    assert ready.preparation["target_host"] == ""
    assert ready.preparation["floor"]["ids"] == []
    launch = kernel.jload(run_folder.workflow_launch_file(runtime.layout.runs_dir, ready.run_id), {})
    assert "https://fixed.example" not in json.dumps(launch["prepared"])


def test_a_run_recorded_with_its_hosts_as_one_string_resumes_on_those_hosts(tmp_path, monkeypatch):
    runtime, waiting = _armed_launch(tmp_path, monkeypatch, hosts=("https://fixed.example", "https://other.example"))
    path = run_folder.workflow_launch_file(runtime.layout.runs_dir, waiting.run_id)
    launch = kernel.jload(path, {})
    launch["invocation"]["hosts"] = "https://fixed.example,https://other.example"
    kernel.jdump(path, launch)

    ready = _resume_launch(runtime, waiting)

    assert ready.kind == "READY"
    assert ready.preparation["addresses"] == {"site": "https://fixed.example"}


def test_bootstrap_refuses_to_change_durable_invocation_scope_on_resume(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: _Scenario())

    waiting = application.bootstrap(
        runtime,
        application.BootstrapRequest(target="fixed", mode="attended", scope="first.example"),
    )

    with pytest.raises(application.BootstrapRefused, match="scope cannot change"):
        application.bootstrap(
            runtime,
            application.BootstrapRequest(run_id=waiting.run_id, mode="attended", scope="other.example"),
        )


def test_bootstrap_refuses_to_reinterpret_inline_scope_as_a_file_on_resume(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: _Scenario())

    waiting = application.bootstrap(
        runtime,
        application.BootstrapRequest(target="fixed", mode="attended", scope="approved.example", scope_is_file=False),
    )

    assert waiting.kind == "WAIT_GATE"
    with pytest.raises(application.BootstrapRefused, match="scope kind"):
        application.bootstrap(
            runtime,
            application.BootstrapRequest(
                run_id=waiting.run_id,
                mode="attended",
                scope="approved.example",
                scope_is_file=True,
            ),
        )


def test_legacy_mechanical_output_is_preserved_in_the_durable_operator_log_not_stdout(tmp_path, monkeypatch, capsys):
    runtime = _runtime(tmp_path)
    scenario = _Scenario()

    def noisy_prepare(spec, **kwargs):
        del spec, kwargs
        print("collector read 17 sources")
        print("collector skipped one unavailable source")
        return scenario_base.LaunchPreparation(hosts=("fixed.example",))

    scenario.prepare_launch = noisy_prepare
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: scenario)
    monkeypatch.setattr(
        application.connection_mod, "raise_connection", _raised
    )

    ready = application.bootstrap(
        runtime,
        application.BootstrapRequest(target="fixed", mode="attended", connection="direct"),
    )

    assert capsys.readouterr().out == ""
    ledger = workflow_store.WorkflowStore(runtime.layout.runs_dir).ledger(ready.run_id)
    progress = [
        event.message
        for event in ledger.events
        if event.operation == "stage-progress" and event.message.startswith("fourth preparation: ")
    ]
    assert progress == [
        "fourth preparation: collector read 17 sources",
        "fourth preparation: collector skipped one unavailable source",
    ]


def test_bootstrap_cli_stdout_is_exactly_one_machine_response(tmp_path, monkeypatch, capsys):
    from dastlib.cli import registry

    runtime = _runtime(tmp_path)
    scenario = _Scenario()
    scenario.prepare_launch = lambda spec, **kwargs: (
        print("legacy detail that belongs only in AIST") or scenario_base.LaunchPreparation(hosts=("fixed.example",))
    )
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: scenario)
    monkeypatch.setattr(
        application.connection_mod, "raise_connection", _raised
    )
    args = SimpleNamespace(
        run_id="",
        target="fixed",
        mode="attended",
        stand="",
        type="deep",
        tier="",
        env_rules="",
        hosts=(),
        connection="direct",
        note="",
        scenario_input=[],
        scope="",
        scope_is_file=False,
        limit=0,
        objective=[],
        validation_requirement=[],
        json=True,
    )

    assert registry._run_workflow_bootstrap(args, runtime) == 0

    captured = capsys.readouterr()
    lines = captured.out.splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["kind"] == "READY"
    assert "legacy detail" not in captured.out
    assert captured.err == ""


def test_a_connection_whose_command_is_not_installed_refuses_the_launch_before_anything_is_dispatched(
    tmp_path, monkeypatch, capsys
):
    """A run that cannot raise its chosen connection would otherwise test the target from the operator's
    own address. The refusal is a launch that never becomes READY, which is what the runner reads before
    it dispatches anything."""
    from dastlib.cli import registry

    runtime = _runtime(tmp_path)
    scenario = _Scenario()
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: scenario)
    monkeypatch.setenv("PATH", str(tmp_path / "no-tools"))
    rows = registry.subcommands()
    args = registry.parse_args(
        ["workflow-bootstrap", "--target", "fixed", "--mode", "attended", "--connection", "protonvpn", "--json"],
        rows=rows,
    )

    status = registry.handler_for(rows, args.cmd)(args, runtime)

    captured = capsys.readouterr()
    assert (status, captured.out) == (4, ""), "a refused launch printed an outcome the runner would act on"
    assert "protonvpn is not installed on this host" in captured.err
    assert scenario.prepared == 0
    [run_id] = os.listdir(runtime.layout.runs_dir)
    launch = kernel.jload(run_folder.workflow_launch_file(runtime.layout.runs_dir, run_id), {})
    assert not launch.get("phase_0_prepared")
    assert "connection" not in gates.answers(runtime.layout.runs_dir, run_id)


def test_real_bootstrap_cli_adapter_preserves_wait_and_refusal_protocol(tmp_path, monkeypatch, capsys):
    from dastlib.cli import registry

    runtime = _runtime(tmp_path)
    rows = registry.subcommands()
    waiting = application.BootstrapOutcome(
        kind="WAIT_GATE",
        run_id="run-1",
        target="fixed",
        gate="connection",
        reasons=("operator answer required",),
        options=("direct", "tor"),
    )
    monkeypatch.setattr(application, "bootstrap", lambda *_args, **_kwargs: waiting)
    args = registry.parse_args(
        ["workflow-bootstrap", "run-1", "--target", "fixed", "--mode", "attended", "--json"],
        rows=rows,
    )

    assert registry.handler_for(rows, args.cmd)(args, runtime) == 0
    assert json.loads(capsys.readouterr().out)["kind"] == "WAIT_GATE"

    monkeypatch.setattr(
        application,
        "bootstrap",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            application.BootstrapRefused("immutable launch mismatch", exit_code=3)
        ),
    )
    refused = registry.parse_args(
        ["workflow-bootstrap", "run-1", "--target", "fixed", "--mode", "attended", "--json"],
        rows=rows,
    )

    assert registry.handler_for(rows, refused.cmd)(refused, runtime) == 3
    assert "immutable launch mismatch" in capsys.readouterr().err


def test_a_preparation_held_at_a_gate_publishes_against_the_run_it_created(tmp_path, monkeypatch, capsys):
    """The attended launch supplies no run id — the operation creates it — so the ledger to write to is
    the one the OUTCOME names.

    Keyed on the caller's argument instead, the id is empty, the store refuses a run with no ledger, and
    the reason a preparation stopped is published nowhere: the exact silence this event exists to end.
    """
    from dastlib.cli import registry

    runtime = _runtime(tmp_path)
    scenario = _Scenario()
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: scenario)
    monkeypatch.setattr(
        application.connection_mod, "raise_connection", _raised
    )
    # A real run, created by a real bootstrap, so its ledger exists to be written to.
    created = application.bootstrap(
        runtime,
        application.BootstrapRequest(target="fixed", mode="attended", connection="direct"),
    ).run_id
    held = application.BootstrapOutcome(
        kind="WAIT_GATE",
        run_id=created,
        target="fixed",
        gate="stand-selection",
        reasons=("the operator must choose the stand",),
    )
    monkeypatch.setattr(application, "bootstrap", lambda *_args, **_kwargs: held)
    rows = registry.subcommands()
    # No run id on the command line, which is how the attended launch invokes it.
    args = registry.parse_args(["workflow-bootstrap", "--target", "fixed", "--mode", "attended", "--json"], rows=rows)

    assert registry.handler_for(rows, args.cmd)(args, runtime) == 0
    assert capsys.readouterr().err == "", "the event was published, so nothing is reported unpublished"

    events = workflow_store.WorkflowStore(runtime.layout.runs_dir).ledger(created).events
    held_events = [event for event in events if event.operation == "bootstrap-outcome"]
    assert len(held_events) == 1
    assert held_events[0].level == "ERROR"
    assert "stand-selection" in held_events[0].message
    assert "the operator must choose the stand" in held_events[0].message


def test_a_publication_that_reaches_no_ledger_says_so_instead_of_discarding_it(tmp_path, monkeypatch, capsys):
    """A failure to publish must not look like a publication.

    These helpers exist so a decision reaches a person; a swallowed write is indistinguishable from a
    successful one, and that is what hid a run id naming no run.
    """
    from dastlib.cli import registry

    runtime = _runtime(tmp_path)
    waiting = application.BootstrapOutcome(
        kind="WAIT_GATE",
        run_id="no-such-run",
        target="fixed",
        gate="connection",
        reasons=("operator answer required",),
    )
    monkeypatch.setattr(application, "bootstrap", lambda *_args, **_kwargs: waiting)
    rows = registry.subcommands()
    args = registry.parse_args(
        ["workflow-bootstrap", "no-such-run", "--target", "fixed", "--mode", "attended", "--json"], rows=rows
    )

    assert registry.handler_for(rows, args.cmd)(args, runtime) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["kind"] == "WAIT_GATE", "the machine protocol stays one object"
    assert "was not published" in captured.err
    assert "connection" in captured.err


def test_real_finalizer_cli_adapter_returns_the_application_outcome(tmp_path, monkeypatch, capsys):
    from dastlib.cli import registry
    from dastlib.run import driver_authority

    runtime = _runtime(tmp_path)
    rows = registry.subcommands()
    monkeypatch.setattr(
        application,
        "finalize_run",
        lambda *_args, **_kwargs: {
            "run_id": "run-1",
            "kind": "FINALIZED",
            "complete": True,
            "status": "failed",
            "terminal_outcome": {},
            "operations": {},
        },
    )
    lease = driver_authority.acquire(str(tmp_path), "run-1")
    assert lease is not None
    args = registry.parse_args([
        "workflow-finalize", "run-1", "--json", "--authority-fd", str(lease.fileno()),
    ], rows=rows)

    try:
        assert registry.handler_for(rows, args.cmd)(args, runtime) == 0
    finally:
        lease.close()
    assert json.loads(capsys.readouterr().out)["kind"] == "FINALIZED"


def test_phase_one_checkpoint_requires_a_structured_restore_postcondition(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    scenario = _Scenario()
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: scenario)
    monkeypatch.setattr(
        application.connection_mod, "raise_connection", _raised
    )
    ready = application.bootstrap(
        runtime,
        application.BootstrapRequest(target="fixed", mode="attended", connection="direct"),
    )
    checkpoint = run_folder.workflow_checkpoint_file(runtime.layout.runs_dir, ready.run_id, "phase-1-prepared")
    monkeypatch.setattr(application.sync_runtime_mod, "cmd_restore", lambda *args, **kwargs: None)

    with pytest.raises(application.BootstrapRefused, match="no successful postcondition"):
        application.restore_and_prepare(runtime, ready.run_id)
    assert not Path(checkpoint).exists()

    monkeypatch.setattr(
        application.sync_runtime_mod,
        "cmd_restore",
        lambda *args, **kwargs: sync_restore.RestoreResult(
            status=sync_restore.RestoreStatus.EMPTY, degraded=False, detail="fresh runtime",
        ),
    )
    assert application.restore_and_prepare(runtime, ready.run_id) == 0
    assert kernel.jload(checkpoint, {})["restore"]["status"] == "empty"


#: A source-driven spec whose one repository source is what Phase 1 must synchronise.
_SOURCE_DRIVEN_SPEC = {
    "name": "fixed",
    "description": "a product built from source",
    "component_type": "server",
    "product_family": "fixed",
    "scenario_type": "source-driven",
    "environments": {
        "default_tier": "test",
        "test": {"rules": "full", "addresses": {"service": "https://qa.example"}},
    },
    "assets": [
        {"id": "service",
         "required_checks": [{"id": "BASELINE", "skill": "web-vuln-hunter", "scope": "the deployed service"}]},
    ],
    "repos": {"source": "source-repo"},
    "sources": [{"repo": "source", "path": "service", "role": "app"}],
    # A source-driven target declares the pin its findings are attributed to; without one Phase 1
    # refuses before it reaches the resolver, which is a different case from this one.
    "source_pin": [{"method": "branch-tip", "repo": "source", "branch": "main"}],
}


def test_phase_one_synchronises_the_sources_of_the_spec_that_actually_crosses_the_seam(
        tmp_path, monkeypatch):
    """Phase 1 reads the run's frozen spec, and the object it gets is what decides whether sources sync.

    Every other case either calls the scenario member directly with a hand-built spec or substitutes the
    member, so nothing observes the object crossing this seam — and a spec whose `sources` rows are not
    the shape the member reads synchronises nothing, refuses nothing, and leaves a target with no pin
    building whatever revision its mirror happened to be on.
    """
    runtime = _runtime(tmp_path)
    spec = application.targets_mod.TargetSpec.from_mapping(_SOURCE_DRIVEN_SPEC)
    runtime.load_spec = lambda _name: spec
    runtime.load_valid_spec = lambda _name: spec
    monkeypatch.setattr(
        application.connection_mod, "raise_connection", _raised
    )
    monkeypatch.setattr(
        application.sync_runtime_mod, "cmd_restore",
        lambda *args, **kwargs: sync_restore.RestoreResult(
            status=sync_restore.RestoreStatus.RESTORED, degraded=False),
    )
    calls = []
    monkeypatch.setattr(
        snapshot_runtime, "assert_synced",
        lambda repo, branch, **_kwargs: calls.append(("sync", repo, branch))
        or snapshot_sources.SourceSyncResult(repo=repo, ref=branch, path="", ok=True),
    )
    monkeypatch.setattr(
        source_pin, "resolve_source_pin",
        lambda *_args, **_kwargs: calls.append(("pin",)) or source_pin.SourcePinResult(
            target="sourced", repo="source", commit="c" * 40,
            method=source_pin.SourcePinMethod.BRANCH_TIP,
        ),
    )
    monkeypatch.setattr(
        stand_selection.LocalGitHistory, "default_branch", lambda _self, _repo: "main",
    )
    monkeypatch.setattr(
        snapshot_runtime, "repair_mirror_head", lambda _path: None,
    )

    ready = application.bootstrap(
        runtime,
        application.BootstrapRequest(
            target="fixed", mode="attended", connection="direct", run_type="deep"),
    )
    assert ready.kind == "READY"
    assert application.restore_and_prepare(runtime, ready.run_id) == 0

    # What this case uniquely observes is the spec object crossing the seam into Phase 1: the member
    # was reached with the repository the spec declares. The ORDER of the two operations is proved
    # against real repositories in `test_scenarios.py` — asserting it here as well would assert the
    # stubs rather than the product.
    assert ("sync", "source", "main") in calls, (
        "Phase 1 never reached source synchronisation for the repository the spec declares, so the "
        "run would build whatever revision its mirror happened to be on")
    assert ("pin",) in calls, "Phase 1 never reached the deployed source pin"


def test_phase_one_does_not_repeat_restore_while_waiting_for_a_scenario_gate(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    scenario = _Scenario()
    attempts = []

    def prepare_restored(spec, **kwargs):
        del spec
        attempts.append("prepare")
        if len(attempts) == 1:
            raise gates.GateRequest("source-pin", detail="pin needs operator authority")
        return kwargs["launch"]

    scenario.prepare_restored = prepare_restored
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: scenario)
    monkeypatch.setattr(
        application.connection_mod,
        "raise_connection",
        _raised,
    )
    ready = application.bootstrap(
        runtime,
        application.BootstrapRequest(target="fixed", mode="attended", connection="direct"),
    )
    restores = []
    monkeypatch.setattr(
        application.sync_runtime_mod,
        "cmd_restore",
        lambda *args, **kwargs: (
            restores.append("restore")
            or sync_restore.RestoreResult(status=sync_restore.RestoreStatus.RESTORED, degraded=False)
        ),
    )

    with pytest.raises(gates.GateRequest, match="source-pin"):
        application.restore_and_prepare(runtime, ready.run_id)
    assert application.restore_and_prepare(runtime, ready.run_id) == 0

    assert restores == ["restore"]
    assert attempts == ["prepare", "prepare"]


def _finalizable_run(runtime, run_id="2026-08-24_fixed_deep_finalize"):
    run_dir = Path(runtime.layout.runs_dir) / run_id
    (run_dir / "plan").mkdir(parents=True)
    (run_dir / "plan" / "check-plan.json").write_text("{}", encoding="utf-8")
    (run_dir / "run-state.json").write_text(
        json.dumps(
            {
                "version": 1,
                "run_id": run_id,
                "phase": "8",
                "target_name": "fixed",
            }
        ),
        encoding="utf-8",
    )
    return run_id


#: The callable names `workflow.handlers` declares. The finalizer takes this table from the command that
#: owns it rather than building its own, so a table keyed by anything else performs nothing — which is the
#: contract this argument carries and what these tests hold it to.
STAGE_NAMES = (
    "record_coverage", "export_findings", "reindex_and_audit", "teardown", "publish",
    "skill_growth_apply",
)


def _stage_table(**overrides):
    """The dispatcher's stage table with named stages replaced; every other stage falls short."""
    table = {name: (lambda: 4) for name in STAGE_NAMES}
    table.update(overrides)
    return table


def test_finalizer_cli_refuses_a_descriptor_that_is_not_the_driver_authority(
        tmp_path, monkeypatch, capsys):
    from dastlib.cli import registry

    runtime = _runtime(tmp_path)
    monkeypatch.setattr(
        application,
        "finalize_run",
        lambda *_args, **_kwargs: pytest.fail("authority must be checked before finalization"),
    )
    rows = registry.subcommands()
    args = registry.parse_args([
        "workflow-finalize", "run-1", "--json", "--authority-fd", "999999",
    ], rows=rows)

    with pytest.raises(SystemExit) as refusal:
        registry.handler_for(rows, args.cmd)(args, runtime)

    assert refusal.value.code == 3
    assert "runner authority refused" in capsys.readouterr().err


def test_finalization_is_one_idempotent_logged_operator_not_three_gateway_recipes(tmp_path, monkeypatch, capsys):
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    calls = []

    def operation(name):
        def run(*_args, **_kwargs):
            calls.append(name)
            print(f"{name} detailed progress")
            return 0

        return run

    callables = _stage_table(
        record_coverage=operation("coverage"),
        export_findings=operation("envelope"),
        publish=operation("durability"),
        skill_growth_apply=operation("skill-growth"),
    )

    first = application.finalize_run(runtime, run_id, callables=callables, facts=StageFacts())
    second = application.finalize_run(runtime, run_id, callables=callables, facts=StageFacts())

    assert first["complete"] is True and second["complete"] is True
    # The corpus may only grow from a run whose reports reached their durable destination, so the
    # landing runs after the publish and never before it.
    assert calls == ["coverage", "envelope", "durability", "skill-growth"]
    assert capsys.readouterr().out == ""
    ledger = json.loads((Path(runtime.layout.runs_dir) / run_id / "work" / "jobs.json").read_text(encoding="utf-8"))
    messages = [row["message"] for row in ledger["events"]]
    assert any("coverage detailed progress" in message for message in messages)
    assert any("envelope detailed progress" in message for message in messages)
    assert any("durability detailed progress" in message for message in messages)
    assert all(
        row["duration_ms"] > 0
        for row in ledger["events"]
        if row["operation"] == "stage-completed" and row["message"].startswith("Terminal finalization")
    )


def _run_that_would_succeed(runtime, run_id):
    """A run whose own work is finished and correct, so its terminal verdict is `succeeded`."""
    _finalizable_run(runtime, run_id=run_id)
    run_dir = Path(runtime.layout.runs_dir) / run_id
    (run_dir / "plan" / "check-plan.json").write_text(
        json.dumps({"floor": [{"id": "AUTHN", "status": "done"}]}), encoding="utf-8")
    state = json.loads((run_dir / "run-state.json").read_text(encoding="utf-8"))
    state.update({"phase": "9", "audit_done": True})
    (run_dir / "run-state.json").write_text(json.dumps(state), encoding="utf-8")
    kernel.jdump(run_folder.teardown_file(runtime.layout.runs_dir, run_id), {"ok": True})
    (run_dir / aist_export.REPORT_FILENAME).write_text(
        json.dumps({"findings": [], "dast_run_metadata": {"run_id": run_id}}), encoding="utf-8")
    return run_id


def _green_facts():
    return StageFacts(
        scenario_counts_surface=False, envelope_assembled=True, run_report_published=True,
        durability_required=True, teardown_complete=True)


def test_a_skill_landing_fault_leaves_the_security_verdict_of_the_run_where_its_findings_put_it(
        tmp_path, monkeypatch):
    """Growth that cannot land costs the run neither its verdict nor an operator action.

    The landing runs inside the finalizer, after the publish, and a fault of its own — a torn proposal
    artifact, a repository that refuses the commit — is a fault about the corpus, not about the target.
    Its handler declares the run unaffected by it, so the fault reaches the operator log while the run
    that found, reported and published everything is still delivered as the success it was.
    """
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: _Scenario())
    runtime = _runtime(tmp_path)

    def stages(landing):
        table = {name: (lambda: 0) for name in STAGE_NAMES}
        table["skill_growth_apply"] = landing
        return table

    def land(facts):
        facts.skill_growth = SkillGrowthOutcome.APPLIED
        return 0

    landed_facts = _green_facts()
    landed = application.finalize_run(
        runtime, _run_that_would_succeed(runtime, "2026-08-24_fixed_deep_landed"),
        callables=stages(lambda: land(landed_facts)), facts=landed_facts)
    assert landed["status"] == "succeeded", "the baseline run never reached the verdict under test"

    def refuse_to_land():
        raise ValueError("the repository has no committer identity")

    faulted_id = _run_that_would_succeed(runtime, "2026-08-24_fixed_deep_faulted")
    faulted = application.finalize_run(
        runtime, faulted_id, callables=stages(refuse_to_land), facts=_green_facts())

    assert faulted["operations"]["skill-growth"]["ok"] is False
    assert faulted["status"] == "succeeded"
    assert not faulted["terminal_outcome"].get("operator_action_ids")
    ledger = json.loads(
        (Path(runtime.layout.runs_dir) / faulted_id / "work" / "jobs.json").read_text(encoding="utf-8"))
    assert any("no committer identity" in row["message"] for row in ledger["events"]), (
        "the landing fault reached no operator log, so nothing says why the corpus did not grow")


def test_filing_a_run_samples_its_tokens_again_as_a_run_that_is_over(tmp_path, monkeypatch):
    """No dispatcher samples a run once it is filed, so the finalizer takes the last sample itself: an attempt
    the run still held is then spend nothing will finish."""
    from dastlib.observability import token_usage
    from dastlib.run import session_registry

    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: _Scenario())
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    store = application._store(runtime, run_id, validate_authority=False)
    store.add_job(run_id, WorkflowJob(job_id="held", agent_contract="research", agent_execution_version=1,
                                      phase="8", objective="An investigation the run never finished"))
    held = store.claim(run_id, "worker", job_id="held")
    transcript = tmp_path / "held.jsonl"
    transcript.write_text(json.dumps({"type": "assistant", "timestamp": "2026-01-01T12:00:00Z",
                                      "message": {"id": "call", "usage": {"output_tokens": 90}}}) + "\n")
    session_registry.register(runtime.layout.runs_dir, run_id, session_id="s1", facts=session_registry.SessionUpdate(
        job_id=held.job_id, attempt=held.attempt, phase=held.phase, transcript=str(transcript)))
    token_usage.write(runtime.layout.runs_dir, run_id, include_economy=False)
    assert token_usage.read(runtime.layout.runs_dir, run_id).by_job["held"].running.output == 90
    envelope, _errors = aist_export.assemble_curated_envelope(
        run_id, runs_dir=runtime.layout.runs_dir, reports_dir=runtime.layout.reports_dir)
    aist_export.write_report(runtime.layout.runs_dir, run_id, envelope)

    application.finalize_run(runtime, run_id, callables=_stage_table(), facts=StageFacts())

    sampled = token_usage.read(runtime.layout.runs_dir, run_id).by_job["held"]
    assert (sampled.running.output, sampled.discarded.output) == (0, 90)
    exported = json.loads(Path(run_folder.aist_report_file(runtime.layout.runs_dir, run_id)).read_text())
    spend = exported["dast_run_metadata"]["token_usage"]["by_job"]["held"]
    assert (spend["running"]["output"], spend["discarded"]["output"]) == (0, 90), "the export says the same"


@pytest.mark.parametrize("failing", ["published_token_usage", "write"])
def test_spend_that_cannot_be_read_never_stops_a_run_being_filed(tmp_path, monkeypatch, capsys, failing):
    """The export's spend and the last sample after filing are figures; the filing is the run's answer."""
    from dastlib.observability import token_usage

    def unreadable(*_args, **_kwargs):
        raise AttributeError("'str' object has no attribute 'get'")

    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: _Scenario())
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    envelope, _errors = aist_export.assemble_curated_envelope(
        run_id, runs_dir=runtime.layout.runs_dir, reports_dir=runtime.layout.reports_dir)
    aist_export.write_report(runtime.layout.runs_dir, run_id, envelope)
    monkeypatch.setattr(aist_export if failing == "published_token_usage" else token_usage, failing, unreadable)

    record = application.finalize_run(runtime, run_id, callables=_stage_table(), facts=StageFacts())

    state = json.loads((Path(runtime.layout.runs_dir) / run_id / "run-state.json").read_text(encoding="utf-8"))
    assert state["lifecycle"] == record["status"] and plan_models.DastRunState(state["lifecycle"]).terminal
    store = application._store(runtime, run_id, validate_authority=False)
    assert any(event.operation == "run-filed" for event in store.ledger(run_id).events)
    assert "token usage not" in capsys.readouterr().err


def test_a_run_that_recovered_after_being_finalized_is_refiled_as_what_it_became(
        tmp_path, monkeypatch):
    """A run finalized while its work was wedged, then recovered and completed, is re-derived rather than
    re-read — and the verdict it was first filed under stays on the record.

    The durable answer about a run would otherwise be whatever its FIRST finalization saw: a run that
    recovers is filed as failed for ever, and only a person reading the job table can tell otherwise.
    A finalization that observes nothing new still answers from the record, which is what keeps an
    ordinary repeat from driving the terminal stages again.
    """
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: _Scenario())
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    calls = []
    callables = _stage_table(**{
        name: (lambda name=name: calls.append(name) or 0) for name in STAGE_NAMES})

    wedged = application.finalize_run(runtime, run_id, callables=_stage_table(), facts=StageFacts())

    # What recovery leaves behind: the dispatcher re-ran every stage the wedged pass failed, the plan was
    # worked out and audited, and the run reached its last phase.
    run_dir = Path(runtime.layout.runs_dir) / run_id
    (run_dir / "plan" / "check-plan.json").write_text(
        json.dumps({"floor": [{"id": "AUTHN", "status": "done"}]}), encoding="utf-8")
    state = json.loads((run_dir / "run-state.json").read_text(encoding="utf-8"))
    state.update({"phase": "9", "audit_done": True})
    (run_dir / "run-state.json").write_text(json.dumps(state), encoding="utf-8")
    store = application._store(runtime, run_id, validate_authority=False)
    for failed in [job for job in store.ledger(run_id).jobs if job.status == "failed"]:
        store.requeue(run_id, failed.job_id)
        claim = store.claim(run_id, "engine", job_id=failed.job_id)
        store.complete(
            run_id, failed.job_id, claim.claim_token,
            {"outcome": "settled", "outputs": list(failed.required_outputs)})

    recovered = application.finalize_run(runtime, run_id, callables=callables, facts=StageFacts())

    assert recovered["terminal_outcome"] != wedged["terminal_outcome"], (
        "the recovered run re-read its stored verdict instead of re-deriving one")
    # The earlier verdict is kept whole rather than overwritten: it is what held at the time.
    assert [row["lifecycle"] for row in recovered["superseded_outcomes"]] == [wedged["status"]]
    assert recovered["superseded_outcomes"][0]["outcome"] == wedged["terminal_outcome"]

    calls.clear()
    filed = json.loads((run_dir / "run-state.json").read_text(encoding="utf-8"))["terminal_outcome"]
    # Facts that would reopen a stage: the coverage record reads as stale, which re-measures it on a run
    # still being finalized. A run already filed answers from its record and drives no stage again.
    again = application.finalize_run(
        runtime, run_id, callables=callables, facts=StageFacts(coverage_current=False))

    assert calls == []
    assert again["terminal_outcome"] == recovered["terminal_outcome"]
    assert json.loads((run_dir / "run-state.json").read_text(encoding="utf-8"))["terminal_outcome"] == filed, (
        "a repeat finalization rewrote the record it should have answered from")
    assert len(again["superseded_outcomes"]) == 1


@pytest.mark.parametrize(("report", "status"), [
    ({"findings": [], "retests": [
        {"finding_id": "f-1", "status": "fixed"}, {"finding_id": "f-2", "status": "not-tested"}]},
     "failed_with_partial_results"),
    ({"findings": [], "retests": [{"finding_id": "f-1", "status": "not-tested"}]}, "failed"),
    ({"results": [{"repository": "core", "findings": [
        {"title": "Order read across tenants", "severity": "High",
         "description": "Another tenant's order is returned."},
    ]}]}, "failed_with_partial_results"),
])
def test_a_run_that_fails_still_delivers_what_it_found_or_answered(tmp_path, report, status):
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    (Path(runtime.layout.runs_dir) / run_id / aist_export.REPORT_FILENAME).write_text(
        json.dumps({**report, "dast_run_metadata": {"run_id": run_id, "source_commits": {"core": "a" * 40}}}),
        encoding="utf-8")

    outcome = application.finalize_run(runtime, run_id, callables=_stage_table(), facts=StageFacts())

    assert outcome["status"] == status


def test_terminal_export_failure_does_not_leave_unexecutable_repair_work(tmp_path):
    """A stopped run reports the failed export; only the live dispatcher may hand constrained repair out."""
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    store = application._store(runtime, run_id, validate_authority=False)

    outcome = application._terminal_stage(
        store,
        run_id,
        "phase-8-export",
        lambda: 4,
        StageFacts(),
    )

    assert outcome.status == "failed"
    assert not any(
        job.job_id.startswith("repair-phase-8-export-")
        for job in store.ledger(run_id).jobs
    )


def test_a_stage_inside_its_retry_delay_still_gets_its_one_terminal_attempt(tmp_path):
    """A stage that just failed in ordinary dispatch carries a retry delay. The terminal path passes
    each stage once and never comes back, so honouring that delay means never retrying it at all —
    and the run's single failure is reported twice, the second time with the delay's own wording
    standing in for a cause.
    """
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    store = application._store(runtime, run_id, validate_authority=False)

    first = application._terminal_stage(store, run_id, "phase-8-audit", lambda: 4, StageFacts())
    assert first.status == "failed"
    delayed = next(job for job in store.ledger(run_id).jobs if job.job_id == "phase-8-audit")
    assert delayed.not_before, "the failure did not leave the retry delay this test is about"

    attempts = []

    def audit():
        attempts.append("ran")
        return 0

    second = application._terminal_stage(store, run_id, "phase-8-audit", audit, StageFacts())

    assert attempts == ["ran"], "the terminal pass skipped the stage over a delay nothing will lift"
    assert second.ok is True
    assert second.status == "completed"


def test_a_terminal_stage_the_finalizer_could_not_attempt_is_not_logged_as_a_stage_failure(tmp_path):
    """The operator-facing half of the same rule. A stage whose retries the dispatcher already
    abandoned cannot be re-driven here, and what the operator then receives — the ledger event the
    gateway streams and the metrics counter buckets, and the issue in `operator-actions.json` — has to
    say the stage was not attempted. Reported as a failure it is a second, invented failure laid over
    the real one.
    """
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    store = application._store(runtime, run_id, validate_authority=False)

    # The stage reaches the terminal pass already abandoned at its retry bound and with its session
    # lost — the one state the finalizer must report rather than resolve.
    audit = handlers.HANDLERS_BY_ID["phase-8-audit"]
    stage = stage_execution.stage_job(audit)
    store.add_job(run_id, stage.model_copy(update={"retry": stage.retry.model_copy(update={"max_attempts": 1})}))
    claim = store.claim(run_id, ENGINE_CLAIMANT, job_id=audit.handler_id)
    store.fail(run_id, audit.handler_id, claim.claim_token, {"outcome": "failed", "ok": False, "detail": "x"})
    store.abandon_exhausted_retry(run_id, audit.handler_id)
    store.requeue(run_id, audit.handler_id)
    store.claim(run_id, ENGINE_CLAIMANT, job_id=audit.handler_id)

    attempts = []
    outcome = application.finalize_run(
        runtime, run_id,
        callables=_stage_table(reindex_and_audit=lambda: attempts.append("ran") or 0),
        facts=StageFacts(),
    )

    assert attempts == [], "the finalizer re-drove a stage it was supposed to report as unattempted"
    assert outcome["operations"]["audit"]["status"] == "uncertain"

    stage_events = [
        row for row in store.ledger(run_id).events
        if "audit accumulated evidence" in row.message and row.operation.startswith("stage-")
    ]
    assert [(row.operation, row.level) for row in stage_events] == [
        ("stage-started", "INFO"), ("stage-degraded", "WARN"),
    ]

    issues = json.loads(
        Path(runtime.layout.runs_dir, run_id, "artifacts", "operator-actions.json").read_text(encoding="utf-8")
    )["issues"]
    # The issue the finalizer itself raises for this operation; the ledger's own restart-blocked
    # handover is a separate row with its own cause, and this assertion is about ours.
    finalizer_issues = [
        row for row in issues if row.get("stage") == "phase-8-audit" and row.get("impact") == "audit"
    ]
    assert len(finalizer_issues) == 1, issues
    assert finalizer_issues[0]["classification"] == "authority_required"
    assert "failed" not in finalizer_issues[0]["action_summary"]
    assert finalizer_issues[0]["error"].startswith("not attempted:"), finalizer_issues[0]["error"]


def test_a_stage_that_knows_why_it_fell_short_says_so_instead_of_its_exit_status(tmp_path):
    """An exit status is one number for every way a stage can miss its postcondition, so the operator
    reads the same `teardown exited 4` whether the connection is still up, the agent's cleanup failed
    verification, or Phase 9's closer never completed so there is no cleanup result to verify.
    They need different actions, and only the stage's own postcondition can tell them apart.
    """
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)

    outcome = application.finalize_run(
        runtime, run_id,
        callables=_stage_table(teardown=lambda: 4),
        facts=StageFacts(phase_nine_closed=False),
    )

    assert outcome["operations"]["teardown"]["status"] == "failed"
    assert outcome["operations"]["teardown"]["detail"] == (
        "Phase 9's closer did not complete, so no cleanup result was published and none could "
        "be verified — whatever this run created may still be standing (teardown exited 4)"
    ), "the stage's own reason and its exit status are both what an operator needs"


def test_a_stage_whose_only_evidence_is_its_exit_status_still_reports_it(tmp_path):
    """The other half: a postcondition that sees nothing wrong leaves the status to speak alone. The
    export stage declares one, and when it is met while the callable still failed, the status is the
    only thing left to tell an operator.
    """
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)

    outcome = application.finalize_run(
        runtime, run_id,
        callables=_stage_table(export_findings=lambda: 9),
        facts=StageFacts(envelope_assembled=True),
    )

    # The stage settles reduced, which appends its own clause — what matters is that the status is
    # still what the operator is told, because the postcondition had nothing to add.
    assert outcome["operations"]["envelope"]["detail"].startswith("export_findings exited 9")


def test_the_teardown_callable_records_whether_phase_nine_closed(tmp_path):
    """The fact that selects the Phase-9 wording is produced here and nowhere else, so a test that
    hands it in by hand leaves the half that decides *when* an operator sees it unasserted. Both
    states matter: a run that never minted the closer, and one whose closer exists but did not
    complete — the second is a run that did reach Phase 9, and the wording must not claim otherwise.
    """
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    store = application._store(runtime, run_id, validate_authority=False)
    closer = engine.SKILL_GROWTH_JOB

    # The teardown callable reaches only the ledger and the run folder, so the command table the
    # other stages need is not part of what this asserts.
    callables, facts = stage_callables.build_stage_callables(
        runtime, run_id, "fixed", spec=None,
        commands=SimpleNamespace(workflow_store=lambda _runtime, writes=False: store))

    assert callables["teardown"]() == 4
    assert facts.phase_nine_closed is False, "no closer job at all"

    store.add_job(run_id, WorkflowJob(
        job_id=closer, objective="close the run down", phase="9", agent_contract="close",
        agent_execution_version=workflow_models.AGENT_EXECUTION_VERSION))
    claim = store.claim(run_id, ENGINE_CLAIMANT, job_id=closer)
    store.fail(run_id, closer, claim.claim_token, {"outcome": "failed", "ok": False, "detail": "x"})

    assert callables["teardown"]() == 4
    assert facts.phase_nine_closed is False, "a closer that did not complete is not a closed Phase 9"

    detail = handlers.HANDLERS_BY_ID["phase-9-teardown"].check(
        stage_execution.state(store, run_id), exit_status=4, context=facts).detail
    assert "Phase 9's closer did not complete" in detail, detail


def test_an_audit_the_finalizer_could_not_attempt_publishes_incomplete_not_failed(tmp_path):
    """`audit_state` is published in the terminal outcome and in the AIST envelope, so it is what an
    integrator reads about whether this run's evidence was audited. A stage nobody attempted did not
    fail, and "incomplete" is the value this field already has for work that did not happen — saying
    "failed" reinstates the invented failure one field after the event and the issue stopped saying it.
    """
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    audit = handlers.HANDLERS_BY_ID["phase-8-audit"]
    store = application._store(runtime, run_id, validate_authority=False)
    store.add_job(run_id, stage_execution.stage_job(audit))
    later = application._store(runtime, run_id, validate_authority=False)
    later.now = lambda: (datetime.datetime.now().astimezone() + datetime.timedelta(hours=1)).isoformat()
    later.claim(run_id, "another-worker", job_id=audit.handler_id)

    outcome = application.finalize_run(
        runtime, run_id, callables=_stage_table(reindex_and_audit=lambda: 0), facts=StageFacts())

    assert outcome["operations"]["audit"]["status"] == "held"
    assert outcome["terminal_outcome"]["audit_state"] == "incomplete"


def test_a_terminal_stage_that_succeeded_is_logged_as_completed(tmp_path):
    """The fourth row of the same table, asserted rather than filtered on. The one existing case that
    names `stage-completed` filters the ledger for it and asserts over the result, so a mapping that
    stopped producing the name leaves an empty list and a vacuous pass.
    """
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)

    outcome = application.finalize_run(
        runtime, run_id, callables=_stage_table(record_coverage=lambda: 0),
        facts=StageFacts(scenario_counts_surface=False))

    assert outcome["operations"]["coverage"]["status"] == "completed"
    store = application._store(runtime, run_id, validate_authority=False)
    stage_events = [
        row for row in store.ledger(run_id).events
        if "record coverage" in row.message and row.operation.startswith("stage-")
    ]
    assert [(row.operation, row.level) for row in stage_events] == [
        ("stage-started", "INFO"), ("stage-completed", "INFO"),
    ]


def test_a_terminal_stage_that_really_failed_is_logged_as_a_stage_failure(tmp_path):
    """The other half of the same table, and the one that must not be softened. A stage that ran and
    failed is published as a failure; a table that answered `stage-degraded` for it would be the
    mirror of publishing a stage that never ran as a failure, and an operator reading WARN would see
    a run that lost its audit as a run that merely degraded.
    """
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)

    outcome = application.finalize_run(
        runtime, run_id, callables=_stage_table(reindex_and_audit=lambda: 4), facts=StageFacts())

    assert outcome["operations"]["audit"]["status"] == "failed"
    store = application._store(runtime, run_id, validate_authority=False)
    stage_events = [
        row for row in store.ledger(run_id).events
        if "audit accumulated evidence" in row.message and row.operation.startswith("stage-")
    ]
    assert [(row.operation, row.level) for row in stage_events] == [
        ("stage-started", "INFO"), ("stage-failed", "ERROR"),
    ]
    issues = json.loads(
        Path(runtime.layout.runs_dir, run_id, "artifacts", "operator-actions.json").read_text(encoding="utf-8")
    )["issues"]
    audit_issues = [row for row in issues if row.get("stage") == "phase-8-audit" and row.get("impact") == "audit"]
    assert [row["classification"] for row in audit_issues] == ["engine_defect"]
    assert "failed" in audit_issues[0]["action_summary"]


def test_a_stage_held_short_of_its_restart_policy_is_reported_held_not_uncertain(tmp_path):
    """`held` and `uncertain` are the two ways the finalizer is refused, and they differ in what they
    ask of a person: `uncertain` says a non-repeatable effect may already have landed, `held` says the
    stage was simply not available. A run that reports the second as the first sends an operator to
    check a durable destination nothing wrote to.
    """
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    # Claimed by another worker that is still inside its own attempt: recovery only reclaims a stage
    # whose claim predates this pass, so the row stays RUNNING and the finalizer cannot have it. The
    # second store exists only to date that claim after the finalizer's own clock.
    audit = handlers.HANDLERS_BY_ID["phase-8-audit"]
    store = application._store(runtime, run_id, validate_authority=False)
    store.add_job(run_id, stage_execution.stage_job(audit))
    later = application._store(runtime, run_id, validate_authority=False)
    later.now = lambda: (datetime.datetime.now().astimezone() + datetime.timedelta(hours=1)).isoformat()
    later.claim(run_id, "another-worker", job_id=audit.handler_id)

    attempts = []
    outcome = application.finalize_run(
        runtime, run_id,
        callables=_stage_table(reindex_and_audit=lambda: attempts.append("ran") or 0), facts=StageFacts())

    assert attempts == []
    assert outcome["operations"]["audit"]["status"] == "held"
    assert outcome["operations"]["audit"]["detail"].startswith("not attempted:")
    store = application._store(runtime, run_id, validate_authority=False)
    stage_events = [
        row for row in store.ledger(run_id).events
        if "audit accumulated evidence" in row.message and row.operation.startswith("stage-")
    ]
    assert [(row.operation, row.level) for row in stage_events] == [
        ("stage-started", "INFO"), ("stage-degraded", "WARN"),
    ]


def test_ordinary_dispatch_still_holds_a_failed_stage_inside_its_retry_delay(tmp_path):
    """The counterpart to the terminal pass: a dispatcher that comes back IS what a retry delay spaces
    attempts across, so it waits. Without this, turning the delay off everywhere passes the suite, and
    a stage that failed on a condition needing time to clear is hammered on every tick.
    """
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    store = application._store(runtime, run_id, validate_authority=False)
    handler = handlers.HANDLERS_BY_ID["phase-8-audit"]

    performed = []
    with pytest.raises(engine.StageFailed):
        engine.run_stage(
            store, run_id, handler, store.now(), {handler.callable_name: lambda: 4}, {}, performed,
            mode="unattended", load_spec=None,
        )
    assert performed and performed[-1]["ok"] is False

    attempts = []
    decision = engine.run_stage(
        store, run_id, handler, store.now(),
        {handler.callable_name: lambda: attempts.append("ran") or 0}, {}, [],
        mode="unattended", load_spec=None,
    )

    assert attempts == [], "ordinary dispatch retried the stage before its delay expired"
    assert decision is not None and decision.wait_reason is WaitReason.RETRY_BACKOFF


def test_a_held_publish_is_reported_as_uncertain_rather_than_re_driven(tmp_path):
    """An interrupted publish is held for a person, because committing a second durable snapshot is
    their call. The finalizer must say that it did not attempt the stage: a hold reported as a failure
    puts the reason it waited into the operator action's `error`, which then reads as the cause of a
    failure that never happened.
    """
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    store = application._store(runtime, run_id, validate_authority=False)
    store.add_job(run_id, stage_execution.stage_job(handlers.HANDLERS_BY_ID["phase-8-publish"]))
    store.claim(run_id, ENGINE_CLAIMANT, job_id="phase-8-publish")

    attempts = []
    outcome = application._terminal_stage(
        store, run_id, "phase-8-publish", lambda: attempts.append("ran") or 0, StageFacts())

    assert attempts == [], "a publish held for a person was re-driven by the finalizer"
    assert outcome.ok is False
    assert outcome.status == "uncertain"
    assert outcome.detail.startswith("not attempted:"), outcome.detail


def test_a_reduced_export_is_handed_back_as_settled_with_one_operator_action(tmp_path):
    """The stage settled, so the handback must say so and the shortfall must be named once.

    `_perform` appended a failed attempt row before the reduced settlement rewrote the ledger. Left as
    it was, the finalizer reports a stage the ledger calls completed as failed, and records the generic
    "resolve the failed export" action ON TOP of the accurate "re-deliver the excluded findings" one —
    two operator actions for one shortfall.
    """
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    Path(runtime.layout.runs_dir, run_id, application.aist_export_mod.REPORT_FILENAME).write_text(
        json.dumps({
            "type": "DAST", "findings": [],
            "dast_run_metadata": {
                "run_id": run_id,
                "excluded_findings": [{"finding_ref": "agent-1", "validation_codes": ["X"]}],
                "excluded_findings_total": 1,
                "excluded_findings_truncated": False,
            },
        }), encoding="utf-8")

    outcome = application.finalize_run(
        runtime, run_id,
        callables=_stage_table(export_findings=lambda: 4),
        facts=StageFacts(envelope_assembled=True),
    )

    assert outcome["operations"]["envelope"]["ok"] is True
    actions = json.loads(
        Path(runtime.layout.runs_dir, run_id, "artifacts", "operator-actions.json")
        .read_text(encoding="utf-8"))["issues"]
    export_actions = [row for row in actions if row.get("stage") == "phase-8-export"]
    assert len(export_actions) == 1
    assert "excluded" in export_actions[0]["action_summary"]


def test_a_settled_teardown_is_not_verified_and_dropped_a_second_time(tmp_path, monkeypatch):
    """A teardown stage visited again after a verified release settles from its own record.

    Re-entering `close_down` re-verifies cleanup against the closer's CURRENT job and attempt and
    rewrites `teardown.json`: a `cleanup_verified` that flips turns a completed teardown into an
    incomplete one with an operator action, and drops the connection a second time.
    """
    from dastlib.cli import registry as registry_mod

    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    artifacts = Path(runtime.layout.runs_dir) / run_id / "artifacts"
    artifacts.mkdir(exist_ok=True)
    (artifacts / "teardown.json").write_text(
        json.dumps({"run_id": run_id, "ok": True, "cleanup_verified": True}), encoding="utf-8")
    monkeypatch.setattr(
        host_release_mod, "close_down",
        lambda *_a, **_k: pytest.fail("a settled teardown was verified again"))
    monkeypatch.setattr(
        host_release_mod, "release_host",
        lambda *_a, **_k: pytest.fail("a settled teardown dropped the connection again"))
    callables, facts = registry_mod._stage_callables(runtime, run_id, "")

    assert callables["teardown"]() == 0
    assert facts.teardown_complete is True


def test_the_teardown_stage_verifies_the_closing_attempt_that_actually_closed_this_run(tmp_path):
    """`close_down` compares the cleanup artifact and every evidence row against the job and attempt it is
    given, so the stage has to name the right one. Naming the wrong attempt — or any job that is not the
    completed closer — makes honest cleanup proof read as another job's, and every run then ends with its
    cleanup unverified and the operator's host still on the connection the run raised.
    """
    from dastlib.cli import registry as registry_mod
    from dastlib.secret_scrub import ProjectRedactor

    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    runs_dir = Path(runtime.layout.runs_dir)
    artifacts = runs_dir / run_id / "artifacts"
    closer = engine.SKILL_GROWTH_JOB
    kernel.jdump(run_folder.resolved_target_file(str(runs_dir), run_id),
                 {"target_id": "fixed", "env_rules": "full"})

    # The closer settled on its SECOND attempt, and its evidence says so.
    store = application.workflow_store_mod.WorkflowStore(
        str(runs_dir), redactor=ProjectRedactor((), ()), project_root=str(runtime.layout.project_root))
    store.add_job(run_id, WorkflowJob(
        job_id=closer, agent_contract="close", agent_execution_version=1,
        purpose="custom", objective="Close the run", phase="9", env_rules="full"))
    first = store.claim(run_id, "worker", job_id=closer)
    store.fail(run_id, closer, first.claim_token, {"outcome": "failed"})
    store.requeue(run_id, closer)
    second = store.claim(run_id, "worker", job_id=closer)
    write_closing_run(
        runs_dir, run_id, env_rules="full",
        runbook={"resources": [{"status": "ready",
            "resource": "dependency:server", "resource_id": "server-1", "kind": "dependency",
            "created_this_run": True, "ownership_marker": "run-marker",
        }]},
        cleanup={"attempt": second.attempt, "resources": [{
            "resource": "dependency:server", "resource_id": "server-1", "kind": "dependency",
            "created_this_run": True, "ownership_verified": True, "outcome": "cleaned",
            "evidence_seqs": [1],
        }]},
    )
    write_closer_evidence(runs_dir, run_id, attempt=second.attempt)
    store.complete(run_id, closer, second.claim_token, {"outcome": "settled"})

    callables, facts = registry_mod._stage_callables(runtime, run_id, "")

    assert callables["teardown"]() == 0
    assert facts.teardown_complete is True
    settled = json.loads((artifacts / "teardown.json").read_text(encoding="utf-8"))
    assert settled["cleanup_verified"] is True, (
        "the stage verified the run's cleanup against a closing attempt that did not produce it")

    # The other state of the fact that selects teardown's shortfall wording, produced here rather
    # than handed in. A run whose closer DID complete must not be told its closer did not: that
    # sentence sends an operator to Phase 9 for a phase that finished and leaves the connection — the
    # real shortfall — unnamed.
    assert facts.phase_nine_closed is True
    # The one fact that differs in the state this wording is for: the closer completed and the
    # connection did not come down, which is the combination the stage reports as a shortfall.
    detail = handlers.HANDLERS_BY_ID["phase-9-teardown"].check(
        stage_execution.state(store, run_id),
        exit_status=4,
        context=dataclasses.replace(facts, teardown_complete=False),
    ).detail
    assert detail.startswith("teardown left the connection up"), detail


def test_a_run_whose_closer_never_settled_does_not_report_its_cleanup_as_verified(tmp_path):
    """A closer that exhausted its retries never said what it cleaned, and the run still reaches teardown
    because the remaining phases are owed either way. There is then no attempt whose evidence the cleanup
    could be attributed to, so the stage reports the run as not torn down rather than writing a teardown
    record that claims a verification nobody performed.
    """
    from dastlib.cli import registry as registry_mod
    from dastlib.secret_scrub import ProjectRedactor

    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    runs_dir = Path(runtime.layout.runs_dir)
    (runs_dir / run_id / "snapshot").mkdir(parents=True, exist_ok=True)
    store = application.workflow_store_mod.WorkflowStore(
        str(runs_dir), redactor=ProjectRedactor((), ()), project_root=str(runtime.layout.project_root))
    store.add_job(run_id, WorkflowJob(
        job_id=engine.SKILL_GROWTH_JOB, agent_contract="close", agent_execution_version=1,
        purpose="custom", objective="Close the run", phase="9"))
    claim = store.claim(run_id, "worker", job_id=engine.SKILL_GROWTH_JOB)
    store.fail(run_id, engine.SKILL_GROWTH_JOB, claim.claim_token,
               {"outcome": "failed", "detail": "the closer refused the same way every time"},
               cause=workflow_models.FailureCause(futile=True))

    callables, facts = registry_mod._stage_callables(runtime, run_id, "")

    assert callables["teardown"]() == 4
    assert facts.teardown_complete is False
    assert not (runs_dir / run_id / "artifacts" / "teardown.json").exists()


def test_a_terminal_stage_is_judged_by_what_it_established_not_by_an_empty_slate(tmp_path):
    """Several postconditions read a fact the stage body writes rather than an artifact — whether an
    envelope was assembled, whether teardown released the connection. Given an empty mapping instead of
    the one the stages write into, the terminal path reports every such stage as not having happened
    however well it ran, and the run's delivery quality is then computed from that fiction.
    """
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    facts = StageFacts()

    def export():
        facts.envelope_assembled = True
        return 0

    outcome = application.finalize_run(
        runtime, run_id, callables=_stage_table(export_findings=export), facts=facts)

    assert outcome["operations"]["envelope"]["ok"] is True


def test_finalization_never_repeats_an_interrupted_durability_effect(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    store = application._store(runtime, run_id, validate_authority=False)
    handler = application.handlers_mod.HANDLERS_BY_ID["phase-8-publish"]
    store.add_job(run_id, WorkflowJob(
        job_id=handler.handler_id,
        executor="workflow-engine",
        purpose="mechanical",
        objective=handler.objective,
        origin="engine",
        phase=handler.phase,
        required=True,
        required_outputs=[f"{handler.handler_id}-postcondition"],
        retry={"on_restart": "fail"},
    ))
    store.claim(run_id, "workflow-engine", job_id=handler.handler_id)
    callables = _stage_table(
        publish=lambda: pytest.fail("an uncertain external effect was repeated"))

    outcome = application.finalize_run(runtime, run_id, callables=callables, facts=StageFacts())

    assert outcome["complete"] is True
    assert outcome["operations"]["durability"]["status"] == "uncertain"
    assert outcome["status"] == "failed"


def _publish_intent(runtime, run_id):
    store = application._store(runtime, run_id, validate_authority=False)
    handler = application.handlers_mod.HANDLERS_BY_ID["phase-8-publish"]
    store.add_job(run_id, WorkflowJob(
        job_id=handler.handler_id,
        executor="workflow-engine",
        purpose="mechanical",
        objective=handler.objective,
        origin="engine",
        phase=handler.phase,
        required=True,
        required_outputs=[f"{handler.handler_id}-postcondition"],
        retry={"on_restart": "fail"},
    ))
    claim = store.claim(run_id, "workflow-engine", job_id=handler.handler_id)
    intent = store.record_publication_intent(
        run_id,
        claim.job_id,
        claim.claim_token,
        {
            "publication_id": f"{run_id}:{claim.job_id}:{claim.attempt}",
        },
    )
    return store, claim, intent


def test_finalization_recovers_the_exact_landed_publication_without_repeating_it(
        tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    store, claim, _intent = _publish_intent(runtime, run_id)
    monkeypatch.setattr(
        application.sync_runtime_mod, "publication_recorded", lambda *_a, **_k: (True, ""))
    callables = _stage_table(
        publish=lambda: pytest.fail("the landed publication was repeated"))

    outcome = application.finalize_run(runtime, run_id, callables=callables, facts=StageFacts())

    assert outcome["complete"] is True
    row = next(job for job in store.ledger(run_id).jobs if job.job_id == claim.job_id)
    assert row.status == "completed"


def test_absent_publication_tag_requeues_the_same_stage_without_a_second_recovery_state(
        tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    store, claim, _intent = _publish_intent(runtime, run_id)
    monkeypatch.setattr(
        application.sync_runtime_mod, "publication_recorded", lambda *_a, **_k: (False, "absent"))

    assert application._recover_terminal_publication(runtime, store, run_id) is None
    row = next(job for job in store.ledger(run_id).jobs if job.job_id == claim.job_id)
    assert row.status == "pending"
    assert row.restart_blocked is False


def test_a_publication_that_spent_its_retry_bound_is_not_published_again_by_finalization(tmp_path, monkeypatch):
    """Each finalization that finds the publication's tag absent hands the stage back, and each hand-back
    is a handout that ended without a result. The one that reaches the bound holds the stage for a person;
    a later finalization that still finds no tag must leave it held rather than publish again."""
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    store, claim, _intent = _publish_intent(runtime, run_id)
    monkeypatch.setattr(
        application.sync_runtime_mod, "publication_recorded", lambda *_a, **_k: (False, "absent"))
    for _ in range(claim.retry.max_attempts - 1):
        application._recover_terminal_publication(runtime, store, run_id)
        again = store.claim(run_id, "workflow-engine", job_id=claim.job_id)
        store.record_publication_intent(
            run_id, again.job_id, again.claim_token, {"publication_id": f"{run_id}:{again.job_id}:{again.attempt}"},
        )
    application._recover_terminal_publication(runtime, store, run_id)
    held = next(job for job in store.ledger(run_id).jobs if job.job_id == claim.job_id)
    assert held.spent_its_bound, "the hand-backs did not reach the bound this case is about"

    assert application._recover_terminal_publication(runtime, store, run_id) is None

    row = next(job for job in store.ledger(run_id).jobs if job.job_id == claim.job_id)
    assert (row.status, row.attempt) == ("failed", held.attempt), "a held publication was handed out again"


def test_incomplete_run_handback_records_the_failed_business_operation_and_finishes_the_rest(tmp_path, monkeypatch):
    cases = (("coverage", "return"), ("envelope", "system-exit"), ("durability", "exception"))
    for operation_name, failure in cases:
        with monkeypatch.context():
            runtime = _runtime(tmp_path / operation_name)
            run_id = _finalizable_run(runtime)

            def successful(*_args, **_kwargs):
                return 0

            def broken(*_args, _failure=failure, **_kwargs):
                if _failure == "return":
                    return 7
                if _failure == "system-exit":
                    raise SystemExit(6)
                raise RuntimeError("finalization fault")

            callables = _stage_table(
                record_coverage=broken if operation_name == "coverage" else successful,
                export_findings=broken if operation_name == "envelope" else successful,
                publish=broken if operation_name == "durability" else successful,
            )

            outcome = application.finalize_run(runtime, run_id, callables=callables, facts=StageFacts())

            assert outcome["complete"] is True
            failed = outcome["operations"][operation_name]
            assert failed["status"] == "failed" and failed["ok"] is False
            assert all(
                name in outcome["operations"]
                for name in ("coverage", "envelope", "audit", "teardown", "durability")
            )
            state = json.loads(
                Path(runtime.layout.runs_dir, run_id, "run-state.json").read_text(encoding="utf-8"))
            assert state["lifecycle"] == "failed"
            assert "status" not in state["terminal_outcome"]


def test_terminal_handback_survives_operator_action_storage_failure(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    run_dir = Path(runtime.layout.runs_dir) / run_id
    (run_dir / "run-state.json").write_text(json.dumps({
        "version": 1, "run_id": run_id, "phase": "8", "target_name": "fixed", "audit_done": True,
    }), encoding="utf-8")
    (run_dir / application.aist_export_mod.REPORT_FILENAME).write_text(json.dumps({
        "findings": [], "dast_run_metadata": {"run_id": run_id},
    }), encoding="utf-8")
    (run_dir / "artifacts").mkdir(exist_ok=True)
    (run_dir / "artifacts" / "teardown.json").write_text(json.dumps({
        "ok": True, "cleanup_verified": True,
    }), encoding="utf-8")
    monkeypatch.setattr(
        application.operator_actions_mod,
        "record",
        lambda *_a, **_k: (_ for _ in ()).throw(PermissionError("operator-actions.json")),
    )
    callables = _stage_table(
        record_coverage=lambda: 7,
        export_findings=lambda: 0,
        reindex_and_audit=lambda: 0,
        teardown=lambda: 0,
        publish=lambda: 0,
    )

    outcome = application.finalize_run(runtime, run_id, callables=callables, facts=StageFacts())

    assert outcome["complete"] is True
    assert outcome["status"] == "failed"
    assert "status" not in outcome["terminal_outcome"]
    report = json.loads(
        (run_dir / application.aist_export_mod.REPORT_FILENAME).read_text(encoding="utf-8"))
    metadata = report["dast_run_metadata"]
    assert metadata["operator_actions_persisted"] is False
    assert metadata["operator_actions_total"] == 1
    assert metadata["operator_actions_truncated"] is True


def test_the_published_report_states_the_spend_of_the_closing_sessions_too(tmp_path):
    """The envelope is assembled in Phase 8; the report finalization publishes states the whole run's spend."""
    from dastlib.run import session_registry

    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    run_dir = Path(runtime.layout.runs_dir) / run_id
    (run_dir / "run-state.json").write_text(json.dumps({
        "version": 1, "run_id": run_id, "phase": "9", "target_name": "fixed", "audit_done": True,
    }), encoding="utf-8")
    (run_dir / application.aist_export_mod.REPORT_FILENAME).write_text(json.dumps({
        "findings": [], "dast_run_metadata": {"run_id": run_id, "token_usage": {"total": {"output": 100}}},
    }), encoding="utf-8")
    (run_dir / "artifacts").mkdir(exist_ok=True)
    (run_dir / "artifacts" / "teardown.json").write_text(json.dumps({"ok": True, "cleanup_verified": True}),
                                                          encoding="utf-8")
    for job_id, phase, output in (("floor-authn", "6", 100), ("phase-9-skill-growth", "9", 40)):
        transcript = tmp_path / f"{job_id}.jsonl"
        transcript.write_text(json.dumps({"type": "assistant", "timestamp": "2026-08-16T10:00:00Z", "message": {
            "id": job_id, "usage": {"input_tokens": 1, "output_tokens": output}}}) + "\n", encoding="utf-8")
        session_registry.register(
            runtime.layout.runs_dir, run_id, session_id=job_id, facts=session_registry.SessionUpdate(
                job_id=job_id, attempt=1, phase=phase, agent_type="dast-job", transcript=str(transcript)))
    published = []

    def publish():
        report = json.loads((run_dir / application.aist_export_mod.REPORT_FILENAME).read_text(encoding="utf-8"))
        published.append(report["dast_run_metadata"]["token_usage"])
        return 0

    application.finalize_run(runtime, run_id, callables=_stage_table(
        record_coverage=lambda: 0, export_findings=lambda: 0, reindex_and_audit=lambda: 0, teardown=lambda: 0,
        publish=publish,
    ), facts=StageFacts())

    assert published and published[0]["total"]["output"] == 140
    assert published[0]["by_phase"]["9"]["output"] == 40


def test_a_credential_the_run_depends_on_is_reported_before_the_run_depends_on_it(tmp_path, monkeypatch):
    """An access that has stopped working otherwise reaches the operator as a source that contributed
    nothing — a smaller estate rather than a broken credential. Each is stated at the start of the run
    instead, working or not, so a reduced pool cannot be mistaken for the whole of it."""
    runtime = _runtime(tmp_path)
    runtime.settings.org = {
        "aws": {"profiles": {"probe-prod": {"source": "sso"}}},
        "atlassian": {"site_url": "https://tracker.example", "jira_credential_ref": "jira-ro"},
    }
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: _Scenario())
    monkeypatch.setattr(
        application.connection_mod, "raise_connection", _raised
    )
    # The profile's session has expired and the credential store holds nothing for the ref: exactly the
    # state the failing run was in, and the state that produced no log line at all.
    identity_calls = []
    monkeypatch.setattr(subprocess, "run", expired_sso_sessions(calls=identity_calls))

    ready = application.bootstrap(
        runtime,
        application.BootstrapRequest(target="fixed", mode="attended", connection="direct"),
    )

    # Asserted before anything else: without it this case passes on a real expired session on the host,
    # which is a check that measured nothing and reads exactly like one that worked.
    assert identity_calls and identity_calls[0][:3] == ["aws", "sts", "get-caller-identity"]

    ledger = workflow_store.WorkflowStore(runtime.layout.runs_dir).ledger(ready.run_id)
    lines = [event.message for event in ledger.events]
    aws = next(line for line in lines if "access aws:probe-prod" in line)
    assert "unavailable" in aws and "Token has expired" in aws
    atlassian = next(line for line in lines if "access atlassian:jira-ro" in line)
    assert "unavailable" in atlassian
    # And the run carries the consequence, not only the two lines: a smaller pool must not read as
    # the whole estate.
    degraded = next(event for event in ledger.events if event.operation == "stage-degraded")
    assert degraded.level == "WARN"
    assert "aws:probe-prod" in degraded.message and "atlassian:jira-ro" in degraded.message


def test_a_run_whose_callback_channel_cannot_be_registered_says_so_at_the_start(tmp_path, monkeypatch):
    """A blind check concludes from an absent callback. With no channel reachable, that absence means
    nothing was tested — so the run states it before the checks run, rather than leaving the reason to be
    reconstructed from a run whose blind checks all reported nothing."""
    runtime = _runtime(tmp_path)
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: _Scenario())
    monkeypatch.setattr(
        application.connection_mod, "raise_connection", _raised
    )
    monkeypatch.setattr(
        application.oob_mod, "probe",
        lambda _runs_dir, _run_id, **_kwargs: application.oob_mod.Channel(
            "", "", "2026-09-10T09:00:00", "unavailable", "the client printed no payload domain"),
    )

    ready = application.bootstrap(
        runtime,
        application.BootstrapRequest(target="fixed", mode="attended", connection="direct"),
    )

    ledger = workflow_store.WorkflowStore(runtime.layout.runs_dir).ledger(ready.run_id)
    degraded = next(
        event for event in ledger.events
        if event.operation == "stage-degraded" and "callback channel" in event.message)
    assert degraded.level == "WARN"
    assert "the client printed no payload domain" in degraded.message
    # The status the plan actually writes, read from the constant: an operator who filters the plan by
    # what this warning names has to find those rows.
    from dastlib.domain import plan_models as plan_models_mod

    assert plan_models_mod.PlanRowStatus.CANNOT_PERFORM in degraded.message


def test_a_run_whose_callback_token_cannot_be_read_has_no_channel_and_goes_on(tmp_path, monkeypatch):
    """The plan settles its blind rows on the recorded channel, so the reason has to reach that record."""
    runtime = _runtime(tmp_path)
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: _Scenario())
    monkeypatch.setattr(application.connection_mod, "raise_connection", _raised)
    declared = application.org_config_mod.load_org_config
    monkeypatch.setattr(
        application.org_config_mod, "load_org_config",
        lambda root: {**declared(root), "oob": {"token_ref": "oob"}, "creds_path": str(tmp_path / "absent.json")})

    ready = application.bootstrap(
        runtime, application.BootstrapRequest(target="fixed", mode="attended", connection="direct"))

    assert application.oob_mod.run_has_no_channel(runtime.layout.runs_dir, ready.run_id)
    ledger = workflow_store.WorkflowStore(runtime.layout.runs_dir).ledger(ready.run_id)
    assert any(event.operation == "stage-degraded" and "credentials store cannot be read" in event.message
               for event in ledger.events)


def test_a_reachable_callback_channel_is_stated_without_publishing_a_run_payload_domain(tmp_path, monkeypatch):
    """The other half. The probe's own domain is not a channel any check uses, so the log names the
    server it reached rather than a host that would read as this run's."""
    runtime = _runtime(tmp_path)
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: _Scenario())
    monkeypatch.setattr(
        application.connection_mod, "raise_connection", _raised
    )
    monkeypatch.setattr(
        application.oob_mod, "probe",
        lambda _runs_dir, _run_id, **_kwargs: application.oob_mod.Channel(
            "abc123def456ghi789jkl.oast.example", "abc123def456ghi789jk",
            "2026-09-10T09:00:00", "bound", "registered"),
    )

    ready = application.bootstrap(
        runtime,
        application.BootstrapRequest(target="fixed", mode="attended", connection="direct"),
    )

    ledger = workflow_store.WorkflowStore(runtime.layout.runs_dir).ledger(ready.run_id)
    reachable = next(event for event in ledger.events if "oast.example" in event.message)
    assert reachable.operation == "stage-progress"


def test_a_failing_access_preflight_does_not_silence_the_callback_statement(tmp_path, monkeypatch):
    """Two unrelated Phase-0 diagnostics may not share a failure path: an AWS probe that raises would
    otherwise take the callback statement with it, in the run where it matters most."""
    runtime = _runtime(tmp_path)
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: _Scenario())
    monkeypatch.setattr(
        application.connection_mod, "raise_connection", _raised
    )

    def exploded(_org, **_kwargs):
        raise RuntimeError("the credentials store is unreadable")

    monkeypatch.setattr(application.access_preflight_mod, "check", exploded)
    monkeypatch.setattr(
        application.oob_mod, "probe",
        lambda _runs_dir, _run_id, **_kwargs: application.oob_mod.Channel(
            "abc123def456ghi789jkl.oast.example", "abc123def456ghi789jk",
            "2026-09-10T09:00:00", "bound", "registered"),
    )

    ready = application.bootstrap(
        runtime,
        application.BootstrapRequest(target="fixed", mode="attended", connection="direct"),
    )

    ledger = workflow_store.WorkflowStore(runtime.layout.runs_dir).ledger(ready.run_id)
    messages = [event.message for event in ledger.events]
    assert any("declared access preflight did not complete" in message for message in messages)
    assert any("oast.example" in message for message in messages)


def test_a_callback_probe_that_raises_is_recorded_and_does_not_end_the_run(tmp_path, monkeypatch):
    """A diagnostic that fails proves nothing about the channel, and a run refused by its own diagnostic
    tests nothing at all."""
    runtime = _runtime(tmp_path)
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *args, **kwargs: _prepared())
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: _Scenario())
    monkeypatch.setattr(
        application.connection_mod, "raise_connection", _raised
    )

    def exploded(_runs_dir, _run_id, **_kwargs):
        raise RuntimeError("the artifact tree is read-only")

    monkeypatch.setattr(application.oob_mod, "probe", exploded)

    ready = application.bootstrap(
        runtime,
        application.BootstrapRequest(target="fixed", mode="attended", connection="direct"),
    )

    ledger = workflow_store.WorkflowStore(runtime.layout.runs_dir).ledger(ready.run_id)
    degraded = next(
        event for event in ledger.events
        if event.operation == "stage-degraded" and "could not be probed" in event.message)
    assert "the artifact tree is read-only" in degraded.message


def _bootstrap_clean(runtime, monkeypatch, prepared):
    """Bootstrap with the Phase-0 diagnostics stubbed to a clean, deterministic state, so only the
    account statement under test can produce a `stage-degraded` event."""
    monkeypatch.setattr(application.run_prep_mod, "prepare", lambda *a, **k: prepared)
    monkeypatch.setattr(application.scenarios_registry_mod, "resolve", lambda _kind: _Scenario())
    monkeypatch.setattr(
        application.connection_mod, "raise_connection", _raised)
    monkeypatch.setattr(application.access_preflight_mod, "check", lambda _org, **_k: [])
    monkeypatch.setattr(
        application.oob_mod, "probe",
        lambda _runs_dir, _run_id, **_k: application.oob_mod.Channel(
            "abc123def456ghi789jkl.oast.example", "abc123def456ghi789jk",
            "2026-09-10T09:00:00", "bound", "registered"))
    ready = application.bootstrap(
        runtime, application.BootstrapRequest(target="fixed", mode="attended", connection="direct"))
    return workflow_store.WorkflowStore(runtime.layout.runs_dir).ledger(ready.run_id)


def test_a_run_states_the_operator_supplied_accounts_it_will_not_provision(tmp_path, monkeypatch):
    """An operator-supplied account whose key is absent is not provisioning work, so the run proceeds —
    but the gap is stated once at the start, named, rather than left to reconstruct from the scatter of
    inconclusive checks that need it. This is the whole point of the event, so it is protected."""
    prepared = _prepared()
    prepared["auth"] = {**prepared["auth"],
                        "unprovisionable_account_refs": ["lic-admin@test", "lic-user@test"]}

    ledger = _bootstrap_clean(_runtime(tmp_path), monkeypatch, prepared)

    degraded = next(
        event for event in ledger.events
        if event.operation == "stage-degraded" and "will not provision" in event.message)
    assert degraded.level == "WARN"
    assert "lic-admin@test" in degraded.message and "lic-user@test" in degraded.message


def test_a_run_with_no_unprovisionable_accounts_states_none(tmp_path, monkeypatch):
    """The other half: with no operator-supplied account absent, no such warning is emitted — the `if refs`
    guard fires on the populated case only, so inverting it would be caught."""
    ledger = _bootstrap_clean(_runtime(tmp_path), monkeypatch, _prepared())

    assert not any(
        event.operation == "stage-degraded" and "will not provision" in event.message
        for event in ledger.events)


def test_the_terminal_release_reports_a_run_whose_cleanup_was_verified_as_torn_down(tmp_path, monkeypatch):
    """The finalizer's fallback drops host networking when the stage itself fell short, and the verdict
    it then publishes is read back from the artifact `release_host` wrote rather than recomposed
    beside it. Only the "still not released" direction had evidence; this is the one where the terminal
    report flips to released, which is what an operator acts on when deciding the host is clean.
    """
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    runs_dir = Path(runtime.layout.runs_dir)
    artifacts = runs_dir / run_id / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    # Cleanup was verified by the closer; the connection record says it is still up.
    (artifacts / "teardown.json").write_text(json.dumps({
        "run_id": run_id, "ok": False, "cleanup_verified": True,
        "connection": {"mode": "protonvpn", "ok": False, "detail": "not dropped yet"},
    }), encoding="utf-8")
    monkeypatch.setattr(host_release_mod.connection_mod, "drop_connection", _dropped)

    facts = StageFacts()
    outcome = application.finalize_run(
        runtime, run_id, callables=_stage_table(teardown=lambda: 4), facts=facts,
    )

    settled = json.loads((artifacts / "teardown.json").read_text(encoding="utf-8"))
    assert settled["ok"] is True, "the artifact must record the release the finalizer performed"
    assert settled["connection"]["ok"] is True
    state = plan_models.RunState.model_validate(
        json.loads((runs_dir / run_id / "run-state.json").read_text(encoding="utf-8")))
    assert facts.teardown_complete is True, "the finalizer's own verdict, not just the report"
    assert state.terminal_outcome.teardown_state == "complete"
    assert outcome["complete"] is True


def test_a_teardown_stage_that_raises_still_leaves_the_host_off_the_runs_connection(tmp_path, monkeypatch):
    """A record the stage cannot read is that run's shortfall; the next run must not start on its VPN."""
    runtime = _runtime(tmp_path)
    run_id = _finalizable_run(runtime)
    artifacts = Path(runtime.layout.runs_dir) / run_id / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    (artifacts / "teardown.json").write_text(json.dumps({
        "run_id": run_id, "ok": False, "cleanup_verified": False,
        "connection": {"mode": "protonvpn", "ok": False, "detail": "not dropped yet"},
    }), encoding="utf-8")
    monkeypatch.setattr(host_release_mod.connection_mod, "drop_connection", _dropped)

    def unreadable():
        raise ValueError("the stored runbook does not validate")

    facts = StageFacts()
    application.finalize_run(runtime, run_id, callables=_stage_table(teardown=unreadable), facts=facts)

    settled = json.loads((artifacts / "teardown.json").read_text(encoding="utf-8"))
    assert settled["connection"]["ok"] is True
    assert facts.teardown_complete is False
