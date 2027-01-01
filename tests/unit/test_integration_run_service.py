import dataclasses
import json
import os
import subprocess
from types import SimpleNamespace

import pytest
from dastlib import aist_export, host_run_spool as spool, layout as layout_mod, run_folder
from dastlib.domain import plan_models
from dastlib.gateway import (
    admission,
    finalization_service,
    integrators,
    query_service,
    run_records,
    source_mirrors,
    stand_resolution,
    supervisor as run_supervisor,
)
from dastlib.gateway.execution_service import ExecutionRequest, execute
from dastlib.gateway.finalization_service import RunFinalization
from dastlib.gateway.stand_resolution import LiveStand, NoStand
from dastlib.integration_contract import (
    CONTRACT_VERSION,
    ContractErrorCode,
    DastContractError,
    DastRetestRequest,
    DastRunState,
    DastStartCommand,
    DastTrigger,
    DastTriggerResolution,
    RunEventCode,
)
from dastlib.registry import targets as targets_mod
from dastlib.run import plan_state
from dastlib.scenarios import registry as scenarios_registry_mod
from dastlib.stand_selection import GitRelation, StandSelection
from dastlib.store import history_store

from tests.conftest import EXAMPLE_TARGETS

SHA = "a" * 40


def _runtime(runtime):
    """What the gateway hands the admission service, read from the engine at call time.

    Built through the engine's own composition helper rather than assembled here, so a case that
    substitutes a loader, the clock or the run cap on the engine gets the substitute — and so this
    file does not carry a second mapping of those names onto the record.
    """
    return runtime.admission_runtime()


def _admitted_run(isolated_dast, monkeypatch):
    """A run admitted through the real gateway, with the stand selection its finalization is given."""
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    spec = _spec()
    runtime = dataclasses.replace(runtime, load_spec=lambda name: spec)
    integrator, _secret = _integrator(runtime)
    monkeypatch.setattr(admission, "_start_background", lambda *args: None)
    admitted = admission.admit_run(_runtime(runtime), integrator=integrator, command=_command(spec))
    run_id = admitted.accepted.run_id
    selection = StandSelection(
        targets_mod.integration_stand_candidates(spec)[0], GitRelation.EXACT, 0, (),
        DastTriggerResolution("GIT_BRANCH", "main", SHA, "2026-07-25T00:00:00Z"),
    )
    os.makedirs(run_folder.run_dir(runtime.layout.runs_dir, run_id), exist_ok=True)
    return runtime, integrator, run_id, selection


def _write_terminal_outcome(
    runtime,
    run_id,
    *,
    status="succeeded",
    report=True,
    source_verified=True,
    findings_complete=True,
    audit_state="complete",
    teardown_state="complete",
):
    """Persist the engine-owned hand-back fixture consumed by the gateway finalizer."""
    runs_dir = runtime.layout.runs_dir
    quality = {
        "succeeded": "complete",
        "completed_with_degradation": "degraded",
    }.get(status, "partial")
    plan_state.settle_completed_run(
        runs_dir,
        run_id,
        status=status,
        outcome=plan_models.TerminalOutcome(
            delivery_quality=quality,
            audit_state=audit_state,
            source_verified=source_verified,
            findings_complete=findings_complete,
            report_ref=aist_export.REPORT_FILENAME if report else "",
            teardown_state=teardown_state,
            operator_action_ids=[],
            finalized_at="2026-08-27T00:00:00Z",
        ),
    )
    report_path = run_folder.run_file(runs_dir, run_id, aist_export.REPORT_FILENAME)
    if report and os.path.exists(report_path):
        with open(report_path, encoding="utf-8") as handle:
            envelope = json.load(handle)
        metadata = envelope.setdefault("dast_run_metadata", {"run_id": run_id})
        metadata.update({
            "delivery_quality": quality,
            "audit_state": audit_state,
            "findings_complete": findings_complete,
        })
        with open(report_path, "w", encoding="utf-8") as handle:
            json.dump(envelope, handle)


def _spec(_runtime_unused=None, *, labels=None, commits=None):
    labels = labels or {"autonomous": "approved", "ownership": "shared"}
    commits = commits or {"acme-backend": SHA}
    return targets_mod.TargetSpec.from_mapping(
        {
            "name": "acme-backend",
            "description": "Cloud backend",
            "component_type": "api-backend",
            "product_family": "cloud",
            "environments": {
                "default_tier": "test",
                "test": {"rules": "full", "stands": ["qa"], "addresses": {"api": "https://{stand}.acme.example.test"}},
            },
            "assets": [{"id": "api", "required_checks": [{"id": "AUTH", "skill": "auth"}]}],
            # A `sources` entry is what `scenario_type_for` reads to select `source_driven` over `blackbox`
            # (no explicit `scenario_type` here, matching real target.yaml files authored before the field
            # existed). Every case in this file that builds a command against this spec assumes
            # REPOSITORY_TRIGGER + DECLARED_STANDS, which is `source_driven`'s declaration, not `blackbox`'s.
            "sources": [{"repo": "acme-backend", "path": ".", "role": "primary"}],
            "integration": {
                "enabled": True,
                "scenarios": ["autonomous"],
                "repository_keys": ["acme-backend"],
                "parameters": {
                    "schema": {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {"depth": {"enum": ["light", "deep"]}},
                        "required": ["depth"],
                    },
                    "defaults": {"depth": "light"},
                },
                "autonomous": {
                    "enabled": True,
                    "inventory": {
                        "source": "static",
                        "stands": [{"id": "qa", "labels": labels, "source_commits": commits}],
                    },
                    "eligibility": {
                        "required_labels": {"autonomous": "approved", "ownership": "shared"},
                        "denied_labels": {"ownership": ["personal", "developer"]},
                    },
                },
            },
        }
    )


def _integrator(runtime, targets=("acme-backend",)):
    conn = runtime.open_connection()
    public_id, secret = integrators.register(
        conn,
        name="aist",
        cidrs=["127.0.0.1/32"],
        targets=list(targets),
        policy=dict(integrators.DEFAULT_POLICY),
        expires_at=None,
        now=runtime.now(),
    )
    integrator = integrators.get_by_public_id(conn, public_id)
    conn.close()
    return integrator, secret


def _command(spec):
    capability = targets_mod.target_capability(
        spec, requires_repository=True, requires_stands=True,
    )
    return DastStartCommand(
        idempotency_key="launch-1",
        correlation_id="pipeline-1",
        target_id="acme-backend",
        capability_revision=capability.capability_revision,
        trigger=DastTrigger("acme-backend", "GIT_BRANCH", "main"),
        parameters={"depth": "light"},
    )


class _ExactHistory:
    def resolve_trigger(self, trigger, *, resolved_at):
        return DastTriggerResolution(trigger.type, trigger.ref, SHA, resolved_at)

    def relation(self, repository_key, candidate_commit, trigger_commit):
        return GitRelation.EXACT, 0

    # The fallback tier is unreachable behind an EXACT relation; both members are here so a case that
    # does reach it fails on the selection it asserts rather than on a missing protocol member.
    def default_branch(self, repository_key):
        return ""

    def committed_at(self, repository_key, commit):
        return None


def _standless_spec():
    """A `network` spec: autonomous, and declaring neither a repository nor an inventory of stands.

    The shape two cases need — the one that admits it and the one that executes it — and the shape the
    perimeter scenario actually has, which is why it carries `network_checks` and an empty
    `required_checks[]`.
    """
    return targets_mod.TargetSpec.from_mapping(
        {
            "name": "probe-estate",
            "description": "External perimeter",
            "component_type": "network-perimeter",
            "product_family": "probe",
            "scenario_type": "network",
            "environments": {"default_tier": "external", "external": {"rules": "read-only"}},
            "required_checks": [],
            "network_checks": [{"skill": "network-services"}],
            "integration": {
                "enabled": True,
                "scenarios": ["autonomous"],
                "parameters": {
                    "schema": {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {},
                    },
                    "defaults": {},
                },
                "autonomous": {"enabled": True},
            },
        }
    )


def _blackbox_spec():
    """A `blackbox` spec: declares `DECLARED_STANDS` but no `REPOSITORY_TRIGGER` — no `sources`, no
    `repository_key`. Enters stand selection (static inventory) without any commit to rank stands
    against, which is the diagonal `test_admission_rejects_a_missing_trigger_for_a_repository_bound_target`
    and `test_a_scenario_that_owes_no_repository_or_stands_is_admitted_rather_than_refused` do not cover
    between them: one requires a repository AND declares stands, the other requires neither.

    Two eligible stands whose declared priority inverts their id order, so a selection by priority is
    told apart from one that fell back to the id; and no `source_commits`, which only a
    repository-triggered scenario owes.
    """
    return targets_mod.TargetSpec.from_mapping(
        {
            "name": "blackbox-app",
            "description": "Black-box product",
            "component_type": "api-backend",
            "product_family": "cloud",
            "scenario_type": "blackbox",
            "environments": {
                "default_tier": "test",
                "test": {
                    "rules": "full",
                    "stands": ["alpha", "qa"],
                    "addresses": {"app": "https://{stand}.blackbox.example.test"},
                },
            },
            "assets": [{"id": "app", "required_checks": [{"id": "AUTH", "skill": "auth"}]}],
            "integration": {
                "enabled": True,
                "scenarios": ["autonomous"],
                "parameters": {
                    "schema": {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "additionalProperties": False,
                    },
                    "defaults": {},
                },
                "autonomous": {
                    "enabled": True,
                    "inventory": {
                        "source": "static",
                        "stands": [
                            {"id": "alpha", "labels": {"autonomous": "approved"}, "priority": 20},
                            {"id": "qa", "labels": {"autonomous": "approved"}, "priority": 10},
                        ],
                    },
                    "eligibility": {"required_labels": {"autonomous": "approved"}, "denied_labels": {}},
                },
            },
        }
    )


def test_a_scenario_that_owes_no_repository_or_stands_is_admitted_rather_than_refused(isolated_dast, monkeypatch):
    """The admission layer, which is where the defect this closes actually lived.

    A repository key answers which commit caused a run and a stand inventory names the hosts a run may be
    scanned on. Demanding both of every target refused a scenario whose surface changes in DNS — the perimeter
    scenario — before its own answer could be read. The requirement now follows `launch_requirements()`, and
    this drives that path: a `network` spec with neither, through `_load_capability`.

    Asserted here and not only at `validate_target_spec` because the earlier attempt at this fix passed the
    validation cases while admission still refused; reverting the three lines in `_load_capability` reddens
    this case and nothing else.
    """
    runtime = isolated_dast.load_runtime()
    estate = _standless_spec()
    runtime = dataclasses.replace(runtime, load_spec=lambda name: estate)
    capability = targets_mod.target_capability(
        estate, requires_repository=False, requires_stands=False,
    )
    command = DastStartCommand(
        idempotency_key="launch-estate",
        correlation_id="pipeline-estate",
        target_id="probe-estate",
        capability_revision=capability.capability_revision,
        # No trigger: this scenario has no repository, and no commit causes its runs.
        trigger=None,
        parameters={},
    )

    spec, resolved, parameters = admission._load_capability(_runtime(runtime), command)

    assert spec.name == "probe-estate"
    assert resolved.autonomous_ready is True
    assert parameters == {}

    # A trigger names the commit that caused a run, so one sent for a scenario no commit causes is a
    # malformed request rather than a repository to match against.
    with pytest.raises(DastContractError) as refusal:
        admission._load_capability(
            _runtime(runtime), dataclasses.replace(command, trigger=DastTrigger("not-advertised", "GIT_BRANCH", "main"))
        )
    assert refusal.value.code is ContractErrorCode.INVALID_REQUEST


def test_a_registered_perimeter_target_is_admissible_through_the_gateway(isolated_dast):
    """Discover a registered estate, admit its revision and apply its parameter defaults."""
    isolated_dast.add_target("perimeter", (EXAMPLE_TARGETS / "perimeter" / "target.yaml").read_text())
    runtime = isolated_dast.load_runtime()
    spec = runtime.load_valid_spec("perimeter")

    catalog, _refused = targets_mod.build_target_catalog(
        [spec],
        allowed_target_ids={"perimeter"},
        resolve_launch_requirements=scenarios_registry_mod.launch_requirements_for,
    )
    assert [item.to_wire()["id"] for item in catalog] == ["perimeter"], (
        "the perimeter spec does not opt into gateway integration, so it is absent from the "
        "catalog and an integrator has no capability_revision to request a run with"
    )
    served = catalog[0].to_wire()
    assert served["autonomous_ready"] is True, "the catalog offers perimeter but refuses to run it"
    # No repository: this scenario is triggered by nothing in a commit, and advertising one would make the
    # gateway check a request's trigger against it.
    assert served["repository_keys"] == []
    # Resolved through `build_target_catalog`'s own call into `scenarios_registry_mod.launch_requirements_for`
    # (not hand-supplied, unlike `test_target_capability_publishes_launch_requirements_on_the_wire`), so this
    # is what actually protects the wiring of the scenario's requirements at that real call site.
    assert served["launch_requirements"] == []

    command = DastStartCommand(
        idempotency_key="aist-perimeter",
        correlation_id="pipeline-perimeter",
        target_id="perimeter",
        capability_revision=served["capability_revision"],
        # The scenario has nothing for a trigger to name, so the integrator sends none.
        trigger=None,
        parameters={"depth": "deep"},
    )

    # Resolve the registered spec through the ordinary runtime loader.
    admitted, resolved, parameters = admission._load_capability(_runtime(runtime), command)

    assert admitted.name == "perimeter"
    assert resolved.autonomous_ready is True
    # The request's value wins per key, over the default the spec declares.
    assert parameters["depth"] == "deep"
    assert stand_resolution.stand_resolution_for(admitted) is stand_resolution.StandResolution.NONE

    # An integrator that states no parameters gets the spec's default, and that default decides how
    # deeply every unattended perimeter run reads — a `deep` here displaces unseen surface from
    # re-testing for `deep_recheck_after_days` instead of `recheck_after_days`.
    _, _, defaulted = admission._load_capability(
        _runtime(runtime), dataclasses.replace(command, parameters=None)
    )
    assert defaulted["depth"] == "light"


def test_a_declared_stands_target_publishes_its_launch_requirements_through_the_real_catalog_call(isolated_dast):
    """The `blackbox` half of the same wiring: `build_target_catalog` threading
    `requires_stands=launch.requires_declared_stands()` from the scenario it resolves, not from a
    hand-supplied boolean, for a target that declares stands but no repository trigger."""
    runtime = isolated_dast.load_runtime()
    blackbox = _blackbox_spec()
    runtime = dataclasses.replace(runtime, load_spec=lambda name: blackbox)

    catalog, _refused = targets_mod.build_target_catalog(
        [blackbox],
        allowed_target_ids={"blackbox-app"},
        resolve_launch_requirements=scenarios_registry_mod.launch_requirements_for,
    )

    assert [item.to_wire()["id"] for item in catalog] == ["blackbox-app"]
    served = catalog[0].to_wire()
    assert served["launch_requirements"] == ["declared-stands"]
    assert served["repository_keys"] == []


def test_a_target_that_cannot_serve_a_contract_is_refused_with_a_stated_reason(isolated_dast, monkeypatch):
    """The other side of the conditional check, and the error code is the whole job of this path.

    A scenario whose runs a commit CAN cause still owes a repository key. When it has none,
    `target_capability` refuses, and this handler is what turns that into `POLICY_DENIED` — a refusal the
    integrator can act on. Uncovered, an escaped `TargetCapabilityError` reaches the executor's broad handler
    and is reported as `INTERNAL_ERROR` instead, which tells the integrator nothing about the target's shape.
    """
    runtime = isolated_dast.load_runtime()
    source_driven_without_a_repository = targets_mod.TargetSpec.from_mapping(
        {
            "name": "acme-backend",
            "description": "Cloud backend",
            "component_type": "api-backend",
            "product_family": "cloud",
            "sources": [{"repo": "app", "path": "src", "role": "core"}],
            "environments": {"default_tier": "test", "test": {"rules": "full", "addresses": {"api": "https://acme.example.test"}}},
            "assets": [{"id": "api", "required_checks": [{"id": "AUTH", "skill": "auth"}]}],
            "integration": {
                "enabled": True,
                "scenarios": ["autonomous"],
                "parameters": {"schema": {}, "defaults": {}},
                "autonomous": {"enabled": False},
            },
        }
    )
    # The validating loader is substituted rather than the raw one: this spec is deliberately the shape
    # validation refuses, and the case is about what admission does when it reaches the capability build.
    runtime = dataclasses.replace(runtime, load_spec=lambda name: source_driven_without_a_repository)
    command = DastStartCommand(
        idempotency_key="launch-norepo",
        correlation_id="pipeline-norepo",
        target_id="acme-backend",
        # A well-formed revision: the command validates its own shape, and this case is about what
        # admission does after that, not about the request being malformed.
        capability_revision="sha256:" + "a" * 64,
        trigger=DastTrigger("not-advertised", "GIT_BRANCH", "main"),
        parameters={},
    )

    with pytest.raises(DastContractError) as refusal:
        admission._load_capability(_runtime(runtime), command)

    assert refusal.value.code is ContractErrorCode.POLICY_DENIED
    assert "acme-backend" in str(refusal.value)


def test_unsafe_stand_fails_before_history_or_scan_process(isolated_dast, monkeypatch):
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    spec = _spec(labels={"ownership": "personal"})
    runtime = dataclasses.replace(runtime, load_spec=lambda name: spec)
    integrator, _secret = _integrator(runtime)
    process_calls = []
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: process_calls.append(1))
    monkeypatch.setattr(
        source_mirrors,
        "history_for_spec",
        lambda *args: (_ for _ in ()).throw(AssertionError("history must not run for unsafe stand")),
    )
    monkeypatch.setattr(
        admission,
        "_start_background",
        lambda target, args: target(*args),
    )

    admitted = admission.admit_run(
        _runtime(runtime),
        integrator=integrator,
        command=_command(spec),
    )
    status = query_service.get_run_status(
        runtime.history_db(),
        integrator_id=integrator.id,
        run_id=admitted.accepted.run_id,
    )

    assert status.status == DastRunState.FAILED
    assert status.error_code.value == "NO_ELIGIBLE_STAND"
    assert process_calls == []
    assert run_supervisor.active_run_count() == 0, "a run that never started holds the capacity of the next one"


def test_selected_stand_is_persisted_before_exactly_one_process_start(isolated_dast, monkeypatch):
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    spec = _spec()
    runtime = dataclasses.replace(runtime, load_spec=lambda name: spec)
    integrator, _secret = _integrator(runtime)
    monkeypatch.setattr(source_mirrors, "history_for_spec", lambda *args: _ExactHistory())
    popen_calls = []

    def _popen(*args, **kwargs):
        popen_calls.append(args[0])
        msg = "the gateway must not start a process"
        raise AssertionError(msg)

    monkeypatch.setattr(subprocess, "Popen", _popen)
    monkeypatch.setattr(
        admission,
        "_start_background",
        lambda target, args: target(*args),
    )

    admitted = admission.admit_run(
        _runtime(runtime),
        integrator=integrator,
        command=_command(spec),
    )
    status = query_service.get_run_status(
        runtime.history_db(),
        integrator_id=integrator.id,
        run_id=admitted.accepted.run_id,
    )
    context_path = run_folder.integration_context_file(runtime.layout.runs_dir, admitted.accepted.run_id)
    with open(context_path, encoding="utf-8") as handle:
        context = json.load(handle)

    assert status.status == DastRunState.RUNNING
    assert status.selection == {
        "stand_id": "qa", "relation": "exact", "distance": 0, "fallback": "", "rule": "git-ancestry",
    }
    assert context["selected_stand"] == status.selection
    assert context["trigger"] == {"repository_key": "acme-backend", "type": "GIT_BRANCH", "ref": "main"}
    assert context["trigger_resolution"]["resolved_commit"] == SHA
    # The gateway holds no credentials, so it leaves the AWS session to the gate the host's session runs.
    assert context["aws_session_state"] == "deferred"
    # Execution left the gateway: exactly one launch request must be published for the run,
    # and the gateway must not have started a process itself.
    assert popen_calls == []
    published = spool.read_launch_request(
        spool.launch_request_path(runtime.layout.runs_dir, admitted.accepted.run_id),
    )
    assert published["run_id"] == admitted.accepted.run_id
    assert published["target"] == "acme-backend"


def _recorded_finding(isolated_dast, address):
    """The id of a finding an earlier run of the target recorded at `address`."""
    run = isolated_dast.history_dir / "runs" / "2026-08-01_found"
    (run / "snapshot").mkdir(parents=True)
    (run / "snapshot" / "baseline.json").write_text(json.dumps(
        {"run_id": run.name, "target": "acme-backend", "run_type": "deep", "run_date": "2026-08-01"}), encoding="utf-8")
    (run / "check_results.json").write_text(json.dumps([{
        "check_id": "AUTH", "item": "Order read across tenants", "target": address, "asset": "api",
        "status": "vuln", "finding_key": "dast-finding-1"}]), encoding="utf-8")
    isolated_dast.run("reindex")
    return "dast-finding-1"


def test_a_re_test_reaches_the_runner_with_the_findings_it_was_asked_about(isolated_dast, monkeypatch):
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    spec = _spec()
    runtime = dataclasses.replace(runtime, load_spec=lambda name: spec)
    integrator, _secret = _integrator(runtime)
    monkeypatch.setattr(source_mirrors, "history_for_spec", lambda *args: _ExactHistory())
    monkeypatch.setattr(admission, "_start_background", lambda target, args: target(*args))

    command = dataclasses.replace(_command(spec), retest=DastRetestRequest.from_wire({"findings": [{
        "finding_id": _recorded_finding(isolated_dast, "https://qa.acme.example.test"), "note": "fixed in 2.1"}]}))
    run_id = admission.admit_run(_runtime(runtime), integrator=integrator, command=command).accepted.run_id

    context = isolated_dast.read_json(run_folder.integration_context_file(runtime.layout.runs_dir, run_id))
    [subject] = context["retest"]["findings"]
    assert (subject["finding_id"], subject["note"]) == (command.retest.findings[0].finding_id, "fixed in 2.1")
    assert context["selected_stand"]["stand_id"] == "qa"


def _production_retest(isolated_dast, monkeypatch, **fields):
    """A request to re-test a finding on production, of a target whose own runs select a test stand."""
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    payload = _spec().to_dict()
    payload["environments"]["prod"] = {
        "rules": "controlled-write", "addresses": {"api": "https://shop.acme.example.com"}}
    payload["environments"]["live"] = {"rules": "read-only"}
    spec = targets_mod.TargetSpec.from_mapping(payload)
    runtime = dataclasses.replace(runtime, load_spec=lambda name: spec)
    integrator, _secret = _integrator(runtime)
    monkeypatch.setattr(admission, "_start_background", lambda target, args: target(*args))
    command = dataclasses.replace(_command(spec), retest=DastRetestRequest.from_wire({
        "findings": [{"finding_id": _recorded_finding(isolated_dast, "https://shop.acme.example.com")}], **fields}))
    return runtime, integrator, command


def test_the_preview_names_where_the_finding_is_and_where_else_it_could_be_checked(isolated_dast, monkeypatch):
    runtime, _integrator_, command = _production_retest(isolated_dast, monkeypatch)

    preview = admission.preview_retest(_runtime(runtime), target_id="acme-backend", request=command.retest)

    assert (preview["tier"], preview["refusal"]) == ("prod", "")
    assert {place["address"] for place in preview["findings"][0]["places"]} == {
        "https://qa.acme.example.test", "https://shop.acme.example.com"}
    assert {(row["label"], row["tier"], row["stand"], row["production"]) for row in preview["environments"]} == {
        ("test · qa", "test", "qa", False), ("prod", "prod", "prod", True), ("live", "live", "", False)}


def test_a_re_test_the_requester_sent_to_production_runs_there_and_not_on_the_test_stand(isolated_dast, monkeypatch):
    runtime, integrator, command = _production_retest(isolated_dast, monkeypatch, tier="prod")

    run_id = admission.admit_run(_runtime(runtime), integrator=integrator, command=command).accepted.run_id

    context = isolated_dast.read_json(run_folder.integration_context_file(runtime.layout.runs_dir, run_id))
    snapshot = run_records.stored_run(_runtime(runtime), run_id)
    assert (context["retest"]["tier"], context["selected_stand"]["mode"]) == ("prod", "none")
    assert snapshot.status == "running"
    assert admission.preview_retest(
        _runtime(runtime), target_id="acme-backend", request=command.retest)["refusal"] == ""


def test_a_run_gets_the_answers_its_integrator_registered_before_the_key_existed(isolated_dast, monkeypatch):
    """Admission fills the answers a stored policy omits and may assume, names them, and leaves the rest
    absent for the gate to refuse."""
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    spec = _spec()
    runtime = dataclasses.replace(runtime, load_spec=lambda name: spec)
    integrator, _secret = _integrator(runtime)
    stale = dataclasses.replace(integrator, autonomous_policy={
        key: fields for key, fields in integrator.autonomous_policy.items()
        if key not in ("aws_asset_source", "stand_confirmation")})
    monkeypatch.setattr(source_mirrors, "history_for_spec", lambda *args: _ExactHistory())
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("the gateway must not start a process"))
    monkeypatch.setattr(
        admission,
        "_start_background",
        lambda target, args: target(*args),
    )

    admitted = admission.admit_run(_runtime(runtime), integrator=stale, command=_command(spec))

    context_path = run_folder.integration_context_file(runtime.layout.runs_dir, admitted.accepted.run_id)
    with open(context_path, encoding="utf-8") as handle:
        context = json.load(handle)
    assert context["autonomous_policy"]["aws_asset_source"] == {"on_unavailable": "skip-source"}
    assert context["autonomous_policy_assumed"] == [["aws_asset_source", "on_unavailable"]]
    # `stand_confirmation` decides whether a run may proceed on a stand nobody confirmed, so its absence
    # stays absent and the gate that reads it refuses.
    assert "stand_confirmation" not in context["autonomous_policy"]


def test_admission_count_respects_the_configurable_concurrency_cap(isolated_dast, monkeypatch):
    """Admission counts active runs against `DAST_MAX_CONCURRENT_RUNS`, not against one."""
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    spec = _spec()
    runtime = dataclasses.replace(runtime, load_spec=lambda name: spec)
    integrator, _secret = _integrator(runtime)
    runtime = dataclasses.replace(runtime, max_concurrent_runs=2)
    monkeypatch.setattr(admission, "_start_background", lambda *args: None)

    # Two already-active rows for other runs, seeded through the table's owning writer so this
    # exercises only the admission count check, independent of stand selection or launch.
    conn = runtime.open_connection()
    for existing in ("existing-1", "existing-2"):
        history_store.insert_integration_run(
            conn, existing, integrator_public_id=integrator.token_public_id,
            target="acme-backend", tier="test", depth="light", status="running",
            created_at=runtime.now(), updated_at=runtime.now(),
        )
    conn.commit()
    conn.close()

    with pytest.raises(DastContractError) as excinfo:
        admission.admit_run(
            _runtime(runtime),
            integrator=integrator,
            command=_command(spec),
        )
    assert excinfo.value.code == ContractErrorCode.CAPACITY_BUSY

    # Raising the cap to 3 admits the same request that was just refused at 2.
    runtime = dataclasses.replace(runtime, max_concurrent_runs=3)
    admitted = admission.admit_run(
        _runtime(runtime),
        integrator=integrator,
        command=_command(spec),
    )
    assert admitted.created is True


def test_admission_rejects_a_missing_trigger_for_a_repository_bound_target(isolated_dast, monkeypatch):
    """`acme-backend` declares REPOSITORY_TRIGGER (via `source_driven`), so a request naming no
    trigger at all is refused here, at admission — the wire adapter accepts an omitted trigger for
    any target, since a stand-less scenario like perimeter legitimately sends none."""
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    spec = _spec()
    runtime = dataclasses.replace(runtime, load_spec=lambda name: spec)
    integrator, _secret = _integrator(runtime)
    monkeypatch.setattr(admission, "_start_background", lambda *args: None)
    command = dataclasses.replace(_command(spec), trigger=None)

    with pytest.raises(DastContractError) as excinfo:
        admission.admit_run(_runtime(runtime), integrator=integrator, command=command)

    assert excinfo.value.code == ContractErrorCode.INVALID_REQUEST


def test_admission_rejects_a_trigger_naming_an_unadvertised_repository(isolated_dast, monkeypatch):
    """The other half of the same guard: a trigger IS present, but names a repository this target does
    not advertise. Nested under `launch.requires_repository()` after this diff restructured it — this
    proves the restructuring did not drop the check itself."""
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    spec = _spec()
    runtime = dataclasses.replace(runtime, load_spec=lambda name: spec)
    integrator, _secret = _integrator(runtime)
    monkeypatch.setattr(admission, "_start_background", lambda *args: None)
    command = dataclasses.replace(_command(spec), trigger=DastTrigger("not-advertised", "GIT_BRANCH", "main"))

    with pytest.raises(DastContractError) as excinfo:
        admission.admit_run(_runtime(runtime), integrator=integrator, command=command)

    assert excinfo.value.code == ContractErrorCode.INVALID_REQUEST


def test_a_stand_selecting_target_with_no_repository_is_admitted_and_runs_on_its_declared_priority(
    isolated_dast, monkeypatch,
):
    """The diagonal neither of the two tests above covers: `blackbox` declares `DECLARED_STANDS`
    without `REPOSITORY_TRIGGER`. No commit causes its runs, so it owes no trigger: admission accepts a
    request carrying none, and the executor selects the stand by the spec's declared priority
    (`select_declared_stand`) instead of ranking git ancestry against a trigger that does not exist —
    the history a ranking would read is never consulted. A trigger sent for it is a malformed request.
    """
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    blackbox = _blackbox_spec()
    runtime = dataclasses.replace(runtime, load_spec=lambda name: blackbox)
    integrator, _secret = _integrator(runtime, targets=("blackbox-app",))
    capability = targets_mod.target_capability(
        blackbox, requires_repository=False, requires_stands=True,
    )
    command = DastStartCommand(
        idempotency_key="launch-blackbox",
        correlation_id="pipeline-blackbox",
        target_id="blackbox-app",
        capability_revision=capability.capability_revision,
        trigger=None,
        parameters={},
    )
    monkeypatch.setattr(
        source_mirrors,
        "history_for_spec",
        lambda *args: (_ for _ in ()).throw(AssertionError("no trigger, so no git history is ranked")),
    )
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("the gateway must not start a process"))
    monkeypatch.setattr(admission, "_start_background", lambda target, args: target(*args))

    with pytest.raises(DastContractError) as refusal:
        admission._load_capability(
            _runtime(runtime), dataclasses.replace(command, trigger=DastTrigger("deployed-build", "GIT_BRANCH", "main"))
        )
    assert refusal.value.code is ContractErrorCode.INVALID_REQUEST

    admitted = admission.admit_run(_runtime(runtime), integrator=integrator, command=command)
    status = query_service.get_run_status(
        runtime.history_db(), integrator_id=integrator.id, run_id=admitted.accepted.run_id,
    )
    context_path = run_folder.integration_context_file(runtime.layout.runs_dir, admitted.accepted.run_id)
    with open(context_path, encoding="utf-8") as handle:
        context = json.load(handle)

    assert status.status == DastRunState.RUNNING, (status.status, status.error_code)
    # `qa` declares the lower priority, so it wins although `alpha` sorts first by id.
    assert status.selection == {
        "stand_id": "qa", "relation": None, "distance": None, "fallback": "", "rule": "declared-priority",
    }
    assert context["selected_stand"] == status.selection
    assert context["trigger"] is None
    published = spool.read_launch_request(
        spool.launch_request_path(runtime.layout.runs_dir, admitted.accepted.run_id),
    )
    assert published["run_id"] == admitted.accepted.run_id
    assert published["target"] == "blackbox-app"


def test_a_priority_selected_run_delivers_its_sourceless_report_after_a_gateway_restart(isolated_dast, monkeypatch):
    """The unattended black-box path end to end on the gateway's side: admitted with no trigger, its stand
    chosen by declared priority, its report carrying no commits, finished while the gateway was down and
    settled by the restarted gateway from the stored selection — which records the rule and no git relation.
    """
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    blackbox = _blackbox_spec()
    runtime = dataclasses.replace(runtime, load_spec=lambda name: blackbox)
    integrator, _secret = _integrator(runtime, targets=("blackbox-app",))
    capability = targets_mod.target_capability(blackbox, requires_repository=False, requires_stands=True)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("the gateway must not start a process"))
    monkeypatch.setattr(admission, "_start_background", lambda target, args: target(*args))
    admission_runtime = _runtime(runtime)
    run_id = admission.admit_run(admission_runtime, integrator=integrator, command=DastStartCommand(
        idempotency_key="restart-blackbox", correlation_id="pipeline-restart-blackbox", target_id="blackbox-app",
        capability_revision=capability.capability_revision, trigger=None, parameters={},
    )).accepted.run_id

    runs_dir = runtime.layout.runs_dir
    os.makedirs(run_folder.snapshot_dir(runs_dir, run_id), exist_ok=True)
    with open(run_folder.resolved_target_file(runs_dir, run_id), "w", encoding="utf-8") as handle:
        json.dump({"target_name": "blackbox-app", "repository_keys": []}, handle)
    with open(run_folder.run_file(runs_dir, run_id, aist_export.REPORT_FILENAME), "w", encoding="utf-8") as handle:
        json.dump({"findings": [], "dast_run_metadata": {"run_id": run_id, "source_commits": {}}}, handle)
    _write_terminal_outcome(runtime, run_id)
    spool.write_exit_status(runs_dir, run_id, 0)
    run_supervisor._reset_for_tests()

    finalization_service.reconcile_on_startup(admission_runtime)

    result = query_service.get_terminal_result(
        admission_runtime.history_db, integrator_id=integrator.id, run_id=run_id)
    assert result["status"] == "succeeded", result
    assert result["selection"] == {
        "stand_id": "qa", "relation": None, "distance": None, "fallback": "", "rule": "declared-priority",
    }
    assert result["trigger_resolution"] is None
    assert result["dast_run_metadata"]["source_commits"] == {}


def test_clean_audited_report_is_success_and_source_drift_is_failure(isolated_dast, monkeypatch):
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    spec = _spec(commits={"acme-backend": SHA, "undeclared-mirror": "c" * 40})
    runtime = dataclasses.replace(runtime, load_spec=lambda name: spec)
    integrator, _secret = _integrator(runtime)
    monkeypatch.setattr(admission, "_start_background", lambda *args: None)
    admitted = admission.admit_run(
        _runtime(runtime),
        integrator=integrator,
        command=_command(spec),
    )
    run_id = admitted.accepted.run_id
    candidate = targets_mod.integration_stand_candidates(spec)[0]
    resolution = DastTriggerResolution("GIT_BRANCH", "main", SHA, "2026-07-25T00:00:00Z")
    selection = StandSelection(candidate, GitRelation.EXACT, 0, (), resolution)
    os.makedirs(run_folder.snapshot_dir(runtime.layout.runs_dir, run_id), exist_ok=True)
    with open(run_folder.run_state_file(runtime.layout.runs_dir, run_id), "w", encoding="utf-8") as handle:
        json.dump({"audit_done": True}, handle)
    # A report publishes the declared repository keys only. This stand pins one the integration does
    # not declare, so comparing the raw maps would refuse delivery over a difference the report cannot
    # express — a run that never drifted, failed at the gate.
    with open(run_folder.resolved_target_file(runtime.layout.runs_dir, run_id), "w", encoding="utf-8") as handle:
        json.dump({"target_name": "acme-backend", "repository_keys": ["acme-backend"]}, handle)
    with open(run_folder.run_file(runtime.layout.runs_dir, run_id, aist_export.REPORT_FILENAME), "w",
              encoding="utf-8") as handle:
        json.dump(
            {
                "name": "DAST",
                "type": "DAST Autonomous Scan",
                "findings": [],
                "dast_run_metadata": {"run_id": run_id, "source_commits": {"acme-backend": SHA}},
            },
            handle,
        )
    _write_terminal_outcome(runtime, run_id)

    final = RunFinalization(
        _runtime(runtime), run_id, "pipeline-1", "acme-backend", selection,
    ).finalize("finished")
    assert final == "succeeded"
    result = query_service.get_terminal_result(
        runtime.history_db(),
        integrator_id=integrator.id,
        run_id=run_id,
    )
    assert result["status"] == "succeeded"
    assert result["report"]["findings"] == []
    assert result["trigger_resolution"] == resolution.to_wire()

    # And a declared repository whose commit really did move is still refused.
    drifted = _spec(labels=None, commits={"acme-backend": "b" * 40, "undeclared-mirror": "c" * 40})
    runtime = dataclasses.replace(runtime, load_spec=lambda name: drifted)
    failed = RunFinalization(
        _runtime(runtime), run_id, "pipeline-1", "acme-backend", selection,
    ).finalize("finished")
    assert failed == "failed"
    status = query_service.get_run_status(
        runtime.history_db(),
        integrator_id=integrator.id,
        run_id=run_id,
    )
    assert status.error_code.value == "SOURCE_DRIFT"


def _dynamic_spec():
    return targets_mod.TargetSpec.from_mapping(
        {
            "name": "acme-backend",
            "description": "Cloud backend",
            "component_type": "api-backend",
            "product_family": "cloud",
            "environments": {
                "default_tier": "test",
                "test": {"aws_profile": "probe-test", "stands": ["alpha", "beta"],
                         "addresses": {"api": "https://{stand}.acme.example.test"}, "rules": "full"},
                "aws_discovery": {"cluster_glob": "sample-cloud__*", "regions": ["us-east-1"]},
            },
            "source_pin": [{
                "method": "version-endpoint", "endpoint": "GET /build/version", "repo": "core", "asset": "api",
            }],
            "assets": [{"id": "api", "required_checks": [{"id": "AUTH", "skill": "auth"}]}],
            # See `_spec()`'s comment: `scenario_type_for` needs `sources` to select `source_driven`.
            "sources": [{"repo": "core", "path": ".", "role": "primary"}],
            "integration": {
                "enabled": True,
                "scenarios": ["autonomous"],
                "repository_keys": ["core"],
                "parameters": {
                    "schema": {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "additionalProperties": False,
                    },
                    "defaults": {},
                },
                "autonomous": {
                    "enabled": True,
                    "inventory": {
                        "source": "dynamic",
                        "dynamic": {"tier": "test", "resolver": "deployed-stands", "commit_repo": "core",
                                    "default_labels": {"autonomous": "approved"}},
                    },
                    "eligibility": {"required_labels": {"autonomous": "approved"}, "denied_labels": {}},
                },
            },
        }
    )


def test_dynamic_finalize_records_the_report_commits_and_the_stand_the_session_ranked(isolated_dast, monkeypatch):
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    spec = _dynamic_spec()
    runtime = dataclasses.replace(runtime, load_spec=lambda name: spec)
    integrator, _secret = _integrator(runtime)
    monkeypatch.setattr(admission, "_start_background", lambda *args: None)
    capability = targets_mod.target_capability(
        spec, requires_repository=True, requires_stands=True,
    )
    command = DastStartCommand(
        idempotency_key="launch-dyn",
        correlation_id="pipeline-dyn",
        target_id="acme-backend",
        capability_revision=capability.capability_revision,
        trigger=DastTrigger("core", "GIT_BRANCH", "master"),
        parameters=None,
    )
    admitted = admission.admit_run(_runtime(runtime), integrator=integrator, command=command)
    run_id = admitted.accepted.run_id
    os.makedirs(run_folder.run_dir(runtime.layout.runs_dir, run_id), exist_ok=True)
    with open(run_folder.run_state_file(runtime.layout.runs_dir, run_id), "w", encoding="utf-8") as handle:
        json.dump({"audit_done": True}, handle)
    # The scan session resolved a live stand and recorded the commit it actually ran against.
    with open(run_folder.run_file(runtime.layout.runs_dir, run_id, aist_export.REPORT_FILENAME), "w",
              encoding="utf-8") as handle:
        json.dump(
            {"name": "DAST", "type": "DAST Autonomous Scan", "findings": [],
             "dast_run_metadata": {
                 "run_id": run_id,
                 "source_commits": {"core": "c" * 40},
                 # `mode` and `note` are the gateway's own; a report may not rewrite them.
                 "stand_selection": {
                     "stand_id": "qa", "relation": "divergent", "distance": None,
                     "fallback": "default-branch-freshest",
                     "mode": "spoofed", "note": "spoofed",
                 },
             }},
            handle,
        )
    _write_terminal_outcome(runtime, run_id)
    marker = LiveStand.declared(
        targets_mod.integration_dynamic_config(spec)
    )

    final = RunFinalization(
        _runtime(runtime), run_id, "pipeline-dyn", "acme-backend", marker,
    ).finalize("finished")
    assert final == "succeeded"
    result = query_service.get_terminal_result(
        runtime.history_db(), integrator_id=integrator.id, run_id=run_id,
    )
    assert result["status"] == "succeeded"
    # The recorded commit is the one the report actually ran against (live), not a spec-frozen pin.
    assert result["dast_run_metadata"]["source_commits"] == {"core": "c" * 40}
    assert result["selection"]["mode"] == "dynamic"
    # The integrator reads which deployed stand answered its trigger, and that a relaxation admitted it.
    assert result["selection"]["stand_id"] == "qa"
    assert result["selection"]["relation"] == "divergent"
    assert result["selection"]["fallback"] == "default-branch-freshest"
    assert result["selection"]["note"] == marker.note


def test_a_stopped_dynamic_run_carries_the_commits_its_report_names(isolated_dast, monkeypatch):
    """A dynamic target has no gateway-side pin, so a stopped run of one either carries the commits its own
    report recorded or admits it verified none. Attributing a delivered report to an empty commit set and
    calling that verified is the failure this covers."""
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    spec = _dynamic_spec()
    runtime = dataclasses.replace(runtime, load_spec=lambda name: spec)
    integrator, _secret = _integrator(runtime)
    monkeypatch.setattr(admission, "_start_background", lambda *args: None)
    capability = targets_mod.target_capability(
        spec, requires_repository=True, requires_stands=True,
    )
    marker = LiveStand.declared(targets_mod.integration_dynamic_config(spec))
    delivered = {}
    for key, commits in (("with-commits", {"core": "d" * 40}), ("without-commits", None)):
        run_supervisor._reset_for_tests()
        admitted = admission.admit_run(
            _runtime(runtime), integrator=integrator,
            command=DastStartCommand(
                idempotency_key=f"launch-{key}", correlation_id="pipeline-dyn", target_id="acme-backend",
                capability_revision=capability.capability_revision,
                trigger=DastTrigger("core", "GIT_BRANCH", "master"), parameters=None,
            ),
        )
        run_id = admitted.accepted.run_id
        os.makedirs(run_folder.run_dir(runtime.layout.runs_dir, run_id), exist_ok=True)
        with open(run_folder.run_state_file(runtime.layout.runs_dir, run_id), "w", encoding="utf-8") as handle:
            json.dump({"audit_done": True}, handle)
        metadata = {"run_id": run_id, **({"source_commits": commits} if commits else {})}
        with open(run_folder.run_file(runtime.layout.runs_dir, run_id, aist_export.REPORT_FILENAME), "w",
                  encoding="utf-8") as handle:
            json.dump(
                {"name": "DAST", "type": "DAST Autonomous Scan",
                 "findings": [{"title": "anonymous privilege grant", "severity": "High",
                               "description": "an anonymous caller can grant privileges"}],
                 "dast_run_metadata": metadata},
                handle,
            )
        _write_terminal_outcome(runtime, run_id, status="stopped", source_verified=bool(commits))

        assert RunFinalization(
            _runtime(runtime), run_id, "pipeline-dyn", "acme-backend", marker,
        ).finalize("stopped") == "stopped"
        delivered[key] = query_service.get_terminal_result(
            runtime.history_db(), integrator_id=integrator.id, run_id=run_id,
        )

    # Either way the work the run did reaches the caller — that is what a cooperative stop is for.
    for result in delivered.values():
        assert [f["title"] for f in result["report"]["findings"]] == ["anonymous privilege grant"]
    assert delivered["with-commits"]["dast_run_metadata"]["source_commits"] == {"core": "d" * 40}
    assert delivered["with-commits"]["audit"]["source_verified"] is True
    assert delivered["without-commits"]["dast_run_metadata"]["source_commits"] == {}
    assert delivered["without-commits"]["audit"]["source_verified"] is False
    # The engine-owned outcome is authoritative about whether that live source was verified.


def test_dynamic_worker_records_live_resolution_before_launching_exactly_one_scan(isolated_dast, monkeypatch):
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    spec = _dynamic_spec()
    runtime = dataclasses.replace(runtime, load_spec=lambda _name: spec)
    integrator, secret = _integrator(runtime)
    monkeypatch.setattr(admission, "_start_background", lambda *args: None)
    capability = targets_mod.target_capability(
        spec, requires_repository=True, requires_stands=True,
    )
    command = DastStartCommand(
        idempotency_key="launch-dynamic-worker",
        correlation_id="pipeline-dynamic-worker",
        target_id="acme-backend",
        capability_revision=capability.capability_revision,
        trigger=DastTrigger("core", "GIT_BRANCH", "master"),
        parameters=None,
    )
    runtime = _runtime(runtime)
    admitted = admission.admit_run(runtime, integrator=integrator, command=command)
    launches = []

    def start_reserved(*args, **kwargs):
        launches.append(kwargs)
        return SimpleNamespace(proc=SimpleNamespace(pid=4242))

    monkeypatch.setattr(run_supervisor, "start_reserved_v2_run", start_reserved)
    execute(ExecutionRequest(runtime, integrator, command, spec, {}, admitted.accepted.run_id))

    snapshot = run_records.stored_run(runtime, admitted.accepted.run_id)
    assert snapshot.status == "running"
    assert json.loads(snapshot.selection_json) == {
        "commit_repo": "core",
        "mode": "dynamic",
        "note": "stand + deployed commit resolved live by the scan session against the trigger ref",
        "resolver": "deployed-stands",
        "tier": "test",
    }
    assert json.loads(snapshot.trigger_resolution_json)["resolution"] == "dynamic"
    assert launches[0]["context"].trigger == {"repository_key": "core", "type": "GIT_BRANCH", "ref": "master"}
    assert len(launches) == 1
    assert launches[0]["context"].selected_stand["mode"] == "dynamic"
    # The two things the run's own log depends on, asserted where they are actually wired: without the
    # reports tree the finding lines fall back to a bare phrase and `dast_run_findings` reads zeros, and
    # without the redactor a bearer this system minted publishes verbatim to the integrator's page.
    assert launches[0]["reports_dir"] == runtime.layout.reports_dir
    launches[0]["event_callback"](
        f"[WARN] tool refused: Bash — curl -H 'Bearer {integrator.token_public_id}.{secret}'")
    recorded = query_service.get_log_page(
        runtime.history_db, integrator_id=integrator.id, run_id=admitted.accepted.run_id,
        cursor=0, limit=50,
    )
    published = [event.message for event in recorded.events]
    assert not any(secret in message for message in published)
    assert any(
        f"{integrator.token_public_id}…«token-truncated»" in message for message in published
    )


def test_a_standless_scenario_launches_instead_of_reporting_an_internal_error(isolated_dast, monkeypatch):
    """`A155`'s third part: admission accepts a stand-less target and the executor then fails it.

    The executor asked `integration_inventory_mode` first, which answers `"static"` for a spec
    carrying no `inventory` block at all — so a scenario that HAS no stands took the hand-listed branch,
    `integration_stand_candidates` raised `unsupported stand inventory source`, the broad handler caught it
    and the integrator was told `INTERNAL_ERROR` for a target the admission path had just accepted on
    purpose. The consequence is the whole `R24` pairing: `network` under the unattended mode could be
    admitted and could never start.

    Reverting `_stand_resolution_for` to the inventory-mode question reddens this and nothing else.
    """
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    spec = _standless_spec()
    runtime = dataclasses.replace(runtime, load_spec=lambda _name: spec)
    integrator, _secret = _integrator(runtime)
    monkeypatch.setattr(admission, "_start_background", lambda *args: None)
    capability = targets_mod.target_capability(
        spec, requires_repository=False, requires_stands=False,
    )
    command = DastStartCommand(
        idempotency_key="launch-standless",
        correlation_id="pipeline-standless",
        target_id="perimeter",
        capability_revision=capability.capability_revision,
        # No REPOSITORY_TRIGGER requirement, so no trigger is sent — the honest shape for this
        # scenario, not a repository/branch fabricated only to satisfy the wire schema.
        trigger=None,
        parameters={},
    )
    runtime = _runtime(runtime)
    admitted = admission.admit_run(runtime, integrator=integrator, command=command)
    launches = []

    def start_reserved(*args, **kwargs):
        launches.append(kwargs)
        return SimpleNamespace(proc=SimpleNamespace(pid=5151))

    monkeypatch.setattr(run_supervisor, "start_reserved_v2_run", start_reserved)
    execute(ExecutionRequest(runtime, integrator, command, spec, {}, admitted.accepted.run_id))

    snapshot = run_records.stored_run(runtime, admitted.accepted.run_id)
    assert snapshot.status == "running", (
        f"a stand-less scenario did not reach RUNNING: {snapshot.status} / {snapshot.error_code}"
    )
    assert snapshot.error_code is None
    assert json.loads(snapshot.selection_json)["mode"] == "none"
    assert json.loads(snapshot.trigger_resolution_json)["resolution"] == "none"
    assert json.loads(snapshot.trigger_resolution_json)["trigger"] is None
    assert len(launches) == 1
    assert launches[0]["context"].trigger is None

    # The executor's answer reaches the finaliser ONLY through this callback, which the supervisor's reader
    # thread fires once the scan ends — after the launch, which is why it is invoked here rather than inside
    # the stub. Nothing else executes the argument that carries the resolution, and losing it is SILENT
    # because the parameter defaults: a real perimeter run would finalise as GATEWAY_SELECTED, read
    # `selection.winner` off a marker dict, and raise outside the handler that catches a contract error —
    # killing the reader thread and leaving the run at RUNNING without terminal reconciliation.
    run_dir = run_folder.run_dir(runtime.layout.runs_dir, admitted.accepted.run_id)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, aist_export.REPORT_FILENAME), "w", encoding="utf-8") as handle:
        json.dump({"findings": [], "dast_run_metadata": {"run_id": admitted.accepted.run_id}}, handle)
    with open(run_folder.run_state_file(runtime.layout.runs_dir, admitted.accepted.run_id),
              "w", encoding="utf-8") as handle:
        json.dump({"audit_done": True}, handle)
    _write_terminal_outcome(runtime, admitted.accepted.run_id)

    launches[0]["terminal_callback"]("finished")

    # Admitted, started AND settled: the pairing `R24` owes, end to end rather than in two halves.
    settled = run_records.stored_run(runtime, admitted.accepted.run_id)
    assert settled.status == "succeeded", (
        f"a stand-less run did not reach a clean terminal state: "
        f"{settled.status} / {settled.error_code}"
    )
    assert settled.error_code is None


def test_a_spec_that_declares_a_stand_pool_keeps_its_eligibility_and_drift_checks(isolated_dast):
    """A stand-less SCENARIO whose SPEC declares an inventory is still gateway-selected.

    The two facts are independent, and keying on the first alone is the defect `registry.targets` already
    records for validation: `requires_declared_stands()` says whether a scenario OWES an inventory, while an
    inventory the spec declares owes an eligibility policy whichever scenario declared it. A one-clause test
    sends this spec down the stand-less branch, where the eligibility filter with its `denied_labels`, the
    pre-launch drift preflight and the finalize-time source verification all stop running — on a shape
    `validate_target_spec` accepts and demands an eligibility policy for. The operator's deny list would be
    inert while the validator's own message said it applied.
    """
    isolated_dast.load_runtime()
    payload = _standless_spec().to_dict()
    payload["integration"]["repository_keys"] = ["perimeter-src"]
    payload["integration"]["autonomous"] = {
        "enabled": True,
        "inventory": {
            "source": "static",
            "stands": [{"id": "edge", "labels": {"autonomous": "approved"},
                        "source_commits": {"perimeter-src": SHA}}],
        },
        "eligibility": {"required_labels": {"autonomous": "approved"},
                        "denied_labels": {"ownership": ["personal"]}},
    }
    with_pool = targets_mod.TargetSpec.from_mapping(payload)

    assert stand_resolution.stand_resolution_for(with_pool) is stand_resolution.StandResolution.GATEWAY_SELECTED
    # And the scenario itself still owes no stands, so the second clause is what carries this, not the first.
    assert admission.scenarios_registry_mod.launch_requirements_for(
        with_pool.to_dict()).requires_declared_stands() is False
    # The branch it now takes is the one that reads the pool at all.
    assert [c.stand_id for c in targets_mod.integration_stand_candidates(with_pool)] == ["edge"]


def test_a_declared_dynamic_pool_is_validated_at_capability_time_whichever_scenario_declares_it():
    """The capability pre-validation asks the same question the executor does, so a bad pool fails EARLY.

    `target_capability` validates a dynamic inventory so a misconfigured one is refused where the operator is
    looking, rather than advertising `autonomous_ready` and failing mid-run. It gated that on the SCENARIO
    owing stands, so a stand-less scenario declaring a dynamic pool skipped the check — and after the
    executor started asking the same two-clause question, such a spec reached the live-resolution branch and
    surfaced as `INTERNAL_ERROR` from the broad handler instead of a stated refusal. That is `A155`'s own
    shape, one site further on, and it is what `enters_stand_selection` closes by being the single answer.

    Reverting `targets.py`'s gate to the one-clause test makes this spec pass capability validation, which is
    what this case exists to redden.
    """
    payload = _standless_spec().to_dict()
    payload["integration"]["autonomous"] = {
        "enabled": True,
        # A dynamic block naming no tier and no resolver: what `integration_dynamic_config` refuses.
        "inventory": {"source": "dynamic", "dynamic": {}},
        "eligibility": {"required_labels": {}},
    }
    broken_pool = targets_mod.TargetSpec.from_mapping(payload)

    with pytest.raises(targets_mod.TargetCapabilityError):
        targets_mod.target_capability(
            broken_pool, requires_repository=False, requires_stands=False,
        )


def test_target_capability_publishes_launch_requirements_on_the_wire():
    """An integrator reads what a target owes off the capability itself, rather than inferring it from
    `repository_keys` being empty — the same two values `LaunchRequirement` already defines."""
    repository_bound = targets_mod.target_capability(
        _spec(), requires_repository=True, requires_stands=True,
    )
    assert repository_bound.launch_requirements == ("repository-trigger", "declared-stands")
    assert repository_bound.to_wire()["launch_requirements"] == ["repository-trigger", "declared-stands"]

    standless = targets_mod.target_capability(
        _standless_spec(), requires_repository=False, requires_stands=False,
    )
    assert standless.launch_requirements == ()
    assert standless.to_wire()["launch_requirements"] == []
    assert standless.repository_keys == ()

    stands_only = targets_mod.target_capability(
        _blackbox_spec(), requires_repository=False, requires_stands=True,
    )
    assert stands_only.launch_requirements == ("declared-stands",)
    assert stands_only.to_wire()["launch_requirements"] == ["declared-stands"]
    assert stands_only.repository_keys == ()


def test_a_standless_run_finalizes_without_demanding_source_commits(isolated_dast, monkeypatch):
    """The other half of the same branch: a scenario with no repository owes no commits at finalize.

    The live-resolution branch requires the audited report to carry `source_commits` and fails the run with
    `AUDIT_INCOMPLETE` when it does not. A perimeter run has no source at all, so routing it through that
    branch would fail a clean run at the last step — the same defect one stage later.

    Deleting the `NONE` branch reddens this, though not by that route: control drops into the
    gateway-selected arm and dies reading `selection.winner` off a marker dict. Named because a case whose
    docstring promises a failure mode the revert does not produce is one a later reader trusts wrongly.
    """
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    spec = _standless_spec()
    runtime = dataclasses.replace(runtime, load_spec=lambda _name: spec)
    integrator, _secret = _integrator(runtime)
    monkeypatch.setattr(admission, "_start_background", lambda *args: None)
    capability = targets_mod.target_capability(
        spec, requires_repository=False, requires_stands=False,
    )
    command = DastStartCommand(
        idempotency_key="finalize-standless",
        correlation_id="pipeline-standless-finalize",
        target_id="perimeter",
        capability_revision=capability.capability_revision,
        # No repository and no commit causes the run, so no trigger is sent.
        trigger=None,
        parameters={},
    )
    runtime = _runtime(runtime)
    run_id = admission.admit_run(runtime, integrator=integrator, command=command).accepted.run_id

    run_dir = run_folder.run_dir(runtime.layout.runs_dir, run_id)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, aist_export.REPORT_FILENAME), "w", encoding="utf-8") as handle:
        json.dump({"findings": [], "dast_run_metadata": {"run_id": run_id}}, handle)
    with open(run_folder.run_state_file(runtime.layout.runs_dir, run_id), "w", encoding="utf-8") as handle:
        json.dump({"audit_done": True}, handle)
    _write_terminal_outcome(runtime, run_id)

    status = RunFinalization(
        runtime, run_id, "pipeline-standless-finalize", "perimeter", NoStand(),
    ).finalize("finished")

    assert status == "succeeded", f"a clean stand-less run did not succeed: {status}"
    assert run_records.stored_run(runtime, run_id).error_code is None
    # The report carried an empty `dast_run_metadata`, which is what the live-resolution branch fails on.
    terminal = query_service.get_terminal_result(
        runtime.history_db, integrator_id=integrator.id, run_id=run_id
    )
    assert terminal["dast_run_metadata"]["source_commits"] == {}
    assert terminal["selection"]["mode"] == "none"


def _handed_to_the_runner(runtime, run_id, correlation_id, selection, *, state=DastRunState.RUNNING):
    """Record a run's stand selection and its hand-off to the host runner, as `execution_service` does."""
    run_records.set_state(
        runtime, run_id, correlation_id, DastRunState.SELECTING,
        code=RunEventCode.STAND_SELECTED, message="eligible stand selected",
        selection_json=json.dumps(selection.to_wire(), sort_keys=True),
        trigger_resolution_json=json.dumps(selection.trigger_resolution.to_wire(), sort_keys=True),
        source_commits_before_json=json.dumps(selection.winner.source_commits, sort_keys=True),
    )
    spool.write_launch_request(
        runtime.layout.runs_dir, run_id, target="acme-backend", created_at="2026-07-25T00:00:00Z",
    )
    run_records.set_state(runtime, run_id, correlation_id, state, code=RunEventCode.RUN_STARTED, message="started")


def test_a_run_that_finished_while_the_gateway_was_down_delivers_its_result_after_the_restart(
        isolated_dast, monkeypatch):
    """The worker that started a run died; the runner finished it. The restarted gateway must settle it
    the way the dead worker's finalization would have — the terminal result written — or `/results`
    answers "not terminal, retry" for a run whose `/status` already says it is over, forever."""
    runtime, integrator, run_id, selection = _admitted_run(isolated_dast, monkeypatch)
    admission_runtime = _runtime(runtime)
    _handed_to_the_runner(admission_runtime, run_id, "pipeline-1", selection)
    runs_dir = runtime.layout.runs_dir
    os.makedirs(run_folder.snapshot_dir(runs_dir, run_id), exist_ok=True)
    with open(run_folder.resolved_target_file(runs_dir, run_id), "w", encoding="utf-8") as handle:
        json.dump({"target_name": "acme-backend", "repository_keys": ["acme-backend"]}, handle)
    with open(run_folder.run_file(runs_dir, run_id, aist_export.REPORT_FILENAME), "w", encoding="utf-8") as handle:
        json.dump({"findings": [], "dast_run_metadata": {
            "run_id": run_id, "source_commits": {"acme-backend": SHA}}}, handle)
    _write_terminal_outcome(runtime, run_id)
    spool.write_exit_status(runs_dir, run_id, 0)
    run_supervisor._reset_for_tests()

    finalization_service.reconcile_on_startup(admission_runtime)

    result = query_service.get_terminal_result(
        admission_runtime.history_db, integrator_id=integrator.id, run_id=run_id)
    assert result["status"] == "succeeded"
    assert result["selection"]["stand_id"] == selection.winner.stand_id
    assert result["trigger_resolution"] == selection.trigger_resolution.to_wire()


def test_a_stored_run_the_restart_cannot_read_fails_alone_and_the_rest_are_reconciled(isolated_dast, monkeypatch):
    """Reconcile runs as the gateway starts. A stored selection no reader understands must cost that run,
    failed with its result written, and not the gateway's start or the other runs waiting behind it."""
    runtime, integrator, unreadable, selection = _admitted_run(isolated_dast, monkeypatch)
    admission_runtime = _runtime(runtime)
    runs_dir = runtime.layout.runs_dir
    _handed_to_the_runner(admission_runtime, unreadable, "pipeline-1", selection)
    run_records.set_state(
        admission_runtime, unreadable, "pipeline-1", DastRunState.RUNNING, code=RunEventCode.RUN_STARTED,
        message="started", selection_json=json.dumps({"stand_id": "qa", "relation": "sideways"}),
    )
    spool.write_exit_status(runs_dir, unreadable, 0)
    readable = "d" * 32
    conn = runtime.open_connection()
    history_store.insert_integration_run(
        conn, readable, integrator_public_id=integrator.token_public_id, integrator_id=integrator.id,
        target="acme-backend", tier="test", depth="light", status="accepted", contract_version=CONTRACT_VERSION,
        correlation_id="pipeline-2", created_at="2026-07-25T00:00:00Z", updated_at="2026-07-25T00:00:00Z",
    )
    conn.commit()
    conn.close()
    _handed_to_the_runner(admission_runtime, readable, "pipeline-2", selection)
    os.makedirs(run_folder.snapshot_dir(runs_dir, readable), exist_ok=True)
    with open(run_folder.resolved_target_file(runs_dir, readable), "w", encoding="utf-8") as handle:
        json.dump({"target_name": "acme-backend", "repository_keys": ["acme-backend"]}, handle)
    with open(run_folder.run_file(runs_dir, readable, aist_export.REPORT_FILENAME), "w", encoding="utf-8") as handle:
        json.dump({"findings": [], "dast_run_metadata": {
            "run_id": readable, "source_commits": {"acme-backend": SHA}}}, handle)
    _write_terminal_outcome(runtime, readable)
    spool.write_exit_status(runs_dir, readable, 0)
    run_supervisor._reset_for_tests()

    finalization_service.reconcile_on_startup(admission_runtime)

    failed = query_service.get_run_status(
        admission_runtime.history_db, integrator_id=integrator.id, run_id=unreadable)
    assert failed.status is DastRunState.FAILED and failed.result_ready
    assert failed.error_code is ContractErrorCode.INTERNAL_ERROR
    delivered = query_service.get_terminal_result(
        admission_runtime.history_db, integrator_id=integrator.id, run_id=readable,
    )
    assert delivered["status"] == "succeeded"


def test_a_restart_leaves_no_run_holding_capacity_it_can_never_give_back(isolated_dast, monkeypatch):
    """Capacity is counted over every run `integration_runs` holds in flight. After a restart, a run the
    dead worker admitted but never handed to the runner will never finish, and a stopped run is still in
    flight until it settles; left as they were, each holds a slot for good."""
    runtime, integrator, unpublished, selection = _admitted_run(isolated_dast, monkeypatch)
    admission_runtime = _runtime(runtime)
    stopped = "c" * 32
    conn = runtime.open_connection()
    history_store.insert_integration_run(
        conn, stopped, integrator_public_id=integrator.token_public_id, integrator_id=integrator.id,
        target="acme-backend", tier="test", depth="light", status="accepted", contract_version=CONTRACT_VERSION,
        correlation_id="pipeline-2", created_at="2026-07-25T00:00:00Z", updated_at="2026-07-25T00:00:00Z",
    )
    conn.commit()
    conn.close()
    _handed_to_the_runner(admission_runtime, stopped, "pipeline-2", selection, state=DastRunState.STOP_REQUESTED)
    spool.write_exit_status(runtime.layout.runs_dir, stopped, 1)
    run_supervisor._reset_for_tests()

    finalization_service.reconcile_on_startup(admission_runtime)

    for run_id in (unpublished, stopped):
        status = query_service.get_run_status(
            admission_runtime.history_db, integrator_id=integrator.id, run_id=run_id)
        assert status.status.terminal and status.result_ready, (run_id, status.status)
    assert run_supervisor.active_run_count() == 0


def test_a_run_whose_stand_the_scan_resolves_has_no_commit_the_gateway_resolved():
    """Its row holds a marker naming the trigger, which recording the run's failure has to read past."""
    def stored(resolution):
        return run_records.StoredRun(
            status="selecting", target="acme-backend", correlation_id="c", error_code=None, selection_json=None,
            source_commits_before_json=None, trigger_resolution_json=resolution)

    marker = json.dumps({"resolution": "dynamic",
                         "trigger": {"repository_key": "core", "type": "GIT_BRANCH", "ref": "main"}})
    real = json.dumps({"type": "GIT_BRANCH", "ref": "main", "resolved_commit": SHA,
                       "resolved_at": "2026-07-25T00:00:00Z"})
    assert stored(None).trigger_resolution is None
    assert stored(marker).trigger_resolution is None
    assert stored(real).trigger_resolution.resolved_commit == SHA


def test_terminal_callback_uses_the_existing_failed_result_owner_on_unexpected_failure(
        isolated_dast, monkeypatch):
    runtime = isolated_dast.load_runtime()
    calls = []

    def fail_finalize(*_args, **_kwargs):
        raise RuntimeError("terminal serialization failed")

    def record_failure(_runtime, run_id, correlation_id, error):
        calls.append((run_id, correlation_id, str(error)))

    monkeypatch.setattr(RunFinalization, "finalize", fail_finalize)
    monkeypatch.setattr(run_records, "fail_run", record_failure)

    status = RunFinalization(
        _runtime(runtime), "r" * 32, "pipeline-terminal", "orbit-backend", NoStand(),
    ).settle("finished")

    assert status == "failed"
    assert calls == [("r" * 32, "pipeline-terminal", "terminal serialization failed")]


def test_admission_schema_has_no_execution_deadline_or_duplicate_process_id(isolated_dast, monkeypatch):
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    spec = _spec()
    runtime = dataclasses.replace(runtime, load_spec=lambda name: spec)
    background = []
    monkeypatch.setattr(admission, "_start_background", lambda target, args: background.append(target.__name__))
    runtime = dataclasses.replace(runtime, now=lambda: "2026-07-25T00:00:00Z")
    integrator, _secret = _integrator(runtime)
    admission.admit_run(
        _runtime(runtime),
        integrator=integrator,
        command=_command(spec),
    )
    conn = runtime.open_connection()
    try:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(integration_runs)")}
    finally:
        conn.close()

    assert background == ["execute"]
    assert "deadline_at" not in columns
    assert "pid" not in columns


def test_log_cursor_resumes_without_loss_or_duplicates_after_module_restart(isolated_dast, monkeypatch):
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    spec = _spec()
    runtime = dataclasses.replace(runtime, load_spec=lambda name: spec)
    monkeypatch.setattr(admission, "_start_background", lambda *args: None)
    runtime = dataclasses.replace(runtime, now=lambda: "2026-07-25T00:00:00Z")
    integrator, _secret = _integrator(runtime)
    admitted = admission.admit_run(
        _runtime(runtime),
        integrator=integrator,
        command=_command(spec),
    )
    run_id = admitted.accepted.run_id
    conn = runtime.open_connection()
    for number in range(1, 4):
        run_records.record_event(
            conn,
            run_id=run_id,
            correlation_id="pipeline-1",
            now=f"2026-07-25T00:00:0{number}Z",
            level="INFO",
            code=f"EVENT_{number}",
            message=f"event {number}",
        )
    conn.commit()
    conn.close()

    first_page = query_service.get_log_page(
        runtime.history_db(),
        integrator_id=integrator.id,
        run_id=run_id,
        cursor=0,
        limit=2,
    )
    # A fresh composition root stands in for a restarted worker: the cursor has to survive a process
    # that resolved its own store handle rather than inheriting this one.
    restarted = isolated_dast.load_runtime()
    second_page = query_service.get_log_page(
        restarted.history_db(),
        integrator_id=integrator.id,
        run_id=run_id,
        cursor=first_page.next_cursor,
        limit=2,
    )
    exhausted = query_service.get_log_page(
        restarted.history_db(),
        integrator_id=integrator.id,
        run_id=run_id,
        cursor=second_page.next_cursor,
        limit=2,
    )

    assert [event.event_id for event in first_page.events] == [0, 1]
    assert first_page.has_more is True
    assert [event.event_id for event in second_page.events] == [2, 3]
    assert second_page.has_more is False
    assert exhausted.events == ()
    assert exhausted.next_cursor == 4


def test_the_repository_map_the_stand_ranking_reads_is_built_under_the_project_root(isolated_dast):
    """`history_for_spec` resolves a target's declared repositories, and the result is the git history
    stand selection ranks candidates against on the ordinary static-inventory admission path.

    Every case that reaches it substitutes it, so the location field it converted (`ctx.PROJ` ->
    `runtime.layout.project_root`) is asserted by nothing else: pointed at another resolved directory it
    yields a map of non-repositories, every candidate ranks UNRESOLVED and the run fails as
    `NO_ELIGIBLE_STAND` rather than running. Asserted through what the history ANSWERS rather than
    through the map it holds, so it is the ranking service's own behaviour that is pinned; the escaping
    key rides along, because a repository the spec places outside the root must be dropped rather than
    resolved.
    """
    runtime = isolated_dast.load_runtime()
    # The clone lives under the sources root of a project root of this test's own, because `"."` is a git
    # checkout whichever root the code resolves — a fixture that cannot tell the two answers apart is what let
    # this class of defect survive twice. Never under the real tree: `isolated_dast` pins `DAST_PROJ` to the
    # repository, and writing there would leave the working tree dirty.
    project_root = isolated_dast.root / "history-project"
    clone = project_root / layout_mod.TARGET_SOURCES_DIRNAME / "inside"
    # Its own repository rather than a clone of the checkout: what this case needs is a git
    # repository at that path, and cloning the checkout makes the case depend on who owns it.
    clone.mkdir(parents=True)
    for argv in (
        ["git", "init", "-q", str(clone)],
        ["git", "-C", str(clone), "config", "user.email", "t@example.invalid"],
        ["git", "-C", str(clone), "config", "user.name", "t"],
        ["git", "-C", str(clone), "commit", "-q", "--allow-empty", "-m", "inside"],
    ):
        subprocess.run(argv, check=True, capture_output=True)
    head = subprocess.run(
        ["git", "-C", str(clone), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    spec = targets_mod.TargetSpec.from_mapping(
        {**_spec().to_dict(), "repos": {"inside": "inside", "escaping": "../elsewhere"}}
    )

    admission_runtime = dataclasses.replace(
        _runtime(runtime),
        layout=dataclasses.replace(runtime.layout, instance_root=str(project_root)),
    )

    history = source_mirrors.history_for_spec(admission_runtime, spec)

    assert history.relation("inside", head, head) == (GitRelation.EXACT, 0), (
        "the repository declared under the sources root did not resolve, so the history was built "
        "against the wrong resolved location"
    )
    assert history.relation("escaping", head, head) == (GitRelation.UNRESOLVED, None), (
        "a repository the spec places outside the sources root was resolved rather than dropped"
    )


def test_a_target_already_locked_is_refused_as_retryable_capacity_rather_than_an_internal_error(
    isolated_dast, monkeypatch
):
    """The per-target lock and the provider-wide count are different refusals, and only this one is
    reachable while the count still has room: a run reserved for a target with no `integration_runs` row
    yet. Uncaught, `RunLockHeld` escapes to the executor's broad handler and the integrator is told
    INTERNAL_ERROR — not retryable — for a collision that clears on its own.
    """
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    spec = _spec()
    runtime = dataclasses.replace(runtime, load_spec=lambda name: spec)
    integrator, _secret = _integrator(runtime)
    run_supervisor.reserve_v2_run(
        "f" * 32, integrator_public_id="pub-other", target="acme-backend", history_dir=runtime.layout.history_dir,
    )

    with pytest.raises(DastContractError) as refusal:
        admission.admit_run(_runtime(runtime), integrator=integrator, command=_command(spec))

    assert refusal.value.code == ContractErrorCode.CAPACITY_BUSY
    assert refusal.value.retryable is True


def test_a_reservation_is_released_when_recording_the_admitted_run_fails(isolated_dast, monkeypatch):
    """The reservation is taken before the row is written, so a failure between the two must give the
    target's capacity back. Leaked, that target refuses every later run until the worker restarts —
    and nothing in the database records why.
    """
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    spec = _spec()
    runtime = dataclasses.replace(runtime, load_spec=lambda name: spec)
    integrator, _secret = _integrator(runtime)

    def _refuse(*_args, **_kwargs):
        msg = "the store refused the row"
        raise RuntimeError(msg)

    monkeypatch.setattr(admission.history_store_mod, "insert_integration_run", _refuse)

    with pytest.raises(RuntimeError):
        admission.admit_run(_runtime(runtime), integrator=integrator, command=_command(spec))

    assert run_supervisor.has_active_run() is False, "the target's reservation outlived the failed admission"


def test_a_stopped_run_still_delivers_the_audited_report_it_produced(isolated_dast, monkeypatch):
    """A stop is cooperative: the scan winds down at its next checkpoint and still writes its audited
    report. A stop request does not mean that there is nothing to deliver. The terminal state stays
    `stopped` — that is what happened — while the findings it managed to produce reach the caller."""
    runtime, integrator, run_id, selection = _admitted_run(isolated_dast, monkeypatch)
    with open(run_folder.run_state_file(runtime.layout.runs_dir, run_id), "w", encoding="utf-8") as handle:
        json.dump({"audit_done": True}, handle)
    with open(run_folder.run_file(runtime.layout.runs_dir, run_id, aist_export.REPORT_FILENAME), "w",
              encoding="utf-8") as handle:
        json.dump(
            {
                "name": "DAST",
                "type": "DAST Autonomous Scan",
                "findings": [
                    {"title": "anonymous privilege grant", "severity": "High",
                     "description": "an anonymous caller can grant privileges"},
                    {"title": "DEBUG console", "severity": "Medium",
                     "description": "the debug console is remotely reachable"},
                ],
                "dast_run_metadata": {"run_id": run_id, "source_commits": selection.winner.source_commits},
            },
            handle,
        )
    _write_terminal_outcome(runtime, run_id, status="stopped")

    final = RunFinalization(
        _runtime(runtime), run_id, "pipeline-1", "acme-backend", selection,
    ).finalize("stopped")

    assert final == "stopped"
    result = query_service.get_terminal_result(
        runtime.history_db(), integrator_id=integrator.id, run_id=run_id,
    )
    assert result["status"] == "stopped"
    assert [finding["title"] for finding in result["report"]["findings"]] == [
        "anonymous privilege grant", "DEBUG console",
    ]


def test_a_stop_cannot_buy_an_attribution_a_finished_run_would_be_refused(isolated_dast, monkeypatch):
    """The stand this run was admitted against was redeployed while the run worked it. Finishing normally is
    refused with `SOURCE_DRIFT`; asking for a stop must not be the cheaper way to obtain the same body with
    `source_verified` affirming an attribution nothing checked. The gateway fails closed because the engine
    envelope and the currently selected source no longer agree."""
    runtime, integrator, run_id, selection = _admitted_run(isolated_dast, monkeypatch)
    with open(run_folder.run_state_file(runtime.layout.runs_dir, run_id), "w", encoding="utf-8") as handle:
        json.dump({"audit_done": True}, handle)
    with open(run_folder.run_file(runtime.layout.runs_dir, run_id, aist_export.REPORT_FILENAME), "w",
              encoding="utf-8") as handle:
        json.dump(
            {"name": "DAST", "type": "DAST Autonomous Scan",
             "findings": [{"title": "anonymous privilege grant", "severity": "High",
                           "description": "an anonymous caller can grant privileges"}],
             "dast_run_metadata": {"run_id": run_id, "source_commits": selection.winner.source_commits}},
            handle,
        )
    # The stand is redeployed underneath the running scan: the inventory now names a different commit.
    moved = dataclasses.replace(selection.winner, source_commits={"core": "f" * 40})
    monkeypatch.setattr(targets_mod, "integration_stand_candidates", lambda _spec: [moved])
    _write_terminal_outcome(runtime, run_id, status="stopped")

    assert RunFinalization(
        _runtime(runtime), run_id, "pipeline-1", "acme-backend", selection,
    ).finalize("stopped") == "failed"

    result = query_service.get_terminal_result(
        runtime.history_db(), integrator_id=integrator.id, run_id=run_id,
    )
    assert result["report"]["findings"] == []
    assert result["audit"]["source_verified"] is False


def test_a_stopped_run_with_no_audited_report_delivers_nothing(isolated_dast, monkeypatch):
    """The other half of the pair: a session killed before it wrote a report has nothing to hand over,
    and the caller learns that rather than receiving a half-built envelope."""
    runtime, integrator, run_id, selection = _admitted_run(isolated_dast, monkeypatch)
    _write_terminal_outcome(
        runtime,
        run_id,
        status="stopped",
        report=False,
        source_verified=False,
        findings_complete=False,
        audit_state="unavailable",
        teardown_state="incomplete",
    )

    final = RunFinalization(
        _runtime(runtime), run_id, "pipeline-1", "acme-backend", selection,
    ).finalize("stopped")

    assert final == "stopped"
    result = query_service.get_terminal_result(
        runtime.history_db(), integrator_id=integrator.id, run_id=run_id,
    )
    assert result["report"]["findings"] == []


@pytest.mark.parametrize("status", ["succeeded", "completed_with_degradation"])
def test_a_delivering_run_whose_record_names_no_report_is_not_served_as_an_empty_success(
    isolated_dast, monkeypatch, status
):
    """A state that asserts a delivery owes the report it delivered. The engine's own writer cannot
    settle one without it, so such a record reaches disk only from an older engine or a hand edit — and
    then the integrator must learn the run failed, not receive the success-shaped "no findings" answer
    that a stopped run legitimately gets. Both answers carry an empty findings list, so the terminal
    state is the only thing that tells them apart."""
    runtime, integrator, run_id, selection = _admitted_run(isolated_dast, monkeypatch)
    _write_terminal_outcome(runtime, run_id, status=status)
    state_file = run_folder.run_state_file(runtime.layout.runs_dir, run_id)
    with open(state_file, encoding="utf-8") as handle:
        stored = json.load(handle)
    stored["terminal_outcome"]["report_ref"] = ""
    with open(state_file, "w", encoding="utf-8") as handle:
        json.dump(stored, handle)

    final = RunFinalization(_runtime(runtime), run_id, "pipeline-1", "acme-backend", selection).finalize(status)

    assert final == "failed"
    # And asserted where the integrator reads it. `get_terminal_result` refuses a row whose status is
    # not terminal, so fetching one at all proves the run was filed as ended rather than withheld; the
    # sibling case above fetches the same shape for a STOPPED run, which is why the state the row
    # carries is the only thing separating a delivering run's failure from a stopped run's nothing.
    result = query_service.get_terminal_result(
        runtime.history_db(), integrator_id=integrator.id, run_id=run_id,
    )
    assert result["report"]["findings"] == []


def test_a_report_whose_quality_contradicts_the_stored_record_is_refused(isolated_dast, monkeypatch):
    """The engine writes one quality answer into two places — the terminal record it keeps and the
    envelope it ships — and this is the only thing that holds the two to the same answer. A report
    rewritten after the run settled, by a re-run export or a torn write, otherwise reaches the
    integrator claiming a delivery the engine's own record contradicts, and the integrator stores the
    envelope's copy."""
    runtime, integrator, run_id, selection = _admitted_run(isolated_dast, monkeypatch)
    with open(run_folder.run_state_file(runtime.layout.runs_dir, run_id), "w", encoding="utf-8") as handle:
        json.dump({"audit_done": True}, handle)
    report_file = run_folder.run_file(runtime.layout.runs_dir, run_id, aist_export.REPORT_FILENAME)
    with open(report_file, "w", encoding="utf-8") as handle:
        json.dump(
            {
                "name": "DAST",
                "type": "DAST Autonomous Scan",
                "findings": [
                    {"title": "anonymous privilege grant", "severity": "High",
                     "description": "an anonymous caller can grant privileges"},
                ],
                "dast_run_metadata": {"run_id": run_id, "source_commits": selection.winner.source_commits},
            },
            handle,
        )
    _write_terminal_outcome(runtime, run_id, status="succeeded")

    # A different VALID word, so the envelope still passes its own schema and the disagreement with
    # the stored record is the only thing left to refuse it.
    with open(report_file, encoding="utf-8") as handle:
        report = json.load(handle)
    report["dast_run_metadata"]["delivery_quality"] = "partial"
    with open(report_file, "w", encoding="utf-8") as handle:
        json.dump(report, handle)

    final = RunFinalization(
        _runtime(runtime), run_id, "pipeline-1", "acme-backend", selection,
    ).finalize("succeeded")

    assert final == "failed"
    page = query_service.get_log_page(
        runtime.history_db(), integrator_id=integrator.id, run_id=run_id, cursor=0, limit=50)
    # Matched on the whole sentence: "report quality" alone is also carried by the admission-side
    # refusal of a malformed finding, so a substring match would be satisfied by either message and
    # would be evidence for neither.
    assert any("engine outcome and report quality metadata disagree" in event.message
               for event in page.events), [event.message for event in page.events]


def test_an_invalid_engine_report_fails_closed_even_when_the_process_was_stopped(isolated_dast, monkeypatch):
    """Gateway validates the engine hand-back instead of trusting a stopped process marker."""
    runtime, integrator, run_id, selection = _admitted_run(isolated_dast, monkeypatch)
    # A report, and no `run-state.json` saying its audit finished.
    with open(run_folder.run_file(runtime.layout.runs_dir, run_id, aist_export.REPORT_FILENAME), "w",
              encoding="utf-8") as handle:
        json.dump(
            {"name": "DAST", "type": "DAST Autonomous Scan", "findings": [{"title": "half-built"}],
             "dast_run_metadata": {"run_id": run_id, "source_commits": selection.winner.source_commits}},
            handle,
        )
    _write_terminal_outcome(
        runtime,
        run_id,
        status="stopped",
        source_verified=False,
        findings_complete=False,
        audit_state="incomplete",
        teardown_state="incomplete",
    )

    final = RunFinalization(
        _runtime(runtime), run_id, "pipeline-1", "acme-backend", selection,
    ).finalize("stopped")

    assert final == "failed"
    result = query_service.get_terminal_result(
        runtime.history_db(), integrator_id=integrator.id, run_id=run_id,
    )
    assert result["report"]["findings"] == []
    assert result["audit"]["source_verified"] is False
    page = query_service.get_log_page(
        runtime.history_db(), integrator_id=integrator.id, run_id=run_id, cursor=0, limit=50)
    assert any("report quality" in event.message for event in page.events), [e.message for e in page.events]
