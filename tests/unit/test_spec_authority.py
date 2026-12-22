"""`launch_authority` owns one question: is this still the run that was reviewed?

Three moments ask it — before Phase 1 prepares source, before the snapshot is armed, and at the audit
that decides whether the run may be delivered. They differ only in what they do with the answer, which
is why the baseline choice, the comparison and the three statuses live in one place. These tests are
that place's, so a fourth caller answering the question a fourth way has nowhere to hide.

The comparison itself — which facts authorise a run — is pinned in `test_spec_authorization_comparison`.
"""

import dataclasses
import json

import pytest
from dastlib.registry import targets as targets_mod
from dastlib.registry.target_bundles import BundleInvalid, TargetBundleStore
from dastlib.scenarios import registry as scenarios_registry_mod
from dastlib.workflow import launch_authority as launch_authority_mod

#: The target these cases measure a run against. Declared here, because the gate's whole subject is
#: whether a spec MOVED: read from the registry, an edit to a live target is indistinguishable from the
#: drift a case arranges, and the case then asserts the registry rather than the gate.
_ADMINUI_SPEC = """\
name: adminui
description: Synthetic administration SPA served beside the product.
component_type: spa-frontend
product_family: camstack
environments:
  default_tier: test
  test: {addresses: {admin: "https://admin.example.test"}, rules: full}
auth:
  methods:
    - {id: form-login, type: form}
  accounts:
    - {ref: primary, privilege: high, tier: test, role: "account owner"}
    - {ref: secondary, privilege: low, tier: test, role: "second tenant"}
schema_urls: {}
assets:
  - id: admin
    required_checks:
      - {id: AUTHN, skill: auth, scope: "the login gate"}
"""

#: The network scenario's own shape: its floor is generated from `network_checks` and
#: `required_checks` is empty, so nothing but that scenario's answer protects the field.
_ESTATE_SPEC = """\
name: estate
description: Synthetic external estate discovered fresh each run.
component_type: network-perimeter
product_family: estate
environments:
  default_tier: external
  external: {rules: read-only}
scenario_type: network
network_checks:
  - {skill: network-services, scope_note: "service enumeration per asset"}
  - {skill: default-credentials, scope_note: "default creds against what the asset fingerprints as"}
explore: []
schema_urls: {}
required_checks: []
"""


def _runtime_with_adminui(isolated_dast):
    """The runtime, with this module's own two targets registered in it."""
    isolated_dast.add_target("adminui", _ADMINUI_SPEC)
    isolated_dast.add_target("estate", _ESTATE_SPEC)
    return isolated_dast.load_runtime()


def test_run_keeps_approved_bundle_after_activation_and_refuses_its_corruption(isolated_dast, tmp_path):
    runtime = _runtime_with_adminui(isolated_dast)
    source = tmp_path / "draft"
    source.mkdir()
    (source / "target.yaml").write_text(_ADMINUI_SPEC)
    (source / "setup.md").write_text("The original account setup")
    store = TargetBundleStore(tmp_path / "instance", validate=lambda payload: [])
    first = store.prepare(source)
    original = store.activate(first, expected_revision=None)
    runtime = dataclasses.replace(runtime, load_spec=lambda name: targets_mod.load_target_spec(str(store.active), name))
    spec = runtime.load_spec("adminui")
    run_id = "pinned-bundle"
    frozen = isolated_dast.history_dir / "runs" / run_id / "work"
    frozen.mkdir(parents=True)
    (frozen / "target-spec.json").write_text(json.dumps(spec.to_dict()))
    launch_authority_mod.seal_spec(
        runtime.layout.runs_dir, run_id, spec.to_dict(), bundle=spec.bundle,
        database_path=runtime.layout.database_path,
    )
    (source / "target.yaml").write_text(_ADMINUI_SPEC.replace("admin.example.test", "new.example.test"))
    (source / "setup.md").write_text("The replacement account setup")
    second = store.prepare(source)
    store.activate(second, expected_revision=first.revision)
    assert runtime.load_spec("adminui").resolve_environment("").host == "https://new.example.test"
    retained = runtime.for_run(run_id).load_spec("adminui")
    assert retained.resolve_environment("").host == "https://admin.example.test"
    assert retained.directory == str(original)
    assert (original / "setup.md").read_text() == "The original account setup"
    with pytest.raises(launch_authority_mod.SpecAuthorityDrift, match="bundle differs"):
        launch_authority_mod.seal_spec(
            runtime.layout.runs_dir, run_id, spec.to_dict(), bundle=runtime.load_spec("adminui").bundle,
            database_path=runtime.layout.database_path,
        )
    assert launch_authority_mod.spec_authority_drift(
        runtime.layout.runs_dir, run_id, "adminui", load_spec=runtime.load_spec,
        database_path=runtime.layout.database_path,
    ) == ([], "compared", "")

    (original / "setup.md").write_text("An unapproved procedure")
    with pytest.raises(BundleInvalid):
        runtime.for_run(run_id).load_spec("adminui")
    assert launch_authority_mod.spec_authority_drift(
        runtime.layout.runs_dir, run_id, "adminui", load_spec=runtime.load_spec,
        database_path=runtime.layout.database_path,
    )[1] == "unusable"


def _gate_against(runtime, run_id, spec_now):
    replaced = dataclasses.replace(
        runtime, load_spec=lambda _name: targets_mod.TargetSpec.from_mapping(spec_now))
    return launch_authority_mod.spec_authority_drift(
        replaced.layout.runs_dir, run_id, "adminui", load_spec=replaced.load_spec)


def test_a_run_is_measured_against_the_spec_it_was_launched_with(isolated_dast):
    """The baseline is `work/target-spec.json`, frozen at launch.

    Reading the Phase-2 arming copy instead is what made the audit blind to a Phase-1 write-back:
    arming re-reads the live registry, so a write that had already happened was baked into the very
    baseline meant to measure it. The last assertion is that regression.
    """
    runtime = _runtime_with_adminui(isolated_dast)
    run_id = "spec-drift-run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    (run_dir / "work").mkdir(parents=True)
    (run_dir / "snapshot").mkdir(parents=True)
    launched = runtime.load_spec("adminui").to_dict()
    (run_dir / "work" / "target-spec.json").write_text(json.dumps(launched), encoding="utf-8")

    # A run that only wrote documentation — the descriptor of an account it provisioned, its own
    # history, a corrected note — is still the run that was authorised, and continues.
    documented = json.loads(json.dumps(launched))
    documented["description"] = "a run corrected the target's own description"
    documented["history"] = {"last_commit": "a" * 40}
    assert _gate_against(runtime, run_id, documented) == ([], "compared", "")

    # An environment moving under a run in flight is the failure the gate exists for.
    moved = json.loads(json.dumps(launched))
    moved["environments"] = {**moved.get("environments", {}),
                             "test": {"addresses": {"admin": "https://elsewhere.test"}, "rules": "full"}}
    paths, status, detail = _gate_against(runtime, run_id, moved)
    assert (status, detail) == ("compared", "")
    assert paths and all(path.startswith("environments") for path in paths)

    # The arming copy carries the moved environment too, having been captured after the edit, so a
    # gate reading it would report clean. Measuring from the launch freeze keeps the answer honest.
    (run_dir / "snapshot" / "target-spec.armed.json").write_text(json.dumps(moved), encoding="utf-8")
    assert _gate_against(runtime, run_id, moved)[0] == paths


def test_a_hand_armed_run_is_measured_against_its_arming_copy(isolated_dast):
    """A run armed by hand never passed through launch and has no freeze; the arming copy is then the
    only baseline it has, and one baseline beats no gate."""
    runtime = _runtime_with_adminui(isolated_dast)
    run_id = "hand-armed-run"
    snapshot = isolated_dast.history_dir / "runs" / run_id / "snapshot"
    snapshot.mkdir(parents=True)
    armed = runtime.load_spec("adminui").to_dict()
    (snapshot / "target-spec.armed.json").write_text(json.dumps(armed), encoding="utf-8")

    moved = json.loads(json.dumps(armed))
    moved["environments"] = {**moved.get("environments", {}),
                             "test": {"addresses": {"admin": "https://elsewhere.test"}, "rules": "full"}}
    paths, status, detail = _gate_against(runtime, run_id, moved)
    assert (status, detail) == ("compared", "")
    assert paths and all(path.startswith("environments") for path in paths)


def test_a_run_with_no_baseline_is_told_so_rather_than_passed(isolated_dast):
    """`no-baseline` is kept apart from a clean comparison because announcing OK for a comparison that
    never ran is worse than having no gate."""
    runtime = _runtime_with_adminui(isolated_dast)
    paths, status, detail = _gate_against(runtime, "run-with-nothing-on-disk", {"name": "adminui"})
    assert (paths, status, detail) == ([], "no-baseline", "")


def test_an_unreadable_baseline_is_unusable_rather_than_clean(isolated_dast):
    """The status a corrupt baseline gets decides whether the audit fails the run or waves it through;
    it is the case that once let a failed capture pass as a passing gate."""
    runtime = _runtime_with_adminui(isolated_dast)
    run_id = "corrupt-baseline-run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    (run_dir / "work").mkdir(parents=True)
    (run_dir / "work" / "target-spec.json").write_text("{ not json", encoding="utf-8")

    paths, status, detail = _gate_against(runtime, run_id, {"name": "adminui"})
    assert (paths, status) == ([], "unusable")
    assert "could not be read" in detail


def test_a_moved_environment_stops_a_run_mid_flight(isolated_dast):
    """What Phase 1 and Phase 2 do with the verdict: refuse to carry the run further, naming the moment
    and the facts that moved, so an operator reads why without opening the spec."""
    runtime = _runtime_with_adminui(isolated_dast)
    run_id = "refusing-run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    (run_dir / "work").mkdir(parents=True)
    launched = runtime.load_spec("adminui").to_dict()
    (run_dir / "work" / "target-spec.json").write_text(json.dumps(launched), encoding="utf-8")

    moved = json.loads(json.dumps(launched))
    moved["environments"] = {**moved.get("environments", {}),
                             "test": {"addresses": {"admin": "https://elsewhere.test"}, "rules": "full"}}
    replaced = dataclasses.replace(
        runtime, load_spec=lambda _name: targets_mod.TargetSpec.from_mapping(moved))

    with pytest.raises(launch_authority_mod.SpecAuthorityDrift) as refusal:
        launch_authority_mod.require_spec_authority(
            replaced.layout.runs_dir, run_id, "adminui",
            load_spec=replaced.load_spec, moment="before snapshot")
    assert "before snapshot" in str(refusal.value)
    assert "environments" in str(refusal.value)


def test_a_scenario_owned_field_moving_stops_a_run_at_the_gate(isolated_dast):
    """Driven through `require_spec_authority`, not through the comparison.

    The comparison answering correctly while the gate never handed it the scenario's paths is the whole
    way this could be wrong, and every other gate test here moves `environments`, which the base set
    covers. The network estate is the case: its `required_checks` is empty and its floor comes from
    `network_checks`, so nothing but the scenario's own answer protects it.
    """
    runtime = _runtime_with_adminui(isolated_dast)
    run_id = "scenario-field-run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    (run_dir / "work").mkdir(parents=True)
    launched = runtime.load_spec("estate").to_dict()
    (run_dir / "work" / "target-spec.json").write_text(json.dumps(launched), encoding="utf-8")

    trimmed = json.loads(json.dumps(launched))
    trimmed["network_checks"].pop()
    replaced = dataclasses.replace(
        runtime, load_spec=lambda _name: targets_mod.TargetSpec.from_mapping(trimmed))

    with pytest.raises(launch_authority_mod.SpecAuthorityDrift) as refusal:
        launch_authority_mod.require_spec_authority(
            replaced.layout.runs_dir, run_id, "estate",
            load_spec=replaced.load_spec, moment="before snapshot",
            database_path=replaced.layout.database_path)
    assert "network_checks" in str(refusal.value)


def test_every_scenario_answers_for_its_own_authorising_fields(isolated_dast):
    """One case per shipped scenario, driven off a spec this module declares.

    A scenario that added a field and left `authorization_spec_paths()` alone would leave it
    unprotected in silence, so what is asserted is that each scenario's answer reaches the comparison —
    not that the tuples hold particular strings. The completeness guard is what makes a fourth scenario
    arrive with a case rather than with nothing.
    """
    runtime = _runtime_with_adminui(isolated_dast)
    def deployed(scenario_type):
        return {**runtime.load_spec("adminui").to_dict(), "scenario_type": scenario_type}

    def move_floor(spec):
        spec["assets"][0]["required_checks"][0]["skill"] = "idor"

    cases = {
        # network: the floor is generated from these, and `required_checks` is empty on this target.
        "network": (lambda: runtime.load_spec("estate").to_dict(), "network_checks",
                    lambda spec: spec["network_checks"].pop()),
        # Both deployed scenarios hold their floor on assets, which the core's `required_checks` does not
        # reach, so each answers for it through `fixed_host`.
        "source-driven": (lambda: deployed("source-driven"), "assets", move_floor),
        "blackbox": (lambda: deployed("blackbox"), "assets", move_floor),
    }

    assert set(cases) == set(scenarios_registry_mod.SCENARIOS), "a scenario arrived with no case here"
    for scenario_type, (launch, field, move) in cases.items():
        launched = launch()
        assert scenarios_registry_mod.authorization_spec_paths_for(launched) == (
            scenarios_registry_mod.resolve(scenario_type).authorization_spec_paths())
        moved = json.loads(json.dumps(launched))
        move(moved)
        paths = targets_mod.authorization_facts_changed(
            launched, moved,
            scenario_paths=scenarios_registry_mod.authorization_spec_paths_for(launched))
        assert paths and all(path.startswith(field) for path in paths), (
            f"{scenario_type}: {field} moved and the run did not stop — {paths}")


def test_a_run_recording_the_account_it_provisioned_is_carried_on(isolated_dast):
    """The write-back `.claude/agents/dast-runbook.md` orders a Phase-1 agent to make: the row for the
    ref it provisioned gains a descriptor. Descriptive write-back must not invalidate the launched authority."""
    runtime = _runtime_with_adminui(isolated_dast)
    run_id = "provisioning-run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    (run_dir / "work").mkdir(parents=True)
    launched = runtime.load_spec("adminui").to_dict()
    (run_dir / "work" / "target-spec.json").write_text(json.dumps(launched), encoding="utf-8")

    written_back = json.loads(json.dumps(launched))
    row = written_back["auth"]["accounts"][0]
    row["description"] = "second sample tenant owning its own bookmark collection"
    row["provisioned"] = {"by": "sample-operator", "when": "2025-01-01", "mailbox": "mail.example.test"}
    row["role"] = f"{row.get('role', '')} (cross-tenant BOLA)".strip()
    replaced = dataclasses.replace(
        runtime, load_spec=lambda _name: targets_mod.TargetSpec.from_mapping(written_back))

    launch_authority_mod.require_spec_authority(
        replaced.layout.runs_dir, run_id, "adminui",
        load_spec=replaced.load_spec, moment="after launch resolution")


def test_a_run_with_no_baseline_is_stopped_mid_flight_rather_than_carried_on(isolated_dast):
    """A mid-run caller has nothing to report an unmeasured run to, so `no-baseline` stops it. Letting it
    through is how Phase 2 came to arm a run whose launch freeze was missing, saying nothing at all where
    it had previously refused."""
    runtime = _runtime_with_adminui(isolated_dast)
    replaced = dataclasses.replace(
        runtime, load_spec=lambda _name: targets_mod.TargetSpec.from_mapping({"name": "adminui"}))

    with pytest.raises(launch_authority_mod.SpecAuthorityDrift) as refusal:
        launch_authority_mod.require_spec_authority(
            replaced.layout.runs_dir, "run-with-nothing-on-disk", "adminui",
            load_spec=replaced.load_spec, moment="before snapshot")
    assert "no baseline" in str(refusal.value)


def test_an_edited_baseline_is_unusable_rather_than_a_clean_comparison(isolated_dast):
    """The baseline lives where a run can write it, so it is sealed outside the run tree and checked
    before it is believed. Without that, a run that edits the registry spec and makes the matching edit
    to its own freeze reads clean at every gate — the one file now answers for all three."""
    runtime = _runtime_with_adminui(isolated_dast)
    run_id = "tampered-baseline-run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    (run_dir / "work").mkdir(parents=True)
    launched = runtime.load_spec("adminui").to_dict()
    (run_dir / "work" / "target-spec.json").write_text(json.dumps(launched), encoding="utf-8")
    launch_authority_mod.seal_spec(
        runtime.layout.runs_dir, run_id, launched, database_path=runtime.layout.database_path)

    moved = json.loads(json.dumps(launched))
    moved["environments"] = {**moved.get("environments", {}),
                             "test": {"addresses": {"admin": "https://elsewhere.test"}, "rules": "full"}}
    # The run rewrites its own baseline to match what it did to the registry.
    (run_dir / "work" / "target-spec.json").write_text(json.dumps(moved), encoding="utf-8")

    paths, status, detail = _gate_against(runtime, run_id, moved)
    assert (paths, status) == ([], "unusable")
    assert "engine-owned record" in detail


def test_a_baseline_that_cannot_be_used_stops_a_run_mid_flight(isolated_dast):
    """A mid-run caller cannot report an unusable gate to anyone, so it stops rather than continuing
    unmeasured — the audit is the only caller that reports it and carries on to its other gates."""
    runtime = _runtime_with_adminui(isolated_dast)
    run_id = "unusable-baseline-run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    (run_dir / "work").mkdir(parents=True)
    (run_dir / "work" / "target-spec.json").write_text("{ not json", encoding="utf-8")
    replaced = dataclasses.replace(
        runtime, load_spec=lambda _name: targets_mod.TargetSpec.from_mapping({"name": "adminui"}))

    with pytest.raises(launch_authority_mod.SpecAuthorityDrift) as refusal:
        launch_authority_mod.require_spec_authority(
            replaced.layout.runs_dir, run_id, "adminui",
            load_spec=replaced.load_spec, moment="after launch resolution")
    assert "could not be checked" in str(refusal.value)
