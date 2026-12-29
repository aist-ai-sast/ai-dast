"""What a scenario must satisfy to be dispatchable, and the two refusals that keep a run honest.

Every member here is pure: the inputs are target specs and scenario objects built in the test, so no run
directory is needed.
"""

import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from dastlib import layout as layout_mod, scenario_services
from dastlib.domain import plan_models
from dastlib.domain.integration_context import IntegrationContext
from dastlib.domain.launch_models import LaunchInvocation, RunPreparation
from dastlib.domain.plan_models import PHASES
from dastlib.registry import targets as targets_mod
from dastlib.run import snapshot_sources
from dastlib.scenarios import base, registry
from dastlib.workflow import handlers as workflow_handlers
from dastlib.workflow.stage_facts import StageFacts
from pydantic import BaseModel


def _synced(repo, ref):
    """What `assert_synced` hands Phase 1 back for a repository that landed on its ref."""
    from dastlib.run import snapshot_sources

    return snapshot_sources.SourceSyncResult(repo=repo, ref=ref, path="", ok=True)


def _pinned(commit, repo="source"):
    """What `resolve_source_pin` hands Phase 1 back."""
    from dastlib import source_pin

    return source_pin.SourcePinResult(
        target="sourced", repo=repo, commit=commit, method=source_pin.SourcePinMethod.BRANCH_TIP,
    )


def _source_spec(*sources, source_pin=({"method": "branch-tip", "repo": "source", "branch": "main"},)):
    """A source-driven spec in the shape a run actually carries: the registry spec, whose `sources`
    rows are mappings. `_validated_launch_spec` hands this to every scenario member, on a first launch
    and on a resume alike.

    It declares a pin, because a source-driven target without one has no commit to attribute its
    findings to and Phase 1 refuses it — so a fixture without one tests the refusal, not the phase.
    """
    return targets_mod.TargetSpec.from_mapping({
        "name": "sourced",
        "description": "a source-driven product",
        "component_type": "server",
        "product_family": "sourced",
        "scenario_type": "source-driven",
        "repos": {"source": "source-repo"},
        "sources": list(sources),
        "source_pin": list(source_pin),
    })


def test_dispatching_an_unimplemented_scenario_type_refuses_instead_of_resolving():
    """A type the engine does not implement has to raise, and the consequence of defaulting is not a wrong type.

    If `resolve` ever fell back to a default — one token, `SCENARIOS.get(key, network)` — a source-driven target
    would be dispatched with the network scenario's audit requirements, which declare `prod_validation=False`. The
    run would then report a confirmed finding as fully handled while never producing the production verdict doctrine
    makes mandatory. So the refusal is the control, and the message names what the engine can run so an operator
    reading it knows whether the spec or the engine is behind.
    """
    with pytest.raises(registry.UnknownScenario) as refusal:
        registry.resolve("pci")

    assert "pci" in str(refusal.value)
    assert "network" in str(refusal.value)


def test_a_spec_that_declares_no_scenario_type_still_selects_one():
    cases = (
        ({"scenario_type": "network"}, "network"),
        ({"sources": [{"repo": "r", "path": "p", "role": "x"}]}, "source-driven"),
        ({}, "blackbox"),
        # A declared value wins over what the spec's other fields would suggest, because the operator said it.
        ({"scenario_type": "blackbox", "sources": [{"repo": "r", "path": "p", "role": "x"}]}, "blackbox"),
    )
    """An omitted scenario field must resolve through the registry default.

    The rule is the registry's because it is a choice BETWEEN named scenarios, which is the one thing a core
    module may not make (`R23`). What would break without it is not validation but dispatch: an unresolved type
    reaches `resolve` as `''` and every such target refuses to build a plan.
    """
    for payload, expected in cases:
        assert registry.scenario_type_for(payload) == expected, payload


def test_every_scenario_a_spec_can_select_is_one_the_engine_can_dispatch():
    """The two authorities have to agree, and neither is derived from the other.

    `SPEC_MODELS` decides which `scenario_type` values a target spec may declare; `SCENARIOS` decides which the
    engine can run. A value in the first and not the second is a spec that validates and then cannot be planned —
    which is the state the two legacy models were in before they had packages.
    """
    assert sorted(registry.SPEC_MODELS) == sorted(registry.SCENARIOS)


def test_only_source_driven_declares_the_changeset_its_analysis_consumes():
    required = {
        scenario_type: {
            stage_id for step in registry.resolve(scenario_type).steps() for stage_id in step.requires_stages
        }
        for scenario_type in registry.SCENARIOS
    }

    assert required["source-driven"] == {"phase-4-changeset"}
    assert required["blackbox"] == set()
    assert required["network"] == set()
    changeset = workflow_handlers.HANDLERS_BY_ID["phase-4-changeset"]
    assert changeset.applies_to(StageFacts(scenario_stage_ids=("phase-4-changeset",))) is True
    assert changeset.applies_to(StageFacts(scenario_stage_ids=())) is False


def test_every_scenario_required_core_stage_exists_in_the_same_phase_before_research():
    """A misspelled or late dependency would silently hand an agent a work order without its input."""
    for scenario_type in registry.SCENARIOS:
        for step in registry.resolve(scenario_type).steps():
            for stage_id in step.requires_stages:
                assert stage_id in workflow_handlers.HANDLERS_BY_ID, (
                    f"{scenario_type}:{step.id} requires unknown core stage {stage_id}"
                )
                stage = workflow_handlers.HANDLERS_BY_ID[stage_id]
                assert stage.phase == step.phase
                assert stage.before_agent is True


def test_every_step_gate_is_namespaced_to_and_declared_by_its_scenario():
    for scenario_type in registry.SCENARIOS:
        scenario = registry.resolve(scenario_type)
        declared = {
            gate.name if gate.name.startswith(f"{scenario_type}:") else f"{scenario_type}:{gate.name}"
            for gate in scenario.gates()
        }
        for step in scenario.steps():
            if step.requires_gate:
                assert step.requires_gate.startswith(f"{scenario_type}:")
                assert step.requires_gate in declared


def test_a_gate_the_engine_settles_cannot_declare_a_way_around_itself():
    """`degrades_to` is what a DECLINED operator gate does, so an engine-enforced gate may not carry one.

    The gate this protects is `external-vantage-before-scoping`: if it could degrade, a launch mode would be handed
    a path that scopes a run on the runner's own view of the network, and the run would report internally-visible
    names as externally reachable surface. Only a person can decline, so only an operator-input gate has anything
    to degrade to.
    """
    with pytest.raises(ValueError, match="only a person can decline"):
        base.ScenarioGate(
            name="external-vantage-before-scoping",
            tag=base.GateTag.ENGINE_ENFORCED,
            why="scoping on the runner's own view reports internal names as external surface",
            degrades_to="skip the measurement",
        )


def test_a_phase_addition_naming_a_phase_the_engine_does_not_have_is_refused():
    """An addition the audit cannot hold the run to is worse than one that is absent.

    `adds_to` reaching the plan means the engine accepts a phase it has no row for, so the addition is never
    audited, which is what a free-string phase would allow.
    """
    with pytest.raises(ValueError, match="not one of"):
        base.ScenarioPhase(adds_to="12", name="somewhere", where="nowhere")


def test_every_registered_scenario_answers_every_member_by_being_called():
    """Presence is not implementation, and this is what `isinstance` cannot tell anyone.

    `isinstance` against a Protocol checks that the members exist — never a signature, never a return type. So a
    scenario whose `gates()` returns raw dicts, or whose `resolve_targets` omits the keyword-only parameters, passes
    that check and fails at dispatch. Calling each member is what makes a half-implemented scenario unable to land,
    which is the case that matters when the second and third scenarios arrive.

    It also holds the key against the scenario's own declaration: the registry derives its key from that attribute, so
    the two agree by construction today, and this is what notices if a later edit makes them two literals.
    """
    for scenario_type in sorted(registry.SCENARIOS):
        _assert_scenario_members(scenario_type)


def _assert_scenario_members(scenario_type):
    scenario = registry.resolve(scenario_type)

    assert scenario.scenario_type == scenario_type
    assert issubclass(scenario.spec_model(), BaseModel)
    # Truthiness as well as type on both: `all(...)` over an empty tuple is true, so a scenario declaring no gates
    # and no phases would pass the very case that exists to stop one landing half-implemented.
    assert scenario.gates()
    assert all(isinstance(gate, base.ScenarioGate) for gate in scenario.gates())
    assert scenario.phases()
    assert all(isinstance(phase, base.ScenarioPhase) for phase in scenario.phases())
    assert isinstance(scenario.audit_requirements(), base.AuditRequirements)
    assert isinstance(scenario.launch_requirements(), base.LaunchRequirements)
    assert scenario.contract.endswith(".md")
    resolution = scenario.resolve_targets(_SpecStub(), recon_dir="/tmp/recon", invocation_scope="", limit=0)
    assert isinstance(resolution, base.TargetResolution)
    # Type, not truthiness: a scenario whose whole floor is the spec's static list correctly adds no rows, so
    # an emptiness assertion here would refuse exactly the two scenarios that have nothing to materialise.
    assert all(isinstance(row, base.FloorRow) for row in scenario.floor_rows(_SpecStub()))

    # `None` is a declared answer here — a scenario that counts no surface — so the assertion is on the type of
    # what is returned, not on its presence. Pointed at a directory with no artifacts, a counting scenario still
    # has to answer: that is the run that died before recon finished, and the coverage it found so far is what an
    # operator asks for.
    surface = scenario.coverage(_SpecStub(), workspace_dir="/nonexistent-workspace", check_ids=())
    assert surface is None or isinstance(surface, plan_models.SurfaceCoverage)
    if surface is not None:
        assert surface.unit, "a scenario that counts a surface has to name the unit it counts"

    # One answer per finding, in order, so the caller can zip them back onto the rows it asked about. A scenario
    # returning a bare string, or one answer for three findings, silently shifts every asset onto the wrong
    # finding, and the audit then credits verdicts with probes of another asset.
    placed = scenario.finding_assets(
        _SpecStub(),
        workspace_dir="/nonexistent-workspace",
        findings=[base.RecordedFinding(recorded_target="a.example", check_id="NET-a-example-x")] * 3,
    )
    assert isinstance(placed, tuple) and len(placed) == 3
    assert all(isinstance(asset, str) for asset in placed)

    # One answer per command, in order, so the caller can zip them back onto the rows it asked about — the same
    # obligation `finding_assets` carries. A scenario pointed at a workspace holding no pool still has to answer:
    # `dast audit` derives this for every run, including one that never reached discovery, and a scenario that
    # raised there would fail the audit of a run whose verdicts were fine.
    named = scenario.command_assets(
        _SpecStub(),
        workspace_dir="/nonexistent-workspace",
        command_texts=["curl -ks https://a.example/", "dig +short a.example"],
    )
    assert isinstance(named, tuple) and len(named) == 2
    assert all(isinstance(per_command, tuple) for per_command in named)
    assert all(isinstance(asset, str) for per_command in named for asset in per_command)

    # What this scenario's sessions may not read. Called, not merely present: the launcher applies whatever
    # comes back, and a scenario that answered with a string would mask its characters one path at a time.
    boundary = scenario.read_boundary(_LayoutStub())
    assert isinstance(boundary, tuple)
    assert all(isinstance(path, str) and os.path.isabs(path) for path in boundary)

    # Which of its OWN spec fields authorise a run. Called, not merely present, and for the same reason:
    # three gates apply whatever comes back, so a package that omits it stops a run with an
    # `AttributeError` at Phase 1 rather than failing here. A scenario declaring none answers `()`.
    authorising = scenario.authorization_spec_paths()
    assert isinstance(authorising, tuple)
    assert all(isinstance(path, str) and path for path in authorising)
    # Every path a scenario claims must be a field its own spec model declares — the check that would
    # have caught `network_checks` going unprotected, and the one that catches the next such field.
    declared = set(scenario.spec_model().model_fields)
    assert all(path.split(".")[0].split("[")[0] in declared for path in authorising), (
        f"{scenario_type} claims a path its spec model does not declare: {authorising}")

    # The two members the workflow calls. Asserted BEFORE the early return below, which two of three
    # scenarios take: a member added to the protocol and checked after it is checked for one scenario.
    steps = scenario.steps()
    assert isinstance(steps, tuple)
    assert all(isinstance(step, base.ScenarioStep) for step in steps)
    assert all(step.phase in PHASES for step in steps)

    inside = scenario.accepts_related_asset(_SpecStub(), asset="a.example", discovered=["a.example"])
    outside = scenario.accepts_related_asset(_SpecStub(), asset="somewhere.else.example", discovered=["a.example"])
    assert isinstance(inside, tuple) and len(inside) == 2
    assert inside[0] is True and isinstance(inside[1], str) and inside[1]
    assert outside[0] is False and isinstance(outside[1], str) and outside[1]

    # Given an asset list, a scenario either materialises rows from it or refuses it in the declared way.
    # Silently returning nothing is the third answer and the one that must not exist: the run would then be
    # planned against its static floor while the operator believes the discovered assets are being tested.
    try:
        from_assets = scenario.floor_rows(_SpecStub(), assets=["a.example"])
    except base.ScenarioTakesNoAssets:
        return
    assert from_assets, "a scenario that accepts an asset list has to build rows from it"
    assert all(isinstance(row, base.FloorRow) for row in from_assets)


def test_a_tag_outside_the_pair_is_refused_rather_than_carried():
    """The launch mode branches on `tag`, so a junk value must not reach it.

    A dataclass does not enforce its annotations: without the coercion in `__post_init__` a misspelled tag
    constructs silently and the gate is then skipped both by asking and by checking, because neither arm of the
    mode's branch matches it.
    """
    with pytest.raises(ValueError, match="not a valid GateTag"):
        base.ScenarioGate(name="x", tag="operator_input", why="a typo for the real tag")


def test_the_networks_resolution_carries_facts_and_no_executable_recipe():
    """The scenario returns input facts while its one preparation operator owns the mechanics.

    The limit: returning a literal here would put the number in a second place, and the two disagreed — zero where
    the command applies ten. `perimeter.select_scope` gates on `len(selected) < limit`, so zero selects nothing and
    the run scopes an empty slice, materialises an empty floor and passes the audit having tested nothing.

    A shell recipe here would split the scenario between the plugin and whichever caller replayed it.
    """
    scenario = registry.resolve("network")

    resolution = scenario.resolve_targets(_SpecStub(), recon_dir="/w/recon", invocation_scope="", limit=0)

    assert resolution.limit is None
    assert not hasattr(resolution, "discover_pool")
    assert not hasattr(resolution, "external_vantage")
    assert not hasattr(resolution, "select_scope")
    # The paths come from the caller's directory, not from one composed in the scenario: the operator workspace
    # moves, and a path built here would name a file nothing writes.
    assert resolution.scoped_assets_path == "/w/recon/assets-scoped.json"

    scoped = scenario.resolve_targets(
        _SpecStub(), recon_dir="/w/recon", invocation_scope="one.example,two.example", limit=5
    )

    assert scoped.hosts == ("one.example", "two.example")
    # The whole preparation operator writes this file before it invokes the external measurement.
    assert scoped.hosts_file == "/w/recon/invocation-scope.txt"
    assert scoped.limit == 5


def test_network_preparation_returns_selected_floor_and_full_frozen_engagement_pool(tmp_path, monkeypatch):
    """The atomic Phase 0 operator produces two deliberately different surfaces: selected hosts are the
    plan floor, while the complete pool discovered by this run is authority for evidence-backed leads."""
    from dastlib import kernel
    from dastlib.scenarios.network import assets as network_assets, scenario as network_scenario

    workspace = tmp_path / "workspace"
    context = base.ScenarioCommandContext(
        operator_workspace_dir=str(workspace),
        org={},
        load_spec=lambda _name: None,
        open_db=lambda: None,
        services=scenario_services.build(),
    )

    def discover(_args, command_context):
        kernel.jdump(
            network_assets.pool_file(command_context.operator_workspace_dir),
            {
                "all": ["selected.example", "unselected-owned.example"],
            },
        )

    def external(_args, command_context):
        kernel.jdump(
            network_assets.external_view_file(command_context.operator_workspace_dir),
            {
                "endpoints": ["selected.example", "unselected-owned.example"],
            },
        )

    def select(_args, command_context):
        kernel.jdump(
            str(workspace / "perimeter" / "recon" / "assets-scoped.json"),
            {"all": ["selected.example"]},
        )

    monkeypatch.setattr(network_scenario.commands_mod, "cmd_perimeter_discover", discover)
    monkeypatch.setattr(network_scenario.commands_mod, "cmd_perimeter_external_view", external)
    monkeypatch.setattr(network_scenario.commands_mod, "cmd_perimeter_select", select)

    prepared = network_scenario.prepare_launch(
        _SpecStub(), context=context, prepared=RunPreparation(), invocation=LaunchInvocation())

    assert prepared.hosts == ("selected.example",)
    assert prepared.engagement_assets == ("selected.example", "unselected-owned.example")


def test_explicit_network_scope_is_measured_and_frozen_without_discovery_or_selection(tmp_path, monkeypatch):
    """An operator-supplied surface is already selected, but it is not yet externally measured.

    The single preparation call must preserve both facts: it measures every supplied name, freezes exactly
    those names, and never invokes the discovery/selection branch that could silently widen or replace them.
    """
    from dastlib import kernel
    from dastlib.registry import targets as targets_mod
    from dastlib.scenarios.network import assets as network_assets, scenario as network_scenario

    supplied = ("one.example", "two.example")
    for scope_is_file in (False, True):
        with monkeypatch.context() as case_patch:
            case_root = tmp_path / ("file" if scope_is_file else "inline")
            case_root.mkdir()
            workspace = case_root / "workspace"
            context = base.ScenarioCommandContext(
                operator_workspace_dir=str(workspace),
                org={},
                load_spec=lambda _name: None,
                open_db=lambda: None,
                services=scenario_services.build(),
            )
            if scope_is_file:
                scope = case_root / "approved-scope.txt"
                scope.write_text("one.example\ntwo.example\n", encoding="utf-8")
                invocation_scope = str(scope)
            else:
                invocation_scope = ",".join(supplied)
            measured = []

            case_patch.setattr(
                network_scenario.commands_mod,
                "cmd_perimeter_discover",
                lambda *_args, **_kwargs: pytest.fail("explicit scope must not run discovery"),
            )
            case_patch.setattr(
                network_scenario.commands_mod,
                "cmd_perimeter_select",
                lambda *_args, **_kwargs: pytest.fail("explicit scope must not run selection"),
            )

            def external(args, _context, *, _measured=measured, _workspace=workspace):
                _measured.extend(
                    line.strip()
                    for path in args.names_file
                    for line in Path(path).read_text(encoding="utf-8").splitlines()
                    if line.strip()
                )
                kernel.jdump(
                    network_assets.external_view_file(str(_workspace)),
                    {"endpoints": list(_measured)},
                )

            case_patch.setattr(network_scenario.commands_mod, "cmd_perimeter_external_view", external)

            prepared = network_scenario.prepare_launch(
                targets_mod.TargetSpec.from_mapping({"name": "perimeter", "scenario_type": "network"}),
                context=context,
                prepared=RunPreparation(),
                invocation=LaunchInvocation(scope=invocation_scope, scope_is_file=scope_is_file),
            )

            assert tuple(measured) == supplied, scope_is_file
            assert prepared.hosts == supplied
            assert prepared.engagement_assets == supplied
            frozen = kernel.jload(prepared.scoped_assets_path, {})
            assert tuple(frozen["all"]) == supplied


def _git(*args, cwd):
    result = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, f"git {' '.join(args)} failed: {result.stderr}"
    return result.stdout.strip()


def _repository_on_branches(root, name, branches, commits_per_branch=1):
    """A real bare origin plus a clone under the sources root, with commits on each branch.

    Built here rather than taken from a target: nothing in this case may reach a real repository or
    the run store, and the branch tips have to differ so a checkout of the wrong one is visible.
    The final clone is what writes `refs/remotes/origin/HEAD`, so the result states its own default
    branch the way the estate's mirrors do. Returns each branch's commits, oldest first.
    """
    origin = root / f"{name}.git"
    author = root / f"{name}-author"
    clone = root / layout_mod.TARGET_SOURCES_DIRNAME / f"{name}-repo"
    clone.parent.mkdir(parents=True, exist_ok=True)
    _git("init", "--bare", "-q", "--initial-branch", branches[0], str(origin), cwd=root)
    _git("clone", "-q", str(origin), str(author), cwd=root)
    _git("config", "user.email", "t@example.invalid", cwd=author)
    _git("config", "user.name", "t", cwd=author)
    _git("checkout", "-q", "-b", branches[0], cwd=author)
    history = {}
    for branch in branches:
        if branch != branches[0]:
            _git("checkout", "-q", "-b", branch, branches[0], cwd=author)
        commits = []
        for revision in range(commits_per_branch):
            (author / f"{branch}.txt").write_text(f"{name} on {branch} #{revision}\n")
            _git("add", "-A", cwd=author)
            _git("commit", "-q", "-m", f"{name}:{branch}:{revision}", cwd=author)
            commits.append(_git("rev-parse", "HEAD", cwd=author))
        _git("push", "-q", "origin", branch, cwd=author)
        history[branch] = tuple(commits)
    _git("clone", "-q", str(origin), str(clone), cwd=root)
    return clone, history


@pytest.mark.integration
def test_phase_one_leaves_every_pinned_repository_on_the_commit_its_own_entry_names(tmp_path):
    """Phase 1 is what puts the trees a white-box run reads on the commits its findings are filed
    under, so this asserts the trees — not that a resolver was called with certain arguments.

    Two repositories with different branches, real origins and real clones; only the trigger comes
    from outside. A loop that pins the primary entry alone leaves the second repository on its clone
    default, and a run that hands the trigger's branch to every entry asks the second repository for
    a branch it does not have. Both are visible here as the wrong HEAD or a refusal.
    """
    from dastlib.scenarios.source_driven import scenario as source_scenario

    triggered, triggered_history = _repository_on_branches(tmp_path, "source", ["main", "release"])
    second, second_history = _repository_on_branches(tmp_path, "second", ["main", "its-own-branch"])
    # Declared in BOTH `sources` and `source_pin`, and not named by the trigger: the sync lands its
    # mirror default and the pin must then land its entry's branch, so the wrong order is visible as
    # a HEAD on `main`. An artifact row rides along — it has no repository and must be skipped.
    synced_and_pinned, both_history = _repository_on_branches(tmp_path, "both", ["main", "pinned-here"])
    spec = targets_mod.TargetSpec.from_mapping({
        "name": "sourced",
        "description": "a source-driven product",
        "component_type": "server",
        "product_family": "sourced",
        "scenario_type": "source-driven",
        "repos": {"source": "source-repo", "second": "second-repo", "both": "both-repo"},
        "sources": [
            {"repo": "source", "path": "service", "role": "app"},
            {"repo": "both", "path": "lib", "role": "library"},
            {"artifact": "bundle", "path": "dist", "role": "binary"},
        ],
        "source_pin": [
            {"method": "branch-tip", "repo": "source", "branch": "main"},
            {"method": "branch-tip", "repo": "second", "branch": "its-own-branch"},
            {"method": "branch-tip", "repo": "both", "branch": "pinned-here"},
        ],
    })
    context = base.ScenarioCommandContext(
        operator_workspace_dir=str(tmp_path / "workspace"),
        org={},
        load_spec=lambda _name: spec,
        open_db=lambda: None,
        project_root=str(tmp_path),
        repos={"source": "source-repo", "second": "second-repo", "both": "both-repo"},
        integration_context=IntegrationContext(
            trigger={"type": "GIT_BRANCH", "repository_key": "source", "ref": "release"}),
        services=scenario_services.build(),
    )

    source_scenario.prepare_restored(
        spec, context=context, launch=base.LaunchPreparation(hosts=("qa.example",)))

    # The triggered repository takes the trigger's branch over its entry's own `main`.
    assert _git("rev-parse", "HEAD", cwd=triggered) == triggered_history["release"][-1]
    assert _git("rev-parse", "HEAD", cwd=triggered) != triggered_history["main"][-1]
    # The second repository takes the branch ITS entry declares, and is checked out at all.
    assert _git("rev-parse", "HEAD", cwd=second) == second_history["its-own-branch"][-1]
    assert _git("rev-parse", "HEAD", cwd=second) != second_history["main"][-1]
    # Synced AND pinned: the pin runs after the sync, so the entry's branch is what survives.
    assert _git("rev-parse", "HEAD", cwd=synced_and_pinned) == both_history["pinned-here"][-1]
    assert _git("rev-parse", "HEAD", cwd=synced_and_pinned) != both_history["main"][-1]


def test_source_sync_failure_requests_only_the_namespaced_remote_auth_gate(tmp_path, monkeypatch):
    """A synchronisation that refused must stop Phase 1 at its own gate, carrying its reason.

    The ref has to resolve for this to be about the SYNC: with no clone the phase refuses earlier,
    at "cannot determine the ref", and both arms raise the same gate name — so the detail is what
    tells them apart, and without it a test here passes while the arm it names never runs.
    """
    from dastlib.run import snapshot_runtime
    from dastlib.scenarios.source_driven import scenario as source_scenario

    run_id = "source-sync-failure"
    runs_dir = tmp_path / "runs"
    (runs_dir / run_id).mkdir(parents=True)
    _repository_on_branches(tmp_path, "source", ["main"])
    spec = _source_spec({"repo": "source", "path": "service", "role": "app"})
    context = base.ScenarioCommandContext(
        operator_workspace_dir=str(tmp_path / "workspace"),
        org={},
        load_spec=lambda _name: spec,
        open_db=lambda: None,
        project_root=str(tmp_path),
        repos={"source": "source-repo"},
        runs_dir=str(runs_dir),
        run_id=run_id,
        integration_context=IntegrationContext(
            trigger={"type": "GIT_BRANCH", "repository_key": "source", "ref": "main"}),
        services=scenario_services.build(),
    )
    monkeypatch.setattr(
        snapshot_runtime,
        "assert_synced",
        lambda repo, ref, **_kwargs: snapshot_sources.SourceSyncResult(
            repo=repo, ref=ref, path="", ok=False, reason="remote authentication failed"),
    )

    with pytest.raises(Exception) as refusal:
        source_scenario.prepare_restored(spec, context=context, launch=base.LaunchPreparation(hosts=("qa.example",)))

    assert getattr(refusal.value, "gate_name", "") == "source-driven:source-remote-auth"
    assert "remote authentication failed" in str(refusal.value)


@pytest.mark.integration
def test_phase_one_completes_for_a_target_whose_only_entry_pins_from_a_committed_file(tmp_path):
    """A shape some targets declare: the deployed commit lives in a committed file the snapshot reads,
    not on a stand.

    Phase 1 has nothing to check out for such an entry. Asking for every declared repository instead
    hands this one to a resolver that refuses it by construction, so the target takes its pin gate on
    every run — which is what this asserts by completing rather than raising.
    """
    from dastlib.scenarios.source_driven import scenario as source_scenario

    mirror, first, tip = _mirror_with_a_default_branch(tmp_path)
    # Off the tip before the Act, so the assertion below is about what Phase 1 did rather than
    # about where `git clone` already left the mirror.
    _git("checkout", "-q", "--detach", first, cwd=mirror)
    spec = _source_spec(
        {"repo": "source", "path": "service", "role": "app"},
        source_pin=({
            "repo": "source",
            "resolve_from": {"repo": "source", "file": "conanfile.py", "at": "deployed-build-commit"},
            "resolve_pattern": r'VERSION\s*=\s*"([0-9a-f]{40})"',
        },),
    )

    launch = source_scenario.prepare_restored(
        spec,
        context=_phase_one_context(tmp_path, spec, None),
        launch=base.LaunchPreparation(hosts=("qa.example",)),
    )

    assert launch.hosts == ("qa.example",)
    # The sync half still ran: this entry costs the run nothing, it just is not a checkout.
    assert _git("rev-parse", "HEAD", cwd=mirror) == tip



def _mirror_with_a_default_branch(tmp_path, branch="develop"):
    """A mirror of one repository holding two commits on its default branch.

    The second commit is what makes a checkout of the first provable: a test asserting HEAD would
    pass on a mirror whose only commit is already its tip.
    """
    mirror, history = _repository_on_branches(tmp_path, "source", [branch], commits_per_branch=2)
    first, tip = history[branch]
    return mirror, first, tip


def _phase_one_context(tmp_path, spec, trigger, *, events=None):
    return base.ScenarioCommandContext(
        operator_workspace_dir=str(tmp_path / "workspace"),
        org={},
        load_spec=lambda _name: spec,
        open_db=lambda: None,
        project_root=str(tmp_path),
        repos={"source": "source-repo"},
        integration_context=IntegrationContext(trigger=trigger),
        services=scenario_services.build(),
        event=(lambda operation, message, level="INFO": events.append((operation, message, level)))
        if events is not None
        else None,
    )


@pytest.mark.integration
def test_a_trigger_row_the_contract_refuses_is_recorded_rather_than_read_as_no_trigger(tmp_path):
    """A refused trigger row and an absent one leave Phase 1 with the same ref — and are not the same.

    Read as "no trigger", every source takes its mirror's default branch, the run reports success,
    and its findings are attributed to a ref nobody asked for. The degradation is the only thing
    telling an operator which of the two happened.
    """
    from dastlib.scenarios.source_driven import scenario as source_scenario

    mirror, first, tip = _mirror_with_a_default_branch(tmp_path)
    # Off the tip before the Act, so the assertion below is about what Phase 1 did rather than
    # about where `git clone` already left the mirror.
    _git("checkout", "-q", "--detach", first, cwd=mirror)
    spec = _source_spec({"repo": "source", "path": "service", "role": "app"},
                        source_pin=({"method": "branch-tip", "repo": "source", "branch": "develop"},))
    events = []

    source_scenario.prepare_restored(
        spec,
        # `type` is not one the contract admits, so `DastTrigger.from_wire` refuses the row.
        context=_phase_one_context(
            tmp_path, spec, {"type": "NOT_A_TRIGGER_TYPE", "repository_key": "source", "ref": "main"},
            events=events,
        ),
        launch=base.LaunchPreparation(hosts=("qa.example",)),
    )

    assert any(
        operation == "stage-degraded" and "trigger refused" in message
        for operation, message, _level in events
    ), events
    assert _git("rev-parse", "HEAD", cwd=mirror) == tip


def test_phase_one_builds_the_commit_a_hash_trigger_named_not_a_branch_head(tmp_path, monkeypatch):
    """A run triggered by a commit must leave the tree on that commit.

    A target that resolves no source pin has nothing to correct the tree after synchronisation: if
    Phase 1 moves the mirror to a branch head instead, the build, the change analysis and every
    white-box verdict describe code the trigger never asked about.
    """
    from dastlib import source_pin
    from dastlib.scenarios.source_driven import scenario as source_scenario

    mirror, first, tip = _mirror_with_a_default_branch(tmp_path)
    spec = _source_spec({"repo": "source", "path": "service", "role": "app"})
    monkeypatch.setattr(
        source_pin, "resolve_source_pin",
        lambda *_args, **_kwargs: _pinned(first))

    source_scenario.prepare_restored(
        spec,
        context=_phase_one_context(
            tmp_path, spec, {"type": "GIT_HASH", "repository_key": "source", "ref": first}),
        launch=base.LaunchPreparation(hosts=("qa.example",)),
    )

    assert _git("rev-parse", "HEAD", cwd=mirror) == first
    assert first != tip


def test_phase_one_falls_back_to_the_mirrors_own_default_branch(tmp_path, monkeypatch):
    """With no trigger the repository's own `origin/HEAD` decides, and it is read from the mirror.

    A branch declared in the target spec used to decide this, which outranked the ref that caused the
    run and stated one repository fact once per source row.
    """
    from dastlib import source_pin
    from dastlib.scenarios.source_driven import scenario as source_scenario

    mirror, first, tip = _mirror_with_a_default_branch(tmp_path)
    _git("checkout", "-q", "--detach", first, cwd=mirror)
    # Only `git clone` writes this ref, so Phase 1 has to repair it before it can read the branch.
    _git("symbolic-ref", "-d", "refs/remotes/origin/HEAD", cwd=mirror)
    spec = _source_spec({"repo": "source", "path": "service", "role": "app"})
    monkeypatch.setattr(
        source_pin, "resolve_source_pin",
        lambda *_args, **_kwargs: _pinned(tip))

    source_scenario.prepare_restored(
        spec,
        context=_phase_one_context(tmp_path, spec, None),
        launch=base.LaunchPreparation(hosts=("qa.example",)),
    )

    assert _git("rev-parse", "HEAD", cwd=mirror) == tip


def test_source_pin_failure_requests_only_the_namespaced_pin_gate(tmp_path, monkeypatch):
    from dastlib import source_pin
    from dastlib.run import snapshot_runtime
    from dastlib.scenarios.source_driven import scenario as source_scenario

    run_id = "source-pin-failure"
    runs_dir = tmp_path / "runs"
    (runs_dir / run_id).mkdir(parents=True)
    # With no trigger the ref comes from the mirror's own `origin/HEAD`, so synchronisation resolves and
    # the pin is the only step left to fail.
    _mirror_with_a_default_branch(tmp_path)
    spec = _source_spec({"repo": "source", "path": "service", "role": "app"})
    context = base.ScenarioCommandContext(
        operator_workspace_dir=str(tmp_path / "workspace"),
        org={},
        load_spec=lambda _name: spec,
        open_db=lambda: None,
        project_root=str(tmp_path),
        repos={"source": "source-repo"},
        runs_dir=str(runs_dir),
        run_id=run_id,
        services=scenario_services.build(),
    )
    monkeypatch.setattr(
        snapshot_runtime, "assert_synced", lambda repo, ref, **_kwargs: _synced(repo, ref))
    monkeypatch.setattr(
        source_pin,
        "resolve_source_pin",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(source_pin.SourcePinError("pin failed")),
    )

    with pytest.raises(Exception) as refusal:
        source_scenario.prepare_restored(spec, context=context, launch=base.LaunchPreparation(hosts=("qa.example",)))

    assert getattr(refusal.value, "gate_name", "") == "source-driven:source-pin"


def test_real_passive_recon_handler_reads_the_frozen_launch_and_runs_one_collector(tmp_path, monkeypatch):
    from dastlib import kernel, run_folder
    from dastlib.recon import collector

    run_id = "run-collector"
    runs_dir = tmp_path / "runs"
    kernel.jdump(
        run_folder.workflow_launch_file(str(runs_dir), run_id),
        {
            "run_id": run_id,
            "hosts": ["qa.example"],
        },
    )
    context = base.ScenarioCommandContext(
        operator_workspace_dir=str(tmp_path / "workspace"),
        org={},
        load_spec=lambda _name: None,
        open_db=lambda: None,
        project_root=str(tmp_path),
        database_path=str(tmp_path / "history.db"),
        runs_dir=str(runs_dir),
        services=scenario_services.build(),
    )

    for scenario_type in ("source-driven", "blackbox"):
        seen = []
        monkeypatch.setattr(
            collector,
            "collect",
            lambda _seen=seen, **kwargs: _seen.append(kwargs) or {},
        )
        handler = registry.resolve(scenario_type).handlers()["collect-recon"]
        assert handler(SimpleNamespace(name="target"), context=context, run_id=run_id) == 0
        assert len(seen) == 1, scenario_type
        assert seen[0]["scenario_type"] == scenario_type
        assert seen[0]["hosts"] == ["qa.example"]


class _LayoutStub:
    """The one location a scenario's read boundary is allowed to name."""

    target_sources_dir = "/project/source-target"
    source_read_boundary = (target_sources_dir,)


class _SpecStub:
    """What a scenario's members ask a spec for. A real `TargetSpec` would work; this states the surface."""

    name = "a-target"
    #: A fixed-host scenario refuses a related asset the target excludes, outranked by its own addresses.
    exclude = ()

    def network_check_skills(self):
        return ["network-services"]

    def declared_addresses(self):
        """The fixed-host scenarios place findings and commands on the spec's assets, by id."""
        return (("app", "https://a.example"),)

    def asset_of(self, target):
        return "app" if "a.example" in str(target) else ""


def test_only_source_driven_sessions_can_read_the_target_source_tree():
    layout = _LayoutStub()

    assert registry.resolve("source-driven").read_boundary(layout) == ()
    assert registry.resolve("blackbox").read_boundary(layout) == (layout.target_sources_dir,)
    assert registry.resolve("network").read_boundary(layout) == (layout.target_sources_dir,)


def test_an_explicit_scope_given_as_a_file_path_is_passed_through_rather_than_re_written():
    """The contract defines two forms for an explicit scope, and they resolve differently.

    A ready file goes to the flag unchanged and the caller writes nothing. Which form arrived is the caller's
    answer rather than something inferred from the string — the fixture here is deliberately a bare relative
    filename with no separator and no `.txt` suffix, the input any sniffing heuristic would classify as a hostname
    and then hand to a measurement that covers no real asset.
    """
    scenario = registry.resolve("network")

    supplied = scenario.resolve_targets(
        _SpecStub(), recon_dir="/w/recon", invocation_scope="ready-assets.list", scope_is_a_file=True
    )

    assert supplied.hosts == ()
    assert supplied.hosts_file == "ready-assets.list"


def test_the_route53_gate_stays_operator_input_with_its_own_policy_key():
    """A certificate-backed profile needs no login, and the temptation is to make the gate
    engine-enforced. It cannot be: `ScenarioGate` refuses a `policy_key` on an engine-enforced gate, and
    that key is what resolves an absent AWS session — absent for any reason, not only a declined login.

    The key is its own rather than `aws_session`, which answers for a run whose STAND resolves through
    AWS. Sharing one key means relaxing this gate — where no session costs one asset source — also
    relaxes the one where no session leaves nothing to test at all.
    """
    gate = next(gate for gate in registry.resolve("network").gates() if gate.name == "route53-asset-source-login")

    assert gate.tag is base.GateTag.OPERATOR_INPUT
    assert (gate.policy_key, gate.policy_field) == ("aws_asset_source", "on_unavailable")
    assert gate.degrades_to == "skip-source"
    stand_gate = next(gate for gate in registry.resolve("blackbox").gates() if gate.name == "aws-sso-login")
    assert stand_gate.policy_key != "aws_asset_source"


def test_the_network_scenario_names_the_pooled_assets_a_command_visited(tmp_path):
    """A command is annotated with the pooled assets it named, and with nothing that merely resembles one.

    Derived once for a run's whole trail, so no later reader searches the text again. Each negative here is a way
    a host name sits inside text that is not the asset, and each is one a per-verdict text search got wrong at
    least once: a subdomain extending it on the left, a longer name extending it on the right, a neighbouring
    address, and a name that is not in the pool at all.
    """
    from pathlib import Path

    from dastlib.registry import targets as targets_mod
    from dastlib.scenarios.network import assets as assets_mod

    pool = Path(assets_mod.pool_file(str(tmp_path)))
    pool.parent.mkdir(parents=True, exist_ok=True)
    pool.write_text(json.dumps({"all": ["example.invalid", "sub.example.invalid", "10.0.0.1"]}), encoding="utf-8")
    spec = targets_mod.TargetSpec.from_mapping(
        {"name": "net", "scenario_type": "network", "network_checks": [{"skill": "network-services"}]}
    )
    scenario = registry.resolve("network")

    def named(command_text):
        return scenario.command_assets(spec, workspace_dir=str(tmp_path), command_texts=[command_text])[0]

    assert named("curl -ks https://example.invalid/health") == ("example.invalid",)
    assert named('curl -H "Host: EXAMPLE.Invalid" https://10.0.0.1/') == ("example.invalid", "10.0.0.1")
    assert named("dig +short example.invalid.") == ("example.invalid",)
    # The left delimiter settles this one on its own: `example.invalid` inside `sub.example.invalid` is preceded
    # by a dot. What the ordering settles is the CIDR pair, in its own test below.
    assert named("curl -ks https://sub.example.invalid/") == ("sub.example.invalid",)
    assert named("curl -ks https://example.invalid:8443/") == ("example.invalid",)
    assert named("curl -ks https://example.invalid.cdn.net/") == ()
    assert named("curl -ks https://example.invalidate.test/") == ()
    assert named("nmap -Pn 10.0.0.15") == ()
    assert named("curl -ks https://unpooled.example.invalid/") == ()


def test_a_pooled_network_wins_over_the_address_that_prefixes_it(tmp_path):
    """A pool holding both an address and a network starting at it credits the network, every time.

    `/` sits outside the right-hand delimiter class — deliberately, so `host/path` matches — so both pooled names
    match at one position and the delimiters do not settle which. Without an order the answer came from set
    iteration, which varies with the process hash seed: two audits of one run would credit different assets.
    """
    from pathlib import Path

    from dastlib.registry import targets as targets_mod
    from dastlib.scenarios.network import assets as assets_mod

    pool = Path(assets_mod.pool_file(str(tmp_path)))
    pool.parent.mkdir(parents=True, exist_ok=True)
    networks = [f"203.0.{octet}.0/24" for octet in range(8)]
    pool.write_text(
        json.dumps({"all": [network.removesuffix("/24") for network in networks] + networks}), encoding="utf-8"
    )
    spec = targets_mod.TargetSpec.from_mapping({"name": "net", "scenario_type": "network"})

    # Several pairs, not one: with the ordering removed each pair resolves by set iteration, so a single pair
    # would pass on the seeds that happen to place the network first — this asserts every one of eight.
    assert registry.resolve("network").command_assets(
        spec, workspace_dir=str(tmp_path), command_texts=[f"nmap -sn {network}" for network in networks]
    ) == tuple((network,) for network in networks)


def test_a_scenario_with_no_pool_yet_names_nothing_rather_than_failing(tmp_path):
    """A run that never reached discovery has no pool, and its audit still has to derive an answer."""
    from dastlib.registry import targets as targets_mod

    spec = targets_mod.TargetSpec.from_mapping({"name": "net", "scenario_type": "network"})

    assert registry.resolve("network").command_assets(
        spec, workspace_dir=str(tmp_path), command_texts=["dig +short example.invalid"]
    ) == ((),)


def test_a_host_the_target_excludes_is_left_out_before_the_slice_is_ranked():
    """A never-tested host is never covered, so ranked it would head every slice and take a slot the run then
    cannot spend: an excluded host is left out before ranking, and the slice is filled with the rest."""
    import datetime

    from dastlib.scenarios.network import selection

    pool = selection.ReconciledPool(
        endpoints=tuple(selection.SelectionCandidate(name=name, ips=["203.0.113.9"])
                        for name in ("cdn.partner.example", "app.example", "api.example")),
        coverage={},
        delta=selection.PoolDelta((), (), ()),
    )

    scope = selection.rank_scope(
        pool, {}, {"cdn.partner.example": "*.partner.example"}, run_date=datetime.date(2026, 12, 22), limit=2,
        recheck_after_days=90, deep_recheck_after_days=180, per_role_cap=5,
    )

    assert sorted(entry["name"] for entry in scope.selected) == ["api.example", "app.example"]
    assert scope.excluded == ({"name": "cdn.partner.example", "excluded_by": "*.partner.example"},)


def test_a_discovered_host_the_target_excludes_is_outside_the_engagement(tmp_path, monkeypatch):
    """The discovered pool is the engagement, less what the target excludes: an excluded host there is in no
    job's `in_scope`, where a listing would outrank the exclusion."""
    from dastlib import kernel
    from dastlib.registry import targets as targets_mod
    from dastlib.scenarios.network import assets as network_assets, scenario as network_scenario

    workspace = tmp_path / "workspace"
    context = SimpleNamespace(operator_workspace_dir=str(workspace), emit=lambda *_a, **_k: None)
    spec = targets_mod.TargetSpec.from_mapping(
        {"name": "perimeter", "scenario_type": "network", "exclude": ["*.partner.example"]})

    def discover(*_args, **_kwargs):
        kernel.jdump(network_assets.pool_file(str(workspace)), {"all": ["app.example", "cdn.partner.example"]})

    def select(*_args, **_kwargs):
        kernel.jdump(network_scenario.assets_mod.recon_dir(str(workspace)) + "/assets-scoped.json",
                     {"all": ["app.example"]})

    monkeypatch.setattr(network_scenario.commands_mod, "cmd_perimeter_discover", discover)
    monkeypatch.setattr(network_scenario.commands_mod, "cmd_perimeter_external_view", lambda *_a, **_k: None)
    monkeypatch.setattr(network_scenario.commands_mod, "cmd_perimeter_select", select)

    prepared = network_scenario.prepare_launch(
        spec, context=context, prepared=RunPreparation(), invocation=LaunchInvocation())

    assert prepared.engagement_assets == ("app.example",)


def test_a_host_named_for_a_perimeter_run_that_the_target_excludes_is_refused(tmp_path, monkeypatch):
    """Naming a host arms it, and an armed host outranks the exclusions: the perimeter refuses the name, as
    every scenario does, before anything is measured."""
    from dastlib.registry import targets as targets_mod
    from dastlib.scenarios.network import scenario as network_scenario

    measured = []
    monkeypatch.setattr(network_scenario.commands_mod, "cmd_perimeter_external_view",
                        lambda *_args, **_kw: measured.append(True))
    context = SimpleNamespace(operator_workspace_dir=str(tmp_path / "workspace"), emit=lambda *_a, **_k: None)
    spec = targets_mod.TargetSpec.from_mapping(
        {"name": "perimeter", "scenario_type": "network", "exclude": ["*.partner.example"]})

    with pytest.raises(targets_mod.ExcludedHostNamed, match="cdn.partner.example"):
        network_scenario.prepare_launch(spec, context=context, prepared=RunPreparation(),
                                        invocation=LaunchInvocation(scope="app.example,cdn.partner.example"))
    assert measured == []

    prepared = network_scenario.prepare_launch(spec, context=context, prepared=RunPreparation(),
                                               invocation=LaunchInvocation(scope="app.example"))
    assert prepared.hosts == prepared.engagement_assets == ("app.example",)
