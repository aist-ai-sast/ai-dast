import argparse
import functools
import importlib.util
import json
import os
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from dastlib import layout as layout_mod, oob as oob_mod
from dastlib.run import (
    driver_authority as driver_authority_mod,
    skill_updates as skill_updates_mod,
    teardown as teardown_mod,
)
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow.store import WorkflowStore

REPO_ROOT = Path(__file__).resolve().parents[1]

#: The organisation every workspace this file builds runs as. Its own header states why it is not the
#: committed `dast/config/org.yaml`.
TEST_ORG_CONFIG = Path(__file__).resolve().parent / "fixtures" / "org.yaml"

#: Everything a test project may reach from the checkout, by the product's own use of
#: `project_root`: agent contracts, the triage deployment tree and the schema SQL. A test needing
#: anything else — a git repository, a source clone — builds its own inside its project.
PROJECT_ROOT_ENTRIES = ("deployment", "sql")

#: The same, under `dast/`: the engine, the operator config it reads, the CLI entry point, the report
#: templates and the setup runbooks an agent packet references. `targets`, `runtime` and the clone
#: tree are the project's own and are built empty, and `operator-workspace` is the operator's live
#: tree, which no test may reach.
DAST_ENTRIES = ("dast/bin", "dast/config", "dast/engine", "dast/report-templates", "dast/runbooks")
DAST_ENGINE_SCRIPT = REPO_ROOT / "dast" / "engine" / "dast_engine.py"
GATEWAY_SCRIPT = REPO_ROOT / "dast" / "engine" / "integration_gateway.py"
BOARD_SCRIPT = REPO_ROOT / "dast" / "engine" / "triage_server.py"
EXAMPLE_TARGETS = REPO_ROOT / "tests" / "fixtures" / "targets"
TEST_SKILL_PROJECT = REPO_ROOT / "tests" / "fixtures" / "skills"
TEST_CHECKS = TEST_SKILL_PROJECT / ".claude" / "commands" / "checks"


def _project_tree(root: Path) -> Path:
    """Give engine tests real project assets and their own public check inputs."""
    project = root / "project"
    targets = project / "dast" / "targets"
    if targets.is_dir():
        return project
    targets.mkdir(parents=True)
    for reachable in PROJECT_ROOT_ENTRIES + DAST_ENTRIES:
        entry = REPO_ROOT / reachable
        if entry.exists():
            (project / reachable).parent.mkdir(parents=True, exist_ok=True)
            (project / reachable).symlink_to(entry)
    commands = project / ".claude" / "commands"
    commands.mkdir(parents=True)
    for directory in (REPO_ROOT / ".claude", REPO_ROOT / ".claude" / "commands"):
        for entry in directory.iterdir():
            if entry.name in {"commands", "checks"}:
                continue
            destination = project / entry.relative_to(REPO_ROOT)
            if entry.is_symlink():
                destination.symlink_to(os.readlink(entry))
            elif entry.is_dir():
                shutil.copytree(entry, destination, symlinks=True)
            else:
                shutil.copy2(entry, destination)
    shutil.copytree(TEST_CHECKS, commands / "checks")
    (project / layout_mod.TARGET_SOURCES_DIRNAME).mkdir()
    return project


def network_estate_spec(name: str = "probe-estate", **overrides) -> dict:
    """A synthetic network-perimeter target: one external read-only tier whose assets a run discovers.

    The shape nine modules were each restating. A case states only the facts it is about, as
    `overrides`, and a key a network `TargetSpec` gains is added here once rather than nine times.
    """
    return {
        "name": name,
        "description": "Synthetic network estate whose assets are discovered per run.",
        "component_type": "network-perimeter",
        "product_family": "probe",
        "scenario_type": "network",
        "environments": {"default_tier": "external", "external": {"rules": "read-only"}},
        "schema_urls": {},
        "required_checks": [],
        "network_checks": [{"id": "NET-TLS", "skill": "crypto-tls"}],
        **overrides,
    }


def load_script(path: Path, name: str):
    """Execute a hyphenated script by path and return the module object.

    A script under `scripts/` cannot be imported by name. It is registered in `sys.modules` before
    execution because a module that defines a dataclass resolves its own module out of there while
    the class body is built.
    """
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(autouse=True)
def no_callback_client(monkeypatch):
    """No test reaches the real `interactsh-client`, and one that tries says so instead of hanging.

    The callback channel is registered while a check job's packet is built, so any test that builds one
    would otherwise spawn the client and register against a public server — slowly, and differently
    depending on whether the binary happens to be installed on the machine running the suite. That is the
    attended/unattended divergence the engine works to remove, reappearing inside the test suite.

    `oob.bind` turns `OSError` into a channel of status `unavailable`, so the default every test sees is a
    deterministic absent channel. A test that needs a bound one writes its `channel.json` (registration is
    idempotent and returns it without spawning anything), and a test of the client handling passes its own
    `popen`, which never reaches this.
    """
    def refuse(*_args, **_kwargs):
        raise OSError("a unit test may not spawn interactsh-client; write a channel.json or pass popen=")

    # This module's own reference, not the `subprocess` module: setting the attribute on the module object
    # would replace `Popen` for every other caller in the process, including the suite's own command runner.
    monkeypatch.setattr(oob_mod, "subprocess", SimpleNamespace(
        Popen=refuse, TimeoutExpired=subprocess.TimeoutExpired, STDOUT=subprocess.STDOUT))


@dataclass
class CommandResult:
    args: list[str]
    returncode: int
    stdout: str
    stderr: str


@dataclass
class DastWorkspace:
    root: Path
    history_dir: Path
    reports_dir: Path
    db_path: Path
    env: dict[str, str]

    def run(self, *args: str, check: bool = True) -> CommandResult:
        command = [sys.executable, str(DAST_ENGINE_SCRIPT), *args]
        lease = None
        pass_fds = ()
        if args and args[0] in {
            "workflow-next",
            "workflow-finalize",
            "workflow-terminal-issue",
            "workflow-repair-commit",
            "workflow-repair-diagnose",
        } and len(args) > 1:
            lease = driver_authority_mod.acquire(self.env["DAST_PROJ"], args[1])
            assert lease is not None
            command.extend(["--authority-fd", str(lease.fileno())])
            pass_fds = (lease.fileno(),)
        try:
            proc = subprocess.run(
                command,
                cwd=REPO_ROOT,
                env=self.env,
                capture_output=True,
                text=True,
                pass_fds=pass_fds,
            )
        finally:
            if lease is not None:
                lease.close()
        result = CommandResult(list(args), proc.returncode, proc.stdout, proc.stderr)
        if check and proc.returncode != 0:
            joined = " ".join(args)
            raise AssertionError(
                f"dast_engine command failed: {joined}\n"
                f"exit={proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
            )
        return result

    def own_project(self) -> Path:
        """Point `DAST_PROJ` at a project tree of this workspace's own, and answer its target directory.

        Product assets link to the engine; check inputs are public test fixtures and targets are
        created by each case. Enterprise methodology is never needed to construct this workspace.
        Idempotent: the second caller gets the tree the first built.
        """
        project = _project_tree(self.root)
        self.env["DAST_PROJ"] = str(project)
        return project / "dast" / "targets"

    def add_target(self, name: str, spec: str | dict) -> Path:
        """Make `name` a target the engine loads, from the spec the test states as text or as a mapping.

        The engine reads target specs from `<DAST_PROJ>/dast/targets/`, which `own_project` points at this
        workspace's own tree, so a test's spec is loaded by the product's own loader, in process and in a
        spawned command alike, and no committed target spec is visible beside it.

        Both spellings, because `network_estate_spec` answers a mapping while a case whose spec carries an
        explanatory comment has to state its own text to keep it.
        """
        spec_yaml = spec if isinstance(spec, str) else yaml.safe_dump(spec, sort_keys=False)
        spec_dir = self.own_project() / name
        # Idempotent, because a fixture that registers a target per case would otherwise fail the second
        # one. Refusing instead, every caller grew the same guard — five of them, each re-spelling this
        # method's own `project/dast/targets/<name>` layout, which is exactly what a caller should not
        # need to know.
        spec_dir.mkdir(exist_ok=True)
        (spec_dir / "target.yaml").write_text(spec_yaml, encoding="utf-8")
        return spec_dir

    def arm(self, run_id: str, target: str, *, run_type: str = "deep", tier: str = "prod",
            env_rules: str = "read-only") -> Path:
        """Arm `run_id` against `target` the way an operator does — `snapshot`, then `plan-build` — offline.

        Returns the run directory, holding what those two commands write and nothing else.
        """
        self.run(
            "snapshot", "--run-id", run_id, "--type", run_type, "--stand", tier, "--target", target,
            "--tier", tier, "--env-rules", env_rules, "--hosts", "",
        )
        self.run("plan-build", run_id)
        return self.history_dir / "runs" / run_id

    def read_json(self, path: Path):
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)

    def db_rows(self, query: str, params: tuple = ()):
        with sqlite3.connect(self.db_path) as conn:
            return conn.execute(query, params).fetchall()

    def load_runtime(self):
        """The engine's composition root, resolved against THIS workspace.

        What a test reaches for when it needs the engine's resolved locations, its store handle, its
        clock or its spec loaders — the same record every command handler receives, built from this
        fixture's env rather than from the process's.

        No module is re-executed and nothing is left on `sys.path`: `resolve_runtime` takes the
        environment as an argument, so a second call with a second workspace answers for that workspace.
        That is the property `load_module` could not have while the engine resolved its settings at
        import, and it is why a test wanting a location asks here rather than loading the entry point.
        """
        old_sys_path = list(sys.path)
        try:
            for entry in reversed(self.env.get("PYTHONPATH", "").split(os.pathsep)):
                if entry and entry not in sys.path:
                    sys.path.insert(0, entry)
            from dastlib.cli import composition

            return composition.resolve_runtime(self.env)
        finally:
            sys.path[:] = old_sys_path

    def load_command(self, name: str, runtime=None):
        """The handler `dast <name>` dispatches to, bound to a runtime.

        Returns a callable taking the parsed namespace, so a test drives a command exactly as the CLI
        does — through the registry row that declares it, rather than through a second wiring of that
        command's arguments which could pass what the CLI does not.

        `runtime` defaults to this workspace's own. A case that substitutes a loader, the clock or the
        run cap passes the replaced record, so what the command reaches is what the case set up.
        """
        old_sys_path = list(sys.path)
        try:
            for entry in reversed(self.env.get("PYTHONPATH", "").split(os.pathsep)):
                if entry and entry not in sys.path:
                    sys.path.insert(0, entry)
            from dastlib.cli import registry

            handler = registry.handler_for(registry.subcommands(), name)
        finally:
            sys.path[:] = old_sys_path
        return functools.partial(handler, runtime=self.load_runtime() if runtime is None else runtime)

    def load_module(self):
        name = f"test_dast_engine_{uuid.uuid4().hex}"
        old_env = os.environ.copy()
        old_sys_path = list(sys.path)
        os.environ.update(self.env)
        try:
            for entry in reversed(self.env.get("PYTHONPATH", "").split(os.pathsep)):
                if entry and entry not in sys.path:
                    sys.path.insert(0, entry)
            spec = importlib.util.spec_from_file_location(name, DAST_ENGINE_SCRIPT)
            module = importlib.util.module_from_spec(spec)
            assert spec.loader is not None
            sys.modules[name] = module
            spec.loader.exec_module(module)
            return module
        finally:
            sys.path[:] = old_sys_path
            os.environ.clear()
            os.environ.update(old_env)

    def load_gateway_module(self):
        """Load integration_gateway.py fresh, bound to this workspace.

        The module resolves its own runtime at import — `RUNTIME = resolve_runtime()` — so it has to be
        executed under this workspace's environment rather than imported once per session. It reaches no
        entry-point module by name, so nothing is pre-loaded for it.

        Bound to a project of this workspace's own, because the module's boot guard validates every target
        spec under `project_root` and refuses to start on one that fails. Pointed at the checkout, every
        case that loads this module is decided by the committed catalogue: a spec edited for an
        organisation reason turns them all red, each reporting on that spec rather than on the gateway.
        """
        self.own_project()
        old_env = os.environ.copy()
        old_sys_path = list(sys.path)
        os.environ.update(self.env)
        try:
            for entry in reversed(self.env.get("PYTHONPATH", "").split(os.pathsep)):
                if entry and entry not in sys.path:
                    sys.path.insert(0, entry)

            gateway_name = f"test_integration_gateway_{uuid.uuid4().hex}"
            gateway_spec = importlib.util.spec_from_file_location(gateway_name, GATEWAY_SCRIPT)
            gateway_module = importlib.util.module_from_spec(gateway_spec)
            assert gateway_spec.loader is not None
            sys.modules[gateway_name] = gateway_module
            gateway_spec.loader.exec_module(gateway_module)
            return gateway_module
        finally:
            sys.path[:] = old_sys_path
            os.environ.clear()
            os.environ.update(old_env)


    def load_board_module(self, secret_file: Path):
        """Load triage_server.py fresh, bound to this workspace, so its routes can be driven in-process.

        Same shape and the same reason as `load_gateway_module`: the board resolves its own runtime at
        import. `SECRET_FILE` is this module's one boot precondition — it refuses to import without a
        non-empty key — so the caller supplies a path.
        """
        secret_file.write_bytes(b"a-test-signing-key")
        old_env = os.environ.copy()
        old_sys_path = list(sys.path)
        os.environ.update(self.env)
        os.environ["SECRET_FILE"] = str(secret_file)
        os.environ["TRIAGE_TLS"] = "0"
        try:
            for entry in reversed(self.env.get("PYTHONPATH", "").split(os.pathsep)):
                if entry and entry not in sys.path:
                    sys.path.insert(0, entry)

            board_name = f"test_triage_server_{uuid.uuid4().hex}"
            board_spec = importlib.util.spec_from_file_location(board_name, BOARD_SCRIPT)
            board_module = importlib.util.module_from_spec(board_spec)
            assert board_spec.loader is not None
            sys.modules[board_name] = board_module
            board_spec.loader.exec_module(board_module)
            return board_module
        finally:
            sys.path[:] = old_sys_path
            os.environ.clear()
            os.environ.update(old_env)


def result_identity(row):
    """The identity a verdict row is addressed by, asked of the model that assigns it."""
    from dastlib.domain.check_result_models import RecordedCheckResults

    return RecordedCheckResults.from_list([dict(row)]).rows[0].identity


def register_plan_rows(
    run_dir, *check_ids, item="", target="", skill="", scope="", status="pending", origin="required",
):
    """Write a run's plan as one floor row per check id, through the product's own plan model.

    One copy for every case that needs a verdict to name registered work: a run that `plan-build` never
    produced still has to carry the shape `registered_check_source` reads.

    The case where the rows differ only by check id; `write_check_plan` takes rows that differ.
    """
    named = {
        key: value
        for key, value in (("item", item), ("target", target), ("skill", skill), ("scope", scope))
        if value
    }
    write_check_plan(
        run_dir, [dict(id=check_id, status=status, origin=origin, **named) for check_id in check_ids]
    )


def write_check_plan(run_dir, rows=(), *, explore=(), regression=(), change_driven=()):
    """Write a run's plan through the product's own writer, in whichever sections the case needs.

    The suite's writer of this file, and it is `plan_persistence.store_plan` — the call a run makes — so
    a fixture plan is the file the product writes rather than one that resembles it. A row's provenance
    is `from` on disk, which `indexing.iter_plan_rows` reads raw, and a hand-written `origin` leaves the
    row with none.

    Every section, not the floor alone: taking floor rows only, a case needing a `regression` or
    `explore` row had no owner to call and kept its own `json.dumps` — so the helper that exists to make
    one spelling of this file left the cases that most needed it writing a second.
    """
    from dastlib.domain import plan_models
    from dastlib.run import plan_persistence

    def built(section):
        return [plan_models.PlanRow(**row) for row in section]

    plan = plan_models.CheckPlan(
        run_id=run_dir.name,
        floor=built(rows),
        explore=built(explore),
        regression=built(regression),
        change_driven=built(change_driven),
    )
    run_dir.mkdir(parents=True, exist_ok=True)
    plan_persistence.store_plan(str(run_dir.parent), run_dir.name, plan)


def check_handout(runs_dir, run_id, job, *, profile="dast-check-runner"):
    """The handout the engine would build for one claimed check, with its result slots reserved.

    Publication is checked against the slots a job's own packet reserved, so a test that settles a
    check hands the same packet rather than a stub.
    """
    from dastlib.domain import agent_execution_models as execution_models
    from dastlib.workflow import result_identity

    return execution_models.AgentExecutionInput(
        identity=execution_models.AgentExecutionIdentity(
            run_id=run_id, job_id=job.job_id, attempt=job.attempt,
            agent_contract=job.agent_contract, agent_profile=profile,
        ),
        assignment=execution_models.AgentAssignment(
            purpose=job.purpose or "check",
            objective=job.objective,
            scope=list(job.scope),
            inputs=list(job.inputs),
            required_outputs=list(job.required_outputs),
            result_slots=result_identity.assigned_result_slots(str(runs_dir), run_id, job),
        ),
        authority=execution_models.AgentAuthority(),
        scenario=execution_models.AgentScenario(type="source-driven", contract="rules"),
        target=execution_models.AgentTarget(target_id="qa-target"),
        prepared_context={},
        result_contract=execution_models.AgentResultContract(
            schema_id=f"dast.agent-result.{job.agent_contract}.v1"
        ),
    ).model_dump_json()


def pytest_configure(config):
    """Arm coverage for every process this suite spawns, when and only when this process is measuring.

    The engine's public surface is a command line, so the tests that reach most of its run-critical code
    spawn `dast_engine.py` rather than importing it. Coverage starts in a spawned process only if
    `COVERAGE_PROCESS_START` names a config in that process's environment — the hook coverage ships looks for
    exactly that — and without it the whole class reports as unexecuted. `A129` holds the measurement: it
    understated the engine by 14 points, and a per-changed-line report buried real gaps among false ones.

    Set in this process's own environment rather than in each subprocess env, so every spawn inherits it
    through `os.environ.copy()` — including the three that build their environment without `pin_engine_env`.
    `COVERAGE_SOURCE_ROOT` is what lets `.coveragerc` name its source roots without an absolute path and
    without depending on a spawn's working directory.

    Conditional on this process measuring, because arming it otherwise makes every subprocess start a
    recorder and write a data file for nothing.
    """
    if "COVERAGE_PROCESS_START" in os.environ:
        os.environ.setdefault("COVERAGE_SOURCE_ROOT", str(REPO_ROOT))
        return
    try:
        import coverage
    except ImportError:
        return
    if coverage.Coverage.current() is not None:
        os.environ["COVERAGE_PROCESS_START"] = str(REPO_ROOT / ".coveragerc")
        os.environ["COVERAGE_SOURCE_ROOT"] = str(REPO_ROOT)


def pin_engine_env(base_env: dict, **names) -> dict:
    """Return a COPY of `base_env` with each engine environment name pinned to the value given.

    Note the object: this builds a new dict, typically for a subprocess env. `unpin_engine_env` is not
    its mirror — that one mutates the live `os.environ` through pytest's `monkeypatch`.

    A test env is built from `os.environ.copy()`, so anything the engine reads and the test does not
    pin is inherited from the box. That is not a hypothetical: an inherited `DAST_PROJ`/`DAST_HIST`/
    `DAST_DB` points the engine at the operator's live runtime tree, where `reindex` issues
    `DELETE FROM` against the projection tables and `set-finding` writes into the live report
    directory. Pinning is what makes the isolation a property of the test rather than of the box.

    `names` are suffixes, not full variable names — `PROJ`, not `DAST_PROJ`. A mistyped one is caught by
    `assert_engine_env_pinned`, which every caller runs over the same suffixes: `pin_engine_env(env,
    HSIT=runtime)` leaves `DAST_HIST` unset, and that assertion reports it as inherited from the box.

    Call as `pin_engine_env(os.environ.copy(), PROJ=tmp_path, HIST=runtime)`.
    """
    env = dict(base_env)
    for suffix, value in names.items():
        env[f"DAST_{suffix}"] = str(value)
    return env


def unpin_engine_env(monkeypatch, *suffixes: str) -> None:
    """Delete each engine environment name from the live `os.environ`, for the rest of the test.

    Note what this touches, because it is not what `pin_engine_env` touches: this mutates the process
    environment through pytest's `monkeypatch`, which is what the in-process `load_module()` tests need,
    and it is undone when the test ends. `pin_engine_env` returns a new dict for a subprocess and mutates
    nothing. Use this one to make a test exercise the engine's own default.
    """
    for suffix in suffixes:
        monkeypatch.delenv(f"DAST_{suffix}", raising=False)


def assert_engine_env_pinned(env: dict, workspace_root: Path, *suffixes: str) -> None:
    """Assert each named location is pinned inside `workspace_root`.

    Called by every test that builds its own engine env. Without it, reverting one call site to an
    unpinned `env.update({...})` leaves the suite green on any box that exports nothing — and destroys
    the operator's data on one that does. That asymmetry is why the check is an assertion at the call
    site rather than a convention.
    """
    for suffix in suffixes:
        value = env.get(f"DAST_{suffix}")
        assert value, f"DAST_{suffix} is not pinned, so it is inherited from the box"
        assert Path(value).is_relative_to(workspace_root), (
            f"DAST_{suffix}={value} resolves outside {workspace_root}"
        )


def workspace_env(base_env: dict, *, root, history_dir, db_path, reports_dir, operator_workspace_dir) -> dict:
    """Every engine location the `isolated_dast` fixture pins.

    `ORG_CONFIG` matters for two reasons. Unpinned, an operator who exports `DAST_ORG_CONFIG` has every
    fixture subprocess read their own organisation file. It is pinned at `tests/fixtures/org.yaml`,
    whose header states what that file does and does not carry. `REQUIRE_DURABLE` is the engine's own
    strict default; a test wanting the soft skip pins or unpins it itself.

    `root` is checked rather than decorative: the four per-test locations must land inside it, so a caller
    that names one workspace and passes locations from another fails here instead of building an env that
    silently escapes.
    """
    env = pin_engine_env(
        base_env,
        HIST=history_dir,
        DB=db_path,
        PROJ=_project_tree(Path(root)),
        INSTANCE_ROOT="",
        REPORTS=reports_dir,
        OPERATOR_WORKSPACE=operator_workspace_dir,
        ORG_CONFIG=TEST_ORG_CONFIG,
        REQUIRE_DURABLE="1",
        # The durable repository is the one location whose contents LEAVE the machine, so it is pinned
        # independently of the organisation: these two hold whether or not `ORG_CONFIG` names a backup
        # address, and a box exporting `DAST_BACKUP_REPO` cannot reach a test either. With
        # `REQUIRE_DURABLE=1` the attempt is mandatory rather than optional. Neither path is created: a
        # repository that does not exist is what makes the attempt fail loudly instead of succeeding
        # somewhere real.
        BACKUP_REPO=root / "durable-repository",
        BACKUP_PASSWORD_FILE=root / "durable-password",
    )
    assert_engine_env_pinned(
        env, Path(root), "HIST", "DB", "REPORTS", "OPERATOR_WORKSPACE", "BACKUP_REPO",
        "BACKUP_PASSWORD_FILE")
    return env


def require_repo_checkout(dast_workspace: "DastWorkspace", repo_name: str) -> Path:
    """Skip history comparisons when the installation has no checkout of the named source."""
    repo_dir = (
        Path(dast_workspace.env["DAST_PROJ"]) / layout_mod.TARGET_SOURCES_DIRNAME / repo_name
    )
    if not (repo_dir / ".git").exists():
        pytest.skip(f"{repo_name} is not checked out under {layout_mod.TARGET_SOURCES_DIRNAME}/")
    return repo_dir


@pytest.fixture
def isolated_dast(tmp_path: Path) -> DastWorkspace:
    history_dir = tmp_path / "dast" / "runtime"
    reports_dir = history_dir / "reports"
    operator_workspace_dir = tmp_path / "dast" / "operator-workspace"
    history_dir.mkdir(parents=True)
    (history_dir / "runs").mkdir()
    reports_dir.mkdir()
    operator_workspace_dir.mkdir(parents=True)
    db_path = history_dir / "history.db"
    pythonpath = os.pathsep.join(
        [
            str(REPO_ROOT / "dast" / "engine"),
            os.environ.get("PYTHONPATH", ""),
        ]
    ).rstrip(os.pathsep)
    env = workspace_env(
        os.environ.copy(),
        root=tmp_path,
        history_dir=history_dir,
        db_path=db_path,
        reports_dir=reports_dir,
        operator_workspace_dir=operator_workspace_dir,
    )
    env["PYTHONPATH"] = pythonpath
    return DastWorkspace(
        root=tmp_path,
        history_dir=history_dir,
        reports_dir=reports_dir,
        db_path=db_path,
        env=env,
    )


def write_sealed_launch(runs_dir, run_id, *, database_path=None, **payload):
    """Write a run's Phase-0 launch record and seal it, which is what makes it authority.

    The suite's one writer of this pair. Every case differs only in which payload field it needs —
    a parameter, not a reason for a second builder; and a sealed record written one way in one place
    and another way in the next is how a case starts passing for a reason its author did not choose.
    """
    from dastlib.workflow import launch_authority

    launch = {"version": 1, "run_id": run_id, "mode": "attended", "phase_0_prepared": True, **payload}
    work = Path(runs_dir) / run_id / "work"
    work.mkdir(parents=True, exist_ok=True)
    (work / "launch.json").write_text(json.dumps(launch), encoding="utf-8")
    seal = {"database_path": database_path} if database_path is not None else {}
    launch_authority.seal(str(runs_dir), run_id, launch, **seal)
    return launch


def registry_runtime(tmp_path):
    """The composition root a CLI row is handed, as `_stage_callables` reads it."""
    return argparse.Namespace(
        layout=argparse.Namespace(
            runs_dir=str(tmp_path / "runs"),
            reports_dir=str(tmp_path / "reports"),
            project_root=str(tmp_path),
            instance_root=str(tmp_path),
            database_path=str(tmp_path / "history.db"),
            target_specs_dir=str(tmp_path / "targets"),
            operator_workspace_dir=str(tmp_path / "workspace"),
        ),
        settings=argparse.Namespace(org={}),
        load_spec=lambda _name: None,
    )


def write_run_state(runs_dir, run_id, **fields):
    """A run's own state file, at the earliest phase a run addressed by its id can be in.

    `2` is what `snapshot` writes, and a fixture opening at the tail would exercise the tail alone.
    """
    payload = {"version": 1, "run_id": run_id, "phase": "2", **fields}
    (Path(runs_dir) / run_id / "run-state.json").write_text(json.dumps(payload), encoding="utf-8")


def prepare_registry_run(runtime, run_id):
    runs_dir = Path(runtime.layout.runs_dir)
    (runs_dir / run_id).mkdir(parents=True, exist_ok=True)
    write_run_state(runs_dir, run_id, phase="2", audit_done=False)


def workflow_store(runs_dir, **fields):
    """A store that may write: a job result is redacted at the write, so a writer needs the redactor.

    The real redactor with empty stores, not a stub — its shape rules still apply, which is what a test
    asserting that a token-shaped value is truncated depends on.
    """
    project_root = str(pathlib.Path(runs_dir).parent)

    def cleanup(run_id, job, _path):
        ok, _outcomes, _left = teardown_mod.verify_cleanup(
            str(runs_dir), run_id, job.env_rules, job_id=job.job_id, attempt=job.attempt
        )
        return ok

    def skill_growth(run_id, _job, path):
        try:
            skill_updates_mod.validate_proposals(
                runs_dir=str(runs_dir),
                project_root=project_root,
                run_id=run_id,
                payload=json.loads(pathlib.Path(path).read_text(encoding="utf-8")),
            )
        except (OSError, ValueError):
            return False
        return True

    return WorkflowStore(
        str(runs_dir),
        project_root=project_root,
        redactor=ProjectRedactor((), ()),
        required_output_validators={
            "artifacts/cleanup.json": cleanup,
            "artifacts/skill-growth.json": skill_growth,
        },
        **fields,
    )

def write_plan(runs_dir, run_id, sections):
    """Write this run's plan through the suite's one writer, which is the product's own.

    Spelled here with `json.dumps`, every plan in this file carried `origin` where the artifact's key is
    `from` — the alias `plan_models.PlanRow` declares and `store_plan` dumps by — so `iter_plan_rows`,
    which reads that key raw, saw no provenance on any of them. A fixture plan has to be the file a run
    writes, not one that resembles it.
    """
    origins = {
        "floor": "required",
        "explore": "exploration",
        "regression": "regression",
        "change_driven": "change-analysis",
    }
    built = {
        section: [{**row, "origin": row.get("origin") or origins[section]} for row in rows]
        for section, rows in sections.items()
        if section in origins and isinstance(rows, list)
    }
    write_check_plan(
        runs_dir / run_id,
        built.get("floor", ()),
        explore=built.get("explore", ()),
        regression=built.get("regression", ()),
        change_driven=built.get("change_driven", ()),
    )

def write_armed_spec(runs_dir, run_id, spec):
    (runs_dir / run_id / "snapshot").mkdir(parents=True, exist_ok=True)
    (runs_dir / run_id / "snapshot" / "target-spec.armed.json").write_text(json.dumps(spec), encoding="utf-8")
