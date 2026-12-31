"""What the preparation executor asks of the container daemon, seen from the daemon's side of the command line."""

import json
from types import SimpleNamespace

import pytest
from dastlib.domain.operation_models import OperationState
from dastlib.preparation.buildkit import BuildKit
from dastlib.preparation.container import CGROUP_PARENT_VARIABLE, ContainerExecutor
from dastlib.preparation.executor import PreparationExecutor
from dastlib.preparation.models import (
    ExecutionProfile,
    ImageBuild,
    PreparationIntent,
    PreparationReceipt,
    PreparationRequest,
    PreparationSettings,
)
from dastlib.secret_scrub import ProjectRedactor

PROFILE = ExecutionProfile(description="Build", image="image", builder="default")
REQUEST = PreparationRequest(
    key="build", purpose="build", description="Build", profile="build", argv=("true",),
    files={"Dockerfile": "FROM scratch"}, build=ImageBuild(dockerfile="Dockerfile", context="/recipe"),
)
RECEIPT = PreparationReceipt(key="build", digest="intent", purpose="build", description="Build", profile="build",
                             image_id="image", container="owned", state=OperationState.RUNNING, started_at=1)


@pytest.fixture
def daemon(tmp_path):
    """A container client that records each command line and answers an inspection with `state`."""
    log, state = tmp_path / "calls.jsonl", tmp_path / "state.json"
    client = tmp_path / "client"
    client.write_text(
        "#!/usr/bin/env python3\nimport json, sys\n"
        f"open({str(log)!r}, 'a').write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "if sys.argv[1:3] == ['container', 'ls']: print('owned')\n"
        f"if sys.argv[1:3] == ['container', 'inspect']: print(open({str(state)!r}).read())\n")
    client.chmod(0o755)
    return SimpleNamespace(
        containers=ContainerExecutor(PreparationSettings(executable=str(client))), state=state,
        calls=lambda: [json.loads(line) for line in log.read_text().splitlines()],
    )


def _parent(call):
    return call[call.index("--cgroup-parent") + 1] if "--cgroup-parent" in call else None


@pytest.mark.parametrize("parent", ["dast.slice", "/dast.slice", None])
def test_a_container_and_a_build_join_the_control_group_the_deployment_names(daemon, tmp_path, monkeypatch, parent):
    if parent is None:
        monkeypatch.delenv(CGROUP_PARENT_VARIABLE, raising=False)
    else:
        monkeypatch.setenv(CGROUP_PARENT_VARIABLE, parent)
    (tmp_path / "recipe").mkdir()
    daemon.containers.create(RECEIPT, REQUEST, PROFILE, directory=tmp_path, inputs=[])
    BuildKit(daemon.containers, lambda text: text, directory=tmp_path, inputs=[]).prepare(
        RECEIPT.model_copy(update={"image_id": "", "state": OperationState.QUEUED}),
        PreparationIntent(namespace="n", request=REQUEST, profile=PROFILE, inputs={}),
        guard=lambda: None, save=lambda _receipt: None,
    )

    created = next(call for call in daemon.calls() if call[0] == "create")
    built = next(call for call in daemon.calls() if call[:2] == ["buildx", "build"])
    assert (_parent(created), _parent(built)) == (parent, parent)


@pytest.mark.parametrize("killed", [True, False])
def test_a_recipe_whose_tool_was_killed_for_memory_says_so_beside_its_clean_exit(daemon, killed):
    daemon.state.write_text(json.dumps([{
        "Id": "owned", "Config": {"Labels": {"dast.preparation": "intent"}},
        "State": {"Status": "exited", "Running": False, "ExitCode": 0, "StartedAt": "", "OOMKilled": killed},
    }]))

    settled = daemon.containers.wait(
        RECEIPT, PreparationIntent(namespace="n", request=REQUEST, profile=PROFILE, inputs={}),
        guard=lambda: None, save=lambda _receipt: None)

    assert (settled.state, settled.exit_code, settled.memory_killed) == (OperationState.COMPLETED, 0, killed)
    assert ("lack of memory" in settled.detail) is killed


def test_a_restarted_runner_still_knows_a_recipe_was_killed_for_memory(tmp_path):
    """The receipt itself stays readable for an engine rolled back to before the fact, which refuses new fields."""
    ended = {"state": OperationState.COMPLETED, "exit_code": 0, "memory_killed": True}
    settings = PreparationSettings(profiles={"build": PROFILE})

    def create(*_args, directory, **_options):
        """A build that leaves its cache without write permission."""
        cache = directory / "work" / "module-cache"
        cache.mkdir()
        (cache / "module.go").write_text("package module")
        cache.chmod(0o500)

    containers = SimpleNamespace(
        image_id=lambda _profile: "image", inspect=lambda _name: None, create=create,
        wait=lambda receipt, *_args, **_options: receipt.model_copy(update=ended),
        logs=lambda _name, destination, _redact: destination.write_text(""),
        retire=lambda _receipt: None, stop=lambda _receipt: None,
    )
    request = REQUEST.model_copy(update={"build": None})

    def run():
        executor = PreparationExecutor(tmp_path, settings, creds_path=None, redactor=ProjectRedactor((), ()),
                                       containers=containers)
        return executor.execute("job", request, inputs=[], credentials={}, guard=lambda: None)

    assert run().memory_killed
    assert not list(tmp_path.rglob("module-cache"))
    containers.wait = None  # the second runner finds the operation settled and does not run it again
    assert run().memory_killed
    stored = json.loads(next(tmp_path.rglob("receipt.json")).read_text(encoding="utf-8"))
    assert "memory_killed" not in stored


def test_a_build_the_host_stopped_waiting_for_has_an_unknown_outcome(daemon, tmp_path):
    """The builder may finish it, so it is neither a failed recipe nor a reason to lose the task."""
    (tmp_path / "recipe").mkdir()
    client = tmp_path / "client"
    client.write_text(client.read_text() + "import time\nif sys.argv[1:3] == ['buildx', 'build']: time.sleep(60)\n")

    settled = BuildKit(daemon.containers, lambda text: text, directory=tmp_path, inputs=[]).prepare(
        RECEIPT.model_copy(update={"image_id": "", "state": OperationState.QUEUED}),
        PreparationIntent(namespace="n", request=REQUEST.model_copy(update={"timeout_seconds": 1}), profile=PROFILE,
                          inputs={}),
        guard=lambda: None, save=lambda _receipt: None,
    )

    assert settled.state == OperationState.UNCERTAIN
