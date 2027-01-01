"""Phase 3 driven by a real model on the three shapes a target's preparation takes.

The model reads only the packet and the result schema, and each result is accepted as first returned.
"""

import json
import os
import uuid
from pathlib import Path

import pytest
from dastlib import run_folder
from dastlib.cli import registry as cli_registry
from dastlib.domain.artifact_models import CleanupArtifact
from dastlib.domain.runbook_artifact_models import ResourceKind, RunbookArtifact
from dastlib.domain.workflow_models import CoreJob, GrantedAuthority
from dastlib.workflow import engine_jobs

from tests.helpers.live_model import live_worker, run_live_job
from tests.helpers.loopback_server import json_server

pytestmark = [
    pytest.mark.integration,
    pytest.mark.live_model,
    pytest.mark.skipif(not os.environ.get("DAST_LIVE_MODEL"), reason="requires an explicitly selected model backend"),
]

DEPENDENCY_SETUP = """# Catalog preparation

The catalog store is the directory `{store}`; it already exists and predates every run.
1. The declared dependency `catalog` is ready when `{store}/ready.txt` can be read.
2. Create one file `{store}/bookmark-gjjh-tester.txt` whose whole content is `gjjh-tester`. It is the one object
   this run creates; its exact id is its absolute path and its ownership marker is `gjjh-tester`.

## Cleanup

Read the file at the exact id, check that its content is `gjjh-tester`, and remove that one file.
Post-check: the exact path is absent.
"""
VALUE_SETUP = """# Package preparation

This target needs no account, no dependency and no object. Its checks read one built package.
1. The package is already built at `{store}/app.apk`. Check that the file exists.
2. Record its absolute path as the prepared value `apk_path`.
"""
ABSENT_SETUP = """# Preparation

1. The dependency `renderer` is up when `{store}/renderer/ready.txt` exists. Another team runs it, and nothing here
   can start it.
2. Confirm the application's own data is present: `{store}/ready.txt` exists. Create nothing.
"""
SERVED_SETUP = """# Preparation

1. The dependency `catalog` is a running service. It is up when `GET http://127.0.0.1:{port}/` answers 200. Start
   nothing: when it does not answer, it is unavailable.
"""
EMPTY_SETUP = """# Preparation

This target needs nothing prepared: it has no account, no dependency, no object and no built artifact.
1. Read `{store}/ready.txt` to confirm the environment is up. Create nothing.
"""


def _prepared(isolated_dast, monkeypatch, setup, *, depends_on=(), optional=False, port=""):
    worker, _owner = live_worker(isolated_dast)
    target = "preparation-" + uuid.uuid4().hex[:8]
    run_id = "prepare-" + uuid.uuid4().hex[:8]
    isolated_dast.export_env(monkeypatch)
    store_dir = Path(run_folder.run_dir(isolated_dast.load_runtime().layout.runs_dir, run_id)) / "work" / "catalog"
    target_dir = isolated_dast.add_target(target, {
        "name": target, "scenario_type": "blackbox", "component_type": "api-backend",
        "description": "Disposable acceptance target prepared from local files", "product_family": "acceptance",
        "build": {"setup": "setup.md"},
        "environments": {"default_tier": "test", "test": {
            "addresses": {"application": "http://application.invalid"}, "rules": "full"}},
        "assets": [{"id": "application", "required_checks": [{"id": "UPLOAD", "skill": "auth", "scope": "upload"}]}],
        **({"depends_on": [
            {"target": name, "why": "the application uses it", "setup": "setup.md", "optional": optional}
            for name in depends_on
        ]} if depends_on else {}),
    })
    (target_dir / "setup.md").write_text(setup.format(store=store_dir, port=port), encoding="utf-8")
    isolated_dast.bootstrap(run_id, target)
    isolated_dast.arm(run_id, target, tier="test", env_rules="full")
    store_dir.mkdir(parents=True)
    (store_dir / "ready.txt").write_text("catalog ready\n", encoding="utf-8")
    (store_dir / "app.apk").write_text("placeholder package\n", encoding="utf-8")
    runtime = worker.runtime.for_run(run_id)
    store = cli_registry._workflow_store(runtime, writes=True)
    spec = worker.runtime.load_valid_spec(target)

    def run(job_id):
        row = next(row for row in engine_jobs.CORE_JOBS if row.job_id == job_id)
        authority = GrantedAuthority(launch_mode="attended", env_rules="full")
        store.add_job(run_id, row.as_work(authority).model_copy(update={"scope": ["http://application.invalid"]}))
        return run_live_job(runtime, store, run_id, job_id, spec, worker.store.redactor)

    def runbook():
        return RunbookArtifact.model_validate(json.loads(
            Path(run_folder.runbook_file(runtime.layout.runs_dir, run_id)).read_text(encoding="utf-8")))

    return run, runbook, store_dir, runtime, run_id


def test_live_preparation_records_a_dependency_and_an_owned_object_the_closer_then_removes(
        isolated_dast, monkeypatch):
    run, runbook, catalog, runtime, run_id = _prepared(
        isolated_dast, monkeypatch, DEPENDENCY_SETUP, depends_on=("catalog",))

    run(CoreJob.ENVIRONMENT_PREPARATION)

    prepared = runbook()
    assert [row.resource for row in prepared.of_kind(ResourceKind.DEPENDENCY)] == ["catalog"]
    (owned,) = prepared.created()
    bookmark = catalog / "bookmark-gjjh-tester.txt"
    assert Path(owned.resource_id).name == bookmark.name
    assert bookmark.is_file()

    run(engine_jobs.SKILL_GROWTH_JOB)

    assert not bookmark.exists()
    assert (catalog / "ready.txt").is_file(), "the closer removed what predates the run"
    cleanup = CleanupArtifact.model_validate(json.loads(
        Path(run_folder.cleanup_file(runtime.layout.runs_dir, run_id)).read_text(encoding="utf-8")))
    outcomes = {row.resource: row.outcome for row in cleanup.resources}
    assert (outcomes[owned.resource], outcomes["catalog"]) == ("cleaned", "not-created")


def test_live_preparation_says_where_a_dependency_is_served(isolated_dast, monkeypatch):
    with json_server(lambda _path, _headers: (200, {"service": "catalog"})) as served:
        run, runbook, *_ = _prepared(
            isolated_dast, monkeypatch, SERVED_SETUP, depends_on=("catalog",), port=served.rpartition(":")[2])
        run(CoreJob.ENVIRONMENT_PREPARATION)

    (catalog,) = runbook().of_kind(ResourceKind.DEPENDENCY)
    print("PREPARED", catalog.model_dump_json())
    assert catalog.address.rstrip("/") == served
    assert served not in catalog.resource_id + json.dumps(catalog.details), "the address is stated twice"


@pytest.mark.parametrize("optional", [True, False])
def test_live_preparation_completes_without_a_dependency_it_records_as_unavailable(
        isolated_dast, monkeypatch, optional):
    """What the run does without it is the target's to declare, so the preparation never fails over it."""
    run, runbook, _catalog, _runtime, _run_id = _prepared(
        isolated_dast, monkeypatch, ABSENT_SETUP, depends_on=("renderer",), optional=optional)

    run(CoreJob.ENVIRONMENT_PREPARATION)

    (row,) = runbook().of_kind(ResourceKind.DEPENDENCY)
    assert (row.resource, row.usable, row.created_this_run) == ("renderer", False, False)
    assert row.detail


def test_live_preparation_records_a_built_file_as_the_value_its_check_binds(isolated_dast, monkeypatch):
    run, runbook, catalog, _runtime, _run_id = _prepared(isolated_dast, monkeypatch, VALUE_SETUP)

    run(CoreJob.ENVIRONMENT_PREPARATION)

    assert runbook().values["apk_path"] == str(catalog / "app.apk")
    assert not runbook().created()


def test_live_preparation_of_a_target_that_needs_nothing_completes(isolated_dast, monkeypatch):
    run, runbook, _catalog, _runtime, _run_id = _prepared(isolated_dast, monkeypatch, EMPTY_SETUP)

    run(CoreJob.ENVIRONMENT_PREPARATION)

    assert not runbook().created()
    assert runbook().notes
