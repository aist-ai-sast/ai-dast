import json
from dataclasses import astuple

from dastlib.domain import runbook_artifact_models as runbook_artifact_models_mod
from dastlib.store import indexing as indexing_mod


def test_runbook_artifact_dataclass_preserves_index_records(isolated_dast):
    run_id = "fixture-run"
    artifact_path = isolated_dast.history_dir / "runs" / run_id / "artifacts" / "runbook.json"
    artifact_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "sampleCollectionId": "collection-blue",
        "accounts_created": [
            {"ref": "primary-admin", "username": "alice"},
            {"username": "bob"},
        ],
        "fixture_ids": {
            "bookmark": "bookmark-red",
            "palette": {"id": "palette-2"},
        },
        "dependency_ids": {
            "catalog-api": {"host": "127.0.0.1:8123", "status": "ready", "notes": "built from source"},
            # A structured host, which `mutation_runtime` would otherwise copy into `resolved-target.json` as a
            # structure — where a check-runner reads it expecting the address to connect to.
            "preview_worker": {"host": {"addr": "127.0.0.2", "port": 8124}, "status": "ready"},
            # A dependency the runbook described in one sentence rather than as a record. Without the arm that
            # accepts it, reading the artifact raises and `dast reindex` fails for the whole run.
            "label_store": "created with empty sample tables",
        },
        "created_resources": [
            {
                "resource": "fixture:bookmark",
                "resource_id": "bookmark-red",
                "kind": "fixture",
                "created_this_run": True,
                "ownership_marker": "sample-operator/run-1",
                "cleanup_runbook": "dast/targets/toy-catalog/fixtures.md",
            }
        ],
        "spec_edits": [{"target": "toy-catalog", "field": "depends_on"}],
        "notes": ["started catalog-api", {"preview_worker": "online"}],
    }
    artifact_path.write_text(json.dumps(payload), encoding="utf-8")

    artifact = runbook_artifact_models_mod.RunbookArtifact.model_validate(payload)

    assert artifact.accounts_created[0].record_key == "primary-admin"
    assert artifact.accounts_created[1].record_key == "item-02"
    assert artifact.fixture_ids[0].record_key == "bookmark"
    assert artifact.dependency_ids[0].record_key == "catalog-api"
    assert artifact.dependency_ids[0].host == "127.0.0.1:8123"
    assert artifact.dependency_ids[0].status == "ready"
    assert artifact.dependency_ids[0].payload is None
    preview_worker = next(row for row in artifact.dependency_ids if row.record_key == "preview_worker")
    assert preview_worker.host == "", "a structured host reached the field a resolved target is built from"
    described = next(row for row in artifact.dependency_ids if row.record_key == "label_store")
    assert (described.payload, described.host) == ("created with empty sample tables", "")
    assert artifact.spec_edits[0].record_key == "item-01"
    assert artifact.note_records[0].record_key == "item-01"
    assert artifact.created_resources[0].resource == "fixture:bookmark"
    assert artifact.created_resources[0].created_this_run is True
    assert artifact.created_resources[0].cleanup_runbook.endswith("fixtures.md")

    # Neither a mapping nor a list: no records, rather than one per character of the string.
    runtime = isolated_dast.load_runtime()
    models = runbook_artifact_models_mod
    assert models.RunbookArtifact.model_validate({"spec_edits": "a sentence about a spec edit"}).spec_edits == []
    # Host-side runbook merging reads the canonical writer shape back through the same model. A normalized
    # record must remain one record rather than becoming the payload of a synthetic positional wrapper.
    assert models.RunbookArtifact.model_validate(artifact.model_dump(by_alias=True, exclude_unset=True)).model_dump(
        by_alias=True, exclude_unset=True
    ) == artifact.model_dump(by_alias=True, exclude_unset=True)

    rows = [astuple(row) for row in indexing_mod.artifact_records_for_run(runtime.layout.runs_dir, run_id)]

    assert not any(row[1:3] == ("runbook", "sampleCollectionId") for row in rows)
    assert (
        "fixture-run",
        "runbook-account",
        "primary-admin",
        "created",
        '{"ref": "primary-admin", "username": "alice"}',
    ) in rows
    assert ("fixture-run", "runbook-account", "item-02", "created", '{"username": "bob"}') in rows
    assert ("fixture-run", "runbook-fixture", "bookmark", "created", "bookmark-red") in rows
    assert (
        "fixture-run",
        "runbook-dependency",
        "catalog-api",
        "ready",
        '{"host": "127.0.0.1:8123", "notes": "built from source", "status": "ready"}',
    ) in rows
    assert (
        "fixture-run",
        "runbook-spec-edit",
        "item-01",
        "applied",
        '{"field": "depends_on", "target": "toy-catalog"}',
    ) in rows
    assert ("fixture-run", "runbook-note", "item-01", "noted", "started catalog-api") in rows


def test_runbook_dependency_accepts_the_shape_declared_by_the_agent_result_schema():
    models = runbook_artifact_models_mod

    artifact = models.RunbookArtifact.model_validate(
        {
            "dependency_ids": [
                {
                    "record_key": "database",
                    "host": "db.qa.example",
                    "status": "ready",
                    "extra": {"engine": "postgres"},
                }
            ],
        }
    )

    assert artifact.dependency_ids[0].record_key == "database"
    assert artifact.dependency_ids[0].host == "db.qa.example"
    assert artifact.dependency_ids[0].extra == {"engine": "postgres"}
    assert artifact.dependency_ids[0].payload is None
