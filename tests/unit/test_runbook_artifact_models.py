"""The one record of what a run prepared: its rows, how two jobs' records merge, and older runs' shapes."""

import json
from dataclasses import astuple
from pathlib import Path

import pytest
from dastlib import prepared_runbook, run_folder
from dastlib.domain.runbook_artifact_models import RunbookArtifact
from dastlib.store import indexing as indexing_mod
from jsonschema import Draft202012Validator
from pydantic import ValidationError


def _row(name, kind="object", **fields):
    return {"resource": name, "kind": kind, "status": "ready", **fields}


def _artifact(*rows, **fields):
    return RunbookArtifact.model_validate({"resources": list(rows), **fields})


def _written(artifact):
    return artifact.model_dump(mode="json")


#: Every table earlier engines wrote, in each spelling stored runs hold.
EARLIER = {
    "sampleCollectionId": "collection-blue",
    "accounts_created": [{"ref": "primary-admin", "username": "alice"}, {"username": "bob"}],
    "fixture_ids": {
        "bookmark": "bookmark-red",
        "palette": {"id": "palette-2"},
        "package_path": {"path": "/work/app.pkg", "version": "1.2"},
    },
    "dependency_ids": {
        "catalog-api": {"host": "127.0.0.1:8123", "status": "ready"},
        "label_store": "created with empty sample tables",
    },
    "created_resources": [
        {"resource": "fixture:bookmark", "resource_id": "bookmark-red", "kind": "fixture", "created_this_run": True,
         "ownership_marker": "sample-operator/run-1", "cleanup_runbook": "dast/targets/toy-catalog/fixtures.md"},
        {"resource": "order of client-a: none exists", "created_this_run": False},
    ],
    "spec_edits": [{"target": "toy-catalog", "field": "depends_on"}],
    "notes": ["started catalog-api", {"preview_worker": "online"}],
}


def test_a_record_an_earlier_engine_wrote_reads_as_the_current_one():
    artifact = RunbookArtifact.model_validate(EARLIER)
    rows = {row.resource: row for row in artifact.resources}

    # Only the table that ever granted ownership grants it: anything more would let a closer delete it.
    assert [row.resource for row in artifact.created()] == ["fixture:bookmark"]
    owned = rows["fixture:bookmark"]
    assert (owned.resource_id, owned.ownership_marker, owned.cleanup_runbook) == (
        "bookmark-red", "sample-operator/run-1", "dast/targets/toy-catalog/fixtures.md")
    assert rows["order of client-a: none exists"].status == "unavailable"
    assert (rows["primary-admin"].kind, rows["primary-admin"].details["username"]) == ("account", "alice")
    assert rows["item-02"].details["username"] == "bob"
    assert (rows["catalog-api"].kind, rows["catalog-api"].details["host"]) == ("dependency", "127.0.0.1:8123")
    assert rows["label_store"].details == {"note": "created with empty sample tables"}
    assert (rows["palette"].kind, rows["palette"].resource_id) == ("object", "palette-2")
    # What an argument was bound from keeps binding it, a plain value and a built file's path alike.
    assert artifact.values == {"bookmark": "bookmark-red", "package_path": "/work/app.pkg"}
    assert artifact.notes == ["started catalog-api", '{"preview_worker": "online"}']


def test_the_shape_an_earlier_engine_normalized_reads_as_the_one_it_was_given():
    """A stored record had passed through that engine's own model, which wrapped each row's facts."""
    artifact = RunbookArtifact.model_validate({
        "accounts_created": [{"record_key": "viewer", "payload": {"ref": "viewer", "role": "viewer"}}],
        "fixture_ids": [{"record_key": "bookmark", "payload": "bookmark-red"}],
        "dependency_ids": [{"record_key": "database", "payload": None, "host": "db.example", "status": "ready",
                            "extra": {"engine": "postgres"}}],
        "note_records": [{"record_key": "item-01", "payload": "observed"}],
        "summary_note": "prepared",
    })
    rows = {row.resource: row for row in artifact.resources}

    assert rows["viewer"].details["role"] == "viewer"
    assert rows["database"].details == {"host": "db.example", "engine": "postgres"}
    assert (artifact.values, artifact.notes) == ({"bookmark": "bookmark-red"}, ["prepared", "observed"])


@pytest.mark.parametrize("payload", [EARLIER, {"resources": [_row("bookmark")], "values": {"a": "b"}, "notes": ["n"]}])
def test_a_written_record_reads_back_unchanged(payload):
    artifact = RunbookArtifact.model_validate(payload)

    assert _written(RunbookArtifact.model_validate(_written(artifact))) == _written(artifact)


def test_a_later_job_updates_a_resource_without_changing_who_created_it():
    recorded = _artifact(
        _row("ours", resource_id="1", created_this_run=True, ownership_marker="run", cleanup_runbook="wrong"),
        _row("theirs", resource_id="2"),
        {**_row("absent"), "status": "unavailable", "detail": "no such tenant"},
        values={"kept": "1"},
    )
    update = _artifact(
        {**_row("ours", resource_id="1", cleanup_runbook="cleanup.md"), "status": "degraded"},
        _row("theirs", resource_id="2", created_this_run=True, ownership_marker="run"),
        _row("absent", resource_id="3", created_this_run=True, ownership_marker="run"),
        values={"added": "2"},
    )

    merged = recorded.merged_with(update)
    rows = {row.resource: row for row in merged.resources}
    assert (rows["ours"].status, rows["ours"].created_this_run, rows["ours"].ownership_marker) == (
        "degraded", True, "run")
    assert rows["ours"].cleanup_runbook == "cleanup.md", "a wrong procedure path could never be corrected"
    assert rows["theirs"].created_this_run is False, "a later job claimed a resource that predates it"
    assert (rows["absent"].resource_id, rows["absent"].created_this_run) == ("3", True)
    assert merged.values == {"kept": "1", "added": "2"}


@pytest.mark.parametrize("created_before", [True, False])
def test_a_replacement_takes_the_key_and_the_one_it_replaced_stays_on_record(created_before):
    recorded = _artifact(_row("site", resource_id="1", created_this_run=created_before, ownership_marker="m"))
    merged = recorded.merged_with(_artifact(_row("site", resource_id="2", created_this_run=True)))

    assert [(row.resource, row.resource_id) for row in merged.in_use()] == [("site", "2")]
    (replaced,) = (row for row in merged.resources if row.replaced_by)
    assert (replaced.resource_id, replaced.created_this_run, replaced.replaced_by) == ("1", created_before, "site")
    assert {row.resource_id for row in merged.removable("full")} == ({"1", "2"} if created_before else {"2"})
    assert merged.removable("controlled-write") == ()


def test_publishing_the_same_delta_again_changes_nothing():
    """An accepted result is replayed after an interruption, so a merge has to be repeatable."""
    update = _artifact(_row("site", resource_id="2", created_this_run=True))
    once = _artifact(_row("site", resource_id="1", created_this_run=True)).merged_with(update)

    assert _written(once.merged_with(update)) == _written(once)


def test_reporting_every_resource_on_record_again_changes_nothing():
    """A preparation may restate what it was shown, and a replaced account must not come back into use by that."""
    replaced = _artifact(_row("viewer", "account", resource_id="1", created_this_run=True)).merged_with(
        _artifact(_row("viewer", "account", resource_id="2", created_this_run=True)))

    again = replaced.merged_with(_artifact(*_written(replaced)["resources"]))

    assert _written(again) == _written(replaced)


def test_going_back_to_a_replaced_resource_keeps_what_was_known_of_it():
    first = _artifact(_row("site", resource_id="1", created_this_run=True, ownership_marker="m"))
    second = first.merged_with(_artifact(_row("site", resource_id="2", created_this_run=True)))
    back = second.merged_with(_artifact(_row("site", resource_id="1")))

    (current,) = back.in_use()
    assert (current.resource_id, current.created_this_run, current.ownership_marker) == ("1", True, "m")
    assert sorted(row.resource_id for row in back.created()) == ["1", "2"]


def test_an_object_the_run_merely_found_never_inherits_ownership():
    """The closer deletes what the record says this run created, so a found id must not complete a created row."""
    recorded = _artifact(_row("site", created_this_run=True, ownership_marker="m"))
    merged = recorded.merged_with(_artifact(_row("site", resource_id="someone-elses")))

    (current,) = merged.in_use()
    assert (current.resource_id, current.created_this_run) == ("someone-elses", False)
    assert [row.resource_id for row in merged.created()] == [""]


def test_a_resource_seen_with_an_id_existed_even_when_it_was_unavailable():
    recorded = _artifact({**_row("site", resource_id="1"), "status": "unavailable", "detail": "locked"})
    merged = recorded.merged_with(_artifact(_row("site", resource_id="1", created_this_run=True)))

    assert merged.created() == (), "a later job claimed a resource that predates it"


def test_an_attempt_that_yielded_nothing_can_be_reported_as_nothing():
    absent = {**_row("viewer", "account"), "status": "unavailable", "detail": "registration refused; no such user"}
    attempted = _artifact(_row("viewer", "account", created_this_run=True))
    created = _artifact(_row("viewer", "account", resource_id="7", created_this_run=True))

    assert attempted.merged_with(_artifact(absent)).created() == ()
    assert [row.resource_id for row in created.merged_with(_artifact(absent)).created()] == ["7"]


def test_the_host_alone_says_what_was_replaced():
    merged = _artifact().merged_with(_artifact(_row("site", replaced_by="other")))

    assert merged.in_use()
    assert "replaced_by" not in json.dumps(RunbookArtifact.model_json_schema())


@pytest.mark.parametrize(("stated", "status", "detail"), [
    ("ready", "ready", ""), ("available", "ready", ""), ("failed", "unavailable", "recorded as 'failed'"),
    ("half-seeded", "degraded", "recorded as 'half-seeded'"),
])
def test_the_status_an_earlier_agent_wrote_outranks_what_a_lost_id_implies(stated, status, detail):
    artifact = RunbookArtifact.model_validate({
        "created_resources": [{"resource": "catalog", "kind": "dependency", "created_this_run": False}],
        "dependency_ids": {"catalog": {"id": 7, "status": stated}},
    })
    (row,) = artifact.resources

    assert (row.status, row.detail, row.resource_id) == (status, detail, "7")


def test_a_structured_note_does_not_hide_a_repeated_resource():
    artifact = _artifact(_row("site", resource_id="1"), _row("site", resource_id="2"), notes=[{"seen": "twice"}])

    assert artifact.repeated_resources() == ("site",)


def test_a_check_is_shown_a_resource_without_what_only_the_closer_uses():
    row = _artifact(_row("site", resource_id="1", created_this_run=True, ownership_marker="m", cleanup_runbook="c")
                    ).resources[0].for_checks()

    assert row.resource_id == "1"
    assert not {"ownership_marker", "cleanup_runbook"} & row.model_dump().keys()


def test_the_index_lists_every_prepared_resource_value_and_note(isolated_dast):
    run_id = "fixture-run"
    path = isolated_dast.history_dir / "runs" / run_id / "artifacts" / "runbook.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(_written(_artifact(
        _row("viewer", "account", details={"role": "viewer"}), _row("database", "dependency"),
        _row("bookmark", resource_id="bookmark-red"), values={"edition": "blue"}, notes=["started catalog-api"],
    ))), encoding="utf-8")

    runs_dir = isolated_dast.load_runtime().layout.runs_dir
    rows = {astuple(row)[1:] for row in indexing_mod.artifact_records_for_run(runs_dir, run_id)}

    assert {
        ("runbook-account", "viewer", "ready", '{"details": {"role": "viewer"}}'),
        ("runbook-dependency", "database", "ready", ""),
        ("runbook-object", "bookmark", "ready", '{"resource_id": "bookmark-red"}'),
        ("runbook-value", "edition", "recorded", "blue"),
        ("runbook-note", "item-01", "noted", "started catalog-api"),
    } <= rows


def test_an_earlier_record_leaves_each_fact_in_one_place():
    """Two tables stated the same status and id; a copy left in `details` would answer for the row's own."""
    artifact = RunbookArtifact.model_validate({
        "created_resources": [{"resource": "catalog", "resource_id": "c-1", "created_this_run": True}],
        "dependency_ids": {"catalog": {"id": "c-1", "status": "ready", "host": "127.0.0.1:8123"},
                           "labels": {"id": "l-1", "status": "failed"}},
        "fixture_ids": {"catalog": {"id": "c-2"}},
    })
    rows = {row.resource: row for row in artifact.resources}

    assert (rows["catalog"].resource_id, rows["catalog"].details) == (
        "c-1", {"host": "127.0.0.1:8123", "also_recorded_as": "c-2"})
    assert (rows["labels"].resource_id, rows["labels"].status, rows["labels"].details) == ("l-1", "unavailable", {})


def test_a_row_whose_name_is_not_text_is_refused_as_an_invalid_record():
    """Callers handle a ValidationError, also when a table of the earlier shape stands beside the row."""
    with pytest.raises(ValidationError, match="resources.0.resource"):
        RunbookArtifact.model_validate({
            "resources": [{**_row("site"), "resource": ["site"]}],
            "created_resources": [{"resource": "catalog", "resource_id": "c-1", "created_this_run": True}],
        })


@pytest.mark.parametrize(("status", "detail", "accepted"), [
    ("unavailable", None, False), ("unavailable", "", False), ("unavailable", "signup is closed", True),
    ("ready", None, True),
])
def test_an_author_must_say_why_a_resource_is_unavailable(status, detail, accepted):
    """Refused by the schema the author writes under, so the reason is asked for while the session is open."""
    row = {"resource": "account", "kind": "account", "status": status} | ({} if detail is None else {"detail": detail})
    schema = RunbookArtifact.model_json_schema()

    assert Draft202012Validator(schema).is_valid({"resources": [row]}) is accepted


def test_a_production_re_test_is_given_none_of_the_tested_stands_resources(tmp_path):
    """The record names accounts and buckets of the tested stand; on production those names are someone else's."""
    path = Path(run_folder.runbook_file(str(tmp_path), "run-1"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"resources": [{"resource": "bucket", "kind": "object", "status": "ready"}]}))

    assert [row.resource for row in prepared_runbook.held_for(str(tmp_path), "run-1", "")] == ["bucket"]
    assert prepared_runbook.held_for(str(tmp_path), "run-1", "https://prod.example") == ()
