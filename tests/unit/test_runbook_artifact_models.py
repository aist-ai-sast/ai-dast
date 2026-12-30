"""The one record of what a run prepared: its rows, and how two jobs' records merge."""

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


def test_a_written_record_reads_back_unchanged():
    read = RunbookArtifact.model_validate(_written(_artifact(_row("bookmark"), values={"a": "b"}, notes=["n"])))

    assert ([row.resource for row in read.resources], read.values, read.notes) == (["bookmark"], {"a": "b"}, ["n"])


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


def test_a_row_whose_name_is_not_text_is_refused_as_an_invalid_record():
    """Callers handle a ValidationError."""
    with pytest.raises(ValidationError, match="resources.0.resource"):
        _artifact({**_row("site"), "resource": ["site"]})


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
