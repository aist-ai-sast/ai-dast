import json
import sqlite3
from pathlib import Path

import pytest
from dastlib.domain import analysis_models
from dastlib.integration_contract import DastRunState
from dastlib.run import activity_writer
from dastlib.store import indexing as indexing_mod
from dastlib.triage import board as triage_board_mod

#: The target every case here arms, and the program its spec files it under. The two differ on purpose: a
#: reader that resolved the program from the target's name instead of from its spec would file this run's
#: reports and board rows under `acme-api`, and every case that asserts `acme-family` would see it.
TARGET = "acme-api"
PROGRAM = "acme-family"
HOST = "https://api.acme.example.test"
TARGET_SPEC = f"""\
name: {TARGET}
description: Synthetic API target for the reindex, report and triage cases.
component_type: api-backend
product_family: {PROGRAM}
environments:
  default_tier: prod
  prod: {{rules: read-only, addresses: {{api: "{HOST}"}}}}
auth:
  methods:
    - {{id: form-login, type: form}}
  accounts:
    - {{ref: acme-user, role: "standard user"}}
schema_urls: {{}}
assets:
  - id: api
    required_checks:
      - {{id: AUTHN, skill: auth, scope: "login/session handling"}}
      - {{id: AUTHZ, skill: idor, scope: "object access across users"}}
    explore:
      - {{id: XPL-xss, skill: xss, scope: "reflected/stored in app inputs"}}
"""
RUN = "2026-08-20_prod_deep_acme-api"
OTHER_RUN = "2026-08-21_prod_deep_acme-api"

BOOKMARK_ITEM = "AUTHZ: toy bookmark service reveals another user's saved label"


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _armed(isolated_dast, *run_ids):
    """An initialised store holding one armed run per id, all against `TARGET`."""
    isolated_dast.run("init")
    isolated_dast.add_target(TARGET, TARGET_SPEC)
    return [isolated_dast.arm(run_id, TARGET) for run_id in run_ids]


def _logged(isolated_dast, run_id, command, output):
    """One command in the run's activity trail, written the way the activity hook writes it; its seq."""
    result = activity_writer.append(
        str(isolated_dast.history_dir / "runs"),
        run_id,
        activity_writer.ActivityRow(
            ts="2026-08-20T10:00:00+00:00", agent="main", command=command, exit_code=0, output=output,
        ),
        evidence_text=f"$ {command}\n\n{output}",
    )
    assert result.appended
    return result.seq


def _checked(isolated_dast, run_id, check_id, item, status, *, seqs="", reasoning="the probe settled it"):
    isolated_dast.run(
        "check", "--run-id", run_id, "--target", HOST, "--item", item, "--check-id", check_id,
        "--status", status, "--reasoning", reasoning, *(("--evidence-seqs", seqs) if seqs else ()),
    )


def _confirmed_bookmark_read(isolated_dast, run_id):
    """An invented bookmark access finding with three linked activity records."""
    seqs = [
        _logged(isolated_dast, run_id, "curl /toy/bookmarks/red", "owner=reader-b; label=red sample"),
        _logged(isolated_dast, run_id, "curl /toy/bookmarks/missing", "HTTP 404"),
        _logged(isolated_dast, run_id, "curl /toy/bookmarks/blue", "owner=reader-b; label=blue sample"),
    ]
    _checked(isolated_dast, run_id, "AUTHZ", BOOKMARK_ITEM, "vuln", seqs=",".join(map(str, seqs)))
    isolated_dast.run(
        "set-decision", run_id, "--item", BOOKMARK_ITEM, "--target", HOST, "--verdict", "vuln",
        "--summary", "reader-a receives reader-b's fictional bookmark labels",
        "--flow", "|".join(f"{seq}:step {index}" for index, seq in enumerate(seqs, 1)),
        "--conclusion", "VULN — the toy read handler omits the bookmark owner comparison",
    )
    return seqs


#: One curated finding, shared by the tests that need `set-finding` to have produced a report.
FIXTURE_FINDING_TITLE = "Fixture SSRF verification path"
FIXTURE_FINDING_JSON = json.dumps({
    "target": TARGET,
    "title": FIXTURE_FINDING_TITLE,
    "asset": "https://fixture.example.invalid",
    "severity": {
        "label": "High",
        "score": 8.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:L",
    },
    "summary": "Fixture finding used to verify the report-writer and triage workflow.",
    "impact": [
        "The rendered finding report is available for triage indexing.",
        "The triage export/import roundtrip preserves the human status.",
    ],
    "steps": [
        {
            "action": "Open the logged snapshot command trail",
            "request": "Open the run report Command log for the linked sequence.",
            "expect": "The linked sequence is rendered under the finding step.",
            "from_seqs": [1],
        }
    ],
    "evidence": [
        {"label": "Fixture evidence", "snippet": "This report exists to exercise set-finding and triage refresh."}
    ],
    "prod_status": "prod-safe",
    "remediation": "Keep the report-writer path stable while larger refactors land.",
    "references": ["CWE-918"],
    "cwe": 918,
    "endpoints": [{"protocol": "https", "host": "fixture.example.invalid"}],
    "source_item": FIXTURE_FINDING_TITLE,
})


@pytest.mark.integration
def test_reindex_and_report_build_bundle_from_armed_runs(isolated_dast):
    _armed(isolated_dast, RUN, OTHER_RUN)
    _checked(isolated_dast, RUN, "AUTHN", "AUTHN: session cookie rotates on login", "safe")
    _checked(isolated_dast, RUN, "XPL-xss", "XPL-xss: search reflects input encoded", "safe")
    _checked(isolated_dast, RUN, "AUTHZ", "AUTHZ: no second account to compare with", "not-tested")

    reindex = isolated_dast.run("reindex")
    report = isolated_dast.run("report", RUN)

    run_json = isolated_dast.read_json(isolated_dast.reports_dir / "_runs" / RUN / "run.json")

    assert "reindexed 2 run(s)" in reindex.stdout
    assert "run report ->" in report.stdout
    assert isolated_dast.db_rows("SELECT COUNT(*) FROM runs")[0][0] == 2
    assert isolated_dast.db_rows("SELECT COUNT(*) FROM check_results WHERE run_id=?", (RUN,))[0][0] == 3
    assert (isolated_dast.reports_dir / "_runs" / RUN / "index.html").exists()
    assert run_json["run_id"] == RUN
    # Coverage counts what the run recorded: three verdicts, one of them an admission that nothing was tested.
    assert run_json["status"]["coverage"] == {"done": 2, "total": 3, "not_tested": 1}


@pytest.mark.integration
def test_analysis_and_decision_artifacts_flow_through_reindex_plan_and_report(isolated_dast):
    _armed(isolated_dast, RUN, OTHER_RUN)
    seqs = _confirmed_bookmark_read(isolated_dast, RUN)

    analysis = analysis_models.ChangeAnalysis(
        summary="The toy catalog adds a label preview to its sample editor.",
        security_relevant=[
            analysis_models.SecurityRelevantChange(
                area="demo_labels.py:preview", change="new label preview", risk="medium", why="HTML output"),
            analysis_models.SecurityRelevantChange(
                area="demo_palette.py", change="new sample color", risk="low", why="constant only"),
            analysis_models.SecurityRelevantChange(
                area="demo_bookmarks.py", change="label field exposed", risk="medium", why="owner-scoped text"),
        ],
        prioritized_checks=[
            analysis_models.PrioritizedCheck(
                target=TARGET, skill="xss", scope="toy label preview", rationale="new HTML output"),
        ],
    )
    analysis_file = isolated_dast.root / "analysis.json"
    _write_text(analysis_file, analysis.model_dump_json())
    isolated_dast.run("set-analysis", OTHER_RUN, "--file", str(analysis_file))

    reindex = isolated_dast.run("reindex")
    plan_build = isolated_dast.run("plan-build", OTHER_RUN)
    report = isolated_dast.run("report", RUN)
    analysed_report = isolated_dast.run("report", OTHER_RUN)

    plan = isolated_dast.read_json(isolated_dast.history_dir / "runs" / OTHER_RUN / "plan" / "check-plan.json")
    run_json = isolated_dast.read_json(isolated_dast.reports_dir / "_runs" / RUN / "run.json")
    analysed_run_json = isolated_dast.read_json(isolated_dast.reports_dir / "_runs" / OTHER_RUN / "run.json")
    decision_rows = isolated_dast.db_rows(
        "SELECT cr.item, dt.verdict, dt.step_count FROM decision_traces dt "
        "JOIN check_results cr ON cr.run_id=dt.run_id AND cr.verdict_id=dt.decision_key WHERE dt.run_id=?",
        (RUN,),
    )
    code_changes = isolated_dast.db_rows(
        "SELECT category, file FROM code_changes WHERE run_id=? ORDER BY file", (OTHER_RUN,))
    prioritized = isolated_dast.db_rows(
        "SELECT item, decision, reason, skill FROM test_plan WHERE run_id=?", (OTHER_RUN,))

    assert "reindexed 2 run(s)" in reindex.stdout
    assert "change-driven 1" in plan_build.stdout
    assert "run report ->" in report.stdout
    assert code_changes == [
        ("medium", "demo_bookmarks.py"), ("medium", "demo_labels.py:preview"), ("low", "demo_palette.py")]
    assert prioritized == [("toy label preview", f"test:{TARGET}", "new HTML output", "xss")]
    assert len(plan["change_driven"]) == 1
    assert plan["change_driven"][0]["from"] == "change-analysis"
    assert decision_rows == [(BOOKMARK_ITEM, "vuln", 3)]
    bookmark_verdict = next(verdict for verdict in run_json["verdicts"] if verdict["item"] == BOOKMARK_ITEM)
    assert [step["seq"] for step in bookmark_verdict["decision"]["flow"]] == seqs

    # What the change analyst wrote has to reach the report a human reads: the summary sentence and the checks
    # it prioritized are the report's account of why this run tested what it tested.
    assert "run report ->" in analysed_report.stdout
    reported = analysed_run_json["changed"]["analysis"]
    assert "toy catalog" in reported["summary"]
    assert [row["target"] for row in reported["prioritized_checks"]] == [TARGET]
    # And a run with no analysis at all carries an empty block rather than one padded with the keys an analysis
    # would have had — a padded block reads as an analysis that found nothing, which is a different statement.
    assert run_json["changed"]["analysis"] == {}


#: The tables the triage rebuild writes, plus `run_source_heads`, which `_index_single_run` writes and
#: the engine's own tuple does not name because `_clear_projection_tables` does not clear it. The
#: index's set is `indexing.PROJECTION_TABLES` and is read from the engine rather than restated here: a
#: hand-copied list drifts from the engine's the first time a table is added there, and this test would
#: keep passing while covering less than its name says.
TABLES_OUTSIDE_THE_ENGINE_TUPLE = ("run_source_heads", "triage_statuses", "triage_findings", "triage")

#: `triage_users` is written by `triage useradd` and `triage userdel` — no rebuild reaches it — but its
#: INSERT is one of the statements this test exists to pin, so the column is added to it too. See the
#: docstring for why the test cannot execute the INSERT; the UPDATE `userdel` performs names its column,
#: so a widened table cannot break it.
TABLES_WITH_A_PINNED_WRITER = (*TABLES_OUTSIDE_THE_ENGINE_TUPLE, "triage_users")


@pytest.mark.integration
def test_rebuild_survives_a_column_added_to_every_projection_table(isolated_dast):
    """`sql/migrations/` grows by ALTER TABLE ADD COLUMN, so a writer has to tolerate a table that is
    wider than it was written against. A positional `INSERT ... VALUES (?,?,?)` does not: it raises
    `table X has N+1 columns but N values were supplied` on the first rebuild after the migration — on
    the machine that deployed it, since nothing in CI reindexes against a migrated schema. This test is
    what makes the next migration arrive green instead of on a deploy.

    **It widens every table and then drives every writer it can reach**, because an ALTER without an
    execution proves nothing about the statement that writes that table. Reached here: the index
    rebuild (`reindex`), the plan and run-state projections (`plan-build`), the triage projection
    (`triage refresh`), the curated-finding path (`set-finding`), the triage decision table
    (`triage set`, `triage export`, `triage import`), the status writer (`triage status-add`), and the
    seed writer (`triage_seed`, reached by emptying its table first — it is guarded by a count and
    would otherwise never run against the widened schema).

    What detects a revert is the exit code, not the row counts: `main()` has no broad handler, so an
    `OperationalError` from a positional INSERT exits non-zero and `DastWorkspace.run(check=True)`
    raises. Any converted statement executed after the ALTER is therefore revert-detectable; the
    `rows > 0` assertions below are a second, weaker check that the rebuild repopulated rather than
    merely survived.

    One converted statement is NOT executed here, and it is unreachable rather than skipped:
    `triage/accounts.py`'s `add_user` INSERT, because `triage useradd` reads its password through
    `getpass` and cannot be driven from a subprocess. Its table is still widened above, so a future
    non-interactive path is covered the moment one exists.

    Out of scope rather than missing: `perimeter_assets` is written by `perimeter discover` and
    `retracted_findings` by `retract`, so neither is reachable from a rebuild at all."""
    [run_dir] = _armed(isolated_dast, RUN)
    _confirmed_bookmark_read(isolated_dast, RUN)
    isolated_dast.run("reindex")

    tables_to_widen = (*indexing_mod.PROJECTION_TABLES, *TABLES_WITH_A_PINNED_WRITER)

    finding_json = isolated_dast.root / "column-growth-finding.json"
    _write_text(finding_json, FIXTURE_FINDING_JSON)

    # An offline snapshot captures no endpoint inventory and no response headers — both are fetched from the
    # live target — and no runbook has run. No product writer fills them without a network, so they are
    # written here in the shape the snapshot and the runbook leave, which is what makes `_insert_endpoint_rows`,
    # `_insert_mitigation_rows` and `artifact_records_for_run` execute against the widened tables.
    _write_text(
        run_dir / "snapshot" / "endpoints.json",
        json.dumps({"toy-catalog": [
            {"method": "GET", "path": "/fixture/column-growth", "auth": True, "params_hash": "seeded"},
        ]}),
    )
    _write_text(
        run_dir / "snapshot" / "headers.json",
        json.dumps({"api.acme.example.test": {"strict-transport-security": "max-age=31536000"}}),
    )
    _write_text(run_dir / "artifacts" / "runbook.json", json.dumps({"sampleBookmarkId": "fixture-column-growth"}))

    def drive_every_reachable_writer():
        """Every command that executes one of the converted INSERT statements."""
        isolated_dast.run("plan-build", RUN)
        # `run_queue_items` is projected from the job ledger, so this drives the same writer a live run does.
        isolated_dast.run("state-set", RUN, "--verify-add", FIXTURE_FINDING_TITLE)
        isolated_dast.run("reindex")
        isolated_dast.run("set-finding", RUN, "--file", str(finding_json))
        isolated_dast.run("triage", "refresh")
        fid = isolated_dast.db_rows(
            "SELECT finding_uid FROM triage_findings WHERE title=?", (FIXTURE_FINDING_TITLE,)
        )[0][0]
        isolated_dast.run("triage", "set", fid, "--status", "action_item", "--note", "column growth")
        isolated_dast.run("triage", "export")
        isolated_dast.run("triage", "import")
        # `triage status-add` is the CLI twin of the Flask route's status writer. `INSERT OR REPLACE` makes
        # the second call idempotent.
        isolated_dast.run("triage", "status-add", "Column growth check", "--kind", "jira", "--open")
        return fid

    fid_before = drive_every_reachable_writer()

    with sqlite3.connect(isolated_dast.db_path) as conn:
        for table in tables_to_widen:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN added_by_a_later_migration TEXT")
        # `triage_seed`'s insert is guarded by `if not COUNT(*)`, so on an already-seeded table it never
        # runs. Emptying the table here is what makes the next triage subcommand re-run it against the
        # widened schema.
        conn.execute("DELETE FROM triage_statuses")
        conn.commit()

    fid_after = drive_every_reachable_writer()

    # Each writer ran against the widened schema rather than merely not crashing: its table is
    # repopulated, and the column the migration added is left alone.
    assert fid_after == fid_before
    for table in ("endpoints", "mitigations", "run_context", "run_state_index", "plan_rows",
                  "run_queue_items", "artifact_records", "decision_traces", "activity",
                  "findings", "finding_status", "triage_statuses", "triage_findings", "triage"):
        rows = isolated_dast.db_rows(f"SELECT COUNT(*) FROM {table}")[0][0]
        assert rows > 0, f"{table} was not repopulated after the column was added"
        untouched = isolated_dast.db_rows(
            f"SELECT COUNT(*) FROM {table} WHERE added_by_a_later_migration IS NOT NULL"
        )[0][0]
        assert untouched == 0, f"{table}'s writer wrote into the column a later migration added"


@pytest.mark.integration
def test_triage_run_grouping_comes_from_target_product_family(isolated_dast):
    _armed(isolated_dast, RUN)
    isolated_dast.run("reindex")

    runtime = isolated_dast.load_runtime()
    conn = runtime.open_connection()
    try:
        runs = triage_board_mod.triage_runs(
            conn,
            runs_dir=runtime.layout.runs_dir,
            reports_dir=runtime.layout.reports_dir,
            load_spec=runtime.load_spec,
        )
    finally:
        conn.close()

    row = next(run for run in runs if run["run_id"] == RUN)
    assert row["target"] == TARGET
    assert row["program"] == PROGRAM


@pytest.mark.integration
def test_set_finding_then_triage_refresh_export_import_roundtrip(isolated_dast):
    _armed(isolated_dast, RUN)
    isolated_dast.run("reindex")

    finding_json = isolated_dast.root / "fixture-finding.json"
    _write_text(finding_json, FIXTURE_FINDING_JSON)

    set_finding = isolated_dast.run("set-finding", RUN, "--file", str(finding_json))
    refresh = isolated_dast.run("triage", "refresh")
    export = isolated_dast.run("triage", "export")

    report_files = list((isolated_dast.reports_dir / PROGRAM).glob(f"{RUN}_*.html"))
    triage_rows = isolated_dast.db_rows("SELECT finding_uid, title FROM triage_findings ORDER BY title")
    fid = next(row for row in triage_rows if row[1] == FIXTURE_FINDING_TITLE)[0]

    isolated_dast.run("triage", "set", fid, "--status", "action_item", "--note", "phase1 integration")

    with sqlite3.connect(isolated_dast.db_path) as conn:
        conn.execute("DELETE FROM triage WHERE finding_id=?", (fid,))
        conn.commit()

    isolated_dast.run("triage", "import")
    restored = isolated_dast.db_rows("SELECT status, note FROM triage WHERE finding_id=?", (fid,))

    assert "curated finding ->" in set_finding.stdout
    assert "refreshed:" in refresh.stdout
    assert "exported" in export.stdout
    assert report_files
    assert (isolated_dast.reports_dir / "triage.html").exists()
    assert (isolated_dast.reports_dir / "triage.json").exists()
    assert restored == [("action_item", "phase1 integration")]


@pytest.mark.integration
def test_the_publish_stage_leaves_a_readable_run_not_only_a_durable_copy(isolated_dast, monkeypatch):
    """Publication is the run's page, the hub, the triage board and the durable snapshot — one stage, one
    set of effects, whichever path reaches it.

    A narrower publication that only takes the durable copy leaves every unattended run with no page of its
    own and a board that attributes its findings to nothing. This drives the stage body the dispatcher and
    the terminal finalizer share.
    """
    from dastlib.cli import registry as registry_mod
    from dastlib.workflow import application as application_mod

    # The off-box copy is the one effect this environment cannot perform, and it is the last thing the
    # stage does. Opted out through the supported switch so the readable effects before it are what the
    # assertions read.
    monkeypatch.setenv("DAST_REQUIRE_DURABLE", "0")
    _armed(isolated_dast, RUN)
    isolated_dast.run("reindex")
    finding_json = isolated_dast.root / "publish-stage-finding.json"
    _write_text(finding_json, FIXTURE_FINDING_JSON)
    isolated_dast.run("set-finding", RUN, "--file", str(finding_json))

    runtime = isolated_dast.load_runtime()
    target_name, spec = registry_mod._finalize_run_identity(runtime, RUN)
    callables, facts = registry_mod._stage_callables(runtime, RUN, target_name, spec=spec)

    record = application_mod.finalize_run(runtime, RUN, callables=callables, facts=facts)

    assert (isolated_dast.reports_dir / "_runs" / RUN / "index.html").exists()
    assert (isolated_dast.reports_dir / "triage.html").exists()
    attributed = isolated_dast.db_rows(
        "SELECT runs FROM triage_findings WHERE title=?", (FIXTURE_FINDING_TITLE,))
    assert attributed and RUN in json.loads(attributed[0][0])

    # The run also has to END: whatever terminal state the finalizer chose is what the store holds and
    # reads back. Which state it is belongs to the run's facts, not to this stage.
    from dastlib.run import plan_state as plan_state_mod

    # Read off disk, not through `read_terminal_outcome`: that reader refuses a non-terminal lifecycle
    # before it returns, so asking it would only restate its own postcondition.
    stored = json.loads((isolated_dast.history_dir / "runs" / RUN / "run-state.json").read_text())
    assert DastRunState(stored["lifecycle"]).terminal, "the finalizer left the run in a terminal state"

    status, outcome = plan_state_mod.read_terminal_outcome(runtime.layout.runs_dir, RUN)
    assert status.value == record["status"], "the stored lifecycle is the one the finalizer reported"
    assert outcome.finalized_at, "a settled outcome records when it was settled"


@pytest.mark.integration
def test_a_settled_queue_item_leaves_the_projection_the_board_reads(isolated_dast):
    """The ledger keeps a settled job as a row, so the projection has to filter by status. Carrying
    every row instead is a queue that never empties — and a resumed run re-spawns writers for
    findings already written."""
    _armed(isolated_dast, RUN)
    isolated_dast.run("state-set", RUN, "--report-add", "finding-a", "--report-add", "finding-b")
    isolated_dast.run("reindex")

    assert isolated_dast.db_rows(
        "SELECT item FROM run_queue_items WHERE run_id=? AND queue='report' ORDER BY item", (RUN,),
    ) == [("finding-a",), ("finding-b",)]

    isolated_dast.run("state-set", RUN, "--report-remove", "finding-a")
    isolated_dast.run("reindex")

    assert isolated_dast.db_rows(
        "SELECT item FROM run_queue_items WHERE run_id=? AND queue='report'", (RUN,)
    ) == [("finding-b",)]

    # A derived queue projection cannot resurrect an explicitly cancelled obligation.
    isolated_dast.run("state-set", RUN, "--report-add", "finding-a")
    isolated_dast.run("reindex")

    assert isolated_dast.db_rows(
        "SELECT item FROM run_queue_items WHERE run_id=? AND queue='report' ORDER BY item", (RUN,),
    ) == [("finding-b",)]


@pytest.mark.integration
def test_the_audit_looks_for_an_inconclusive_report_where_the_writer_stored_it(isolated_dast):
    """Writer and audit must resolve one program for one run, or the run fails on reports it did write.

    `list-inconclusive-candidates` without `--all` is the to-do list Phase 8 dispatches from, and it is
    the only caller that reaches the audit's program resolution. A run whose findings are filed under its
    program while the audit searches another reports every rendered report as still owed.
    """
    _armed(isolated_dast, RUN)
    seq = _logged(isolated_dast, RUN, "curl /toy/bookmark-labels -H 'Authorization: reader-a'", "HTTP 200")
    for check_id, item in (
        ("AUTHZ", "AUTHZ: toy bookmark labels may be readable across users"),
        ("XPL-xss", "XPL-xss: toy label preview may omit HTML escaping"),
    ):
        _checked(isolated_dast, RUN, check_id, item, "inconclusive", seqs=str(seq),
                 reasoning="no second tenant was provisioned, so the cross-tenant read could not be shown")
    isolated_dast.run("reindex")

    owed = json.loads(isolated_dast.run("list-inconclusive-candidates", RUN).stdout)
    assert len(owed) == 2, owed
    written = owed[0]

    finding = isolated_dast.root / "inconclusive.json"
    finding.write_text(json.dumps({
        "target": written["target"],
        "title": written["item"],
        "asset": written["target"],
        "confidence": "source-confirmed, not live-verified",
        "severity_estimate": "Medium",
        "summary": "The toy label handler may return another user's sample bookmark labels.",
        "business_impact": ["A sample user may read another sample user's private label."],
        "why_not_confirmed": "No second tenant was provisioned on this stand.",
        "cwe": 200,
        "endpoints": [{"protocol": "https", "host": "api.acme.example.test", "path": "toy/bookmark-labels"}],
        "source_item": written["item"],
    }), encoding="utf-8")
    isolated_dast.run("set-inconclusive-finding", RUN, "--file", str(finding))

    # The spec files this target under a family that is not its name, so writer and audit both have to
    # resolve the program from the run's target spec rather than from the finding's own target.
    assert list((isolated_dast.reports_dir / PROGRAM).glob(f"{RUN}_*_inconclusive.html")), \
        "the report was not stored under the run's program"

    still_owed = json.loads(isolated_dast.run("list-inconclusive-candidates", RUN).stdout)
    assert written not in still_owed, (
        "the audit still asks for a report that was written — writer and audit disagree on the program")
    assert still_owed == owed[1:], "settling one item changed the others"


@pytest.mark.integration
def test_a_board_row_shows_the_production_status_of_the_run_whose_trace_it_shows(isolated_dast):
    """One finding reported by two runs is one row, and production may be fixed between them. A status taken from
    another run than the trace beside it tells the reviewer production is still vulnerable."""
    for run_id, prod_status in ((RUN, "prod-vulnerable"), (OTHER_RUN, "prod-safe")):
        _armed(isolated_dast, run_id)
        _confirmed_bookmark_read(isolated_dast, run_id)
        isolated_dast.run("reindex")
        finding = isolated_dast.root / "curated.json"
        finding.write_text(json.dumps({
            "target": TARGET, "title": BOOKMARK_ITEM, "asset": HOST, "severity": {"label": "High", "score": 8.1},
            "summary": "The toy bookmark handler returns labels owned by a different sample user.",
            "impact": ["A sample user's private bookmark label is disclosed to another sample user."],
            "prod_status": prod_status, "cwe": 639, "source_item": BOOKMARK_ITEM,
            "endpoints": [{"protocol": "https", "host": "api.acme.example.test", "path": "toy/bookmarks/red"}],
        }), encoding="utf-8")
        isolated_dast.run("set-finding", run_id, "--file", str(finding))
        isolated_dast.run("report", run_id)
    isolated_dast.run("triage", "refresh")

    runtime = isolated_dast.load_runtime()
    conn = runtime.open_connection()
    try:
        [row] = triage_board_mod.triage_rows(
            conn, runs_dir=runtime.layout.runs_dir, reports_dir=runtime.layout.reports_dir,
            load_spec=runtime.load_spec,
        )
    finally:
        conn.close()

    assert sorted(row["runs"]) == [RUN, OTHER_RUN]
    assert (row["wb"]["context"]["run_id"], row["wb"]["prod_status"]) == (OTHER_RUN, "prod-safe")


@pytest.mark.integration
@pytest.mark.parametrize("reported_again", [False, True])
def test_a_run_reported_by_an_earlier_engine_shows_its_status_and_no_bare_conclusion(isolated_dast, reported_again):
    """An upgrade rewrites neither the run payload nor the finding, and either may name the verdict without its
    assigned identity: the payload until the run is reported again, the finding when it was published before
    identities. The payload may also hold a conclusion that only repeats the status word."""
    _armed(isolated_dast, RUN)
    _confirmed_bookmark_read(isolated_dast, RUN)
    isolated_dast.run("reindex")
    finding = isolated_dast.root / "curated.json"
    finding.write_text(json.dumps({
        "target": TARGET, "title": BOOKMARK_ITEM, "asset": HOST, "severity": {"label": "High", "score": 8.1},
        "summary": "The toy bookmark handler returns labels owned by a different sample user.",
        "impact": ["A sample user's private bookmark label is disclosed to another sample user."],
        "prod_status": "prod-vulnerable", "cwe": 639, "source_item": BOOKMARK_ITEM,
        "endpoints": [{"protocol": "https", "host": "api.acme.example.test", "path": "toy/bookmarks/red"}],
    }), encoding="utf-8")
    isolated_dast.run("set-finding", RUN, "--file", str(finding))
    isolated_dast.run("report", RUN)
    [sidecar] = isolated_dast.reports_dir.glob(f"*/{RUN}_*.json")
    stored = isolated_dast.read_json(sidecar)
    if reported_again:
        del stored["source_verdict_id"]
    else:
        stored["asset"] = f"{HOST}/toy/bookmarks - the bookmark service"
    sidecar.write_text(json.dumps(stored), encoding="utf-8")
    run_json = isolated_dast.reports_dir / "_runs" / RUN / "run.json"
    if reported_again:
        isolated_dast.run("report", RUN)
    payload = isolated_dast.read_json(run_json)
    for verdict in payload["verdicts"]:
        if not reported_again:
            del verdict["prod_status"], verdict["verdict_id"]
        verdict["decision"]["conclusion"] = "vuln"
    run_json.write_text(json.dumps(payload), encoding="utf-8")
    isolated_dast.run("triage", "refresh")

    runtime = isolated_dast.load_runtime()
    conn = runtime.open_connection()
    try:
        [row] = triage_board_mod.triage_rows(
            conn, runs_dir=runtime.layout.runs_dir, reports_dir=runtime.layout.reports_dir,
            load_spec=runtime.load_spec,
        )
    finally:
        conn.close()

    assert row["wb"]["prod_status"] == "prod-vulnerable"
    assert row["wb"]["decision"]["summary"] and "conclusion" not in row["wb"]["decision"]


@pytest.mark.integration
def test_a_board_row_keeps_the_white_box_trace_of_the_run_it_belongs_to(isolated_dast):
    """The decision-trace deep link is what a reviewer opens a board row for.

    A row's program comes from the RUN, and the white-box match is made once per run rather than per
    verdict. A resolution that answers for no run empties every deep link while the board still renders a
    full page, so the failure is invisible unless a row's trace is asserted.
    """
    _armed(isolated_dast, RUN)
    _confirmed_bookmark_read(isolated_dast, RUN)
    isolated_dast.run("reindex")

    finding = isolated_dast.root / "curated.json"
    finding.write_text(json.dumps({
        "target": TARGET,
        "title": BOOKMARK_ITEM,
        "asset": HOST,
        "severity": {"label": "High", "score": 8.1},
        "summary": "The toy bookmark handler returns labels owned by a different sample user.",
        "impact": ["A sample user's private bookmark label is disclosed to another sample user."],
        "prod_status": "prod-not-validated",
        "cwe": 639,
        "endpoints": [{"protocol": "https", "host": "api.acme.example.test", "path": "toy/bookmarks/red"}],
        "source_item": BOOKMARK_ITEM,
    }), encoding="utf-8")
    isolated_dast.run("set-finding", RUN, "--file", str(finding))
    isolated_dast.run("report", RUN)
    isolated_dast.run("triage", "refresh")

    runtime = isolated_dast.load_runtime()
    conn = runtime.open_connection()
    try:
        rows = triage_board_mod.triage_rows(
            conn,
            runs_dir=runtime.layout.runs_dir,
            reports_dir=runtime.layout.reports_dir,
            load_spec=runtime.load_spec,
        )
    finally:
        conn.close()

    assert [row["title"] for row in rows] == [BOOKMARK_ITEM]
    [row] = rows
    assert row["program"] == PROGRAM
    assert row["wb"], "the board row kept no white-box trace"
    context = row["wb"]["context"]
    assert context["run_id"] == RUN, f"the row's trace came from {context['run_id']!r}, not its run"
    assert context["program"] == PROGRAM, f"the trace was matched under program {context['program']!r}"
    assert row["wb"]["decision"], "the matched verdict carries no decision trace to deep-link"
    assert row["wb"]["prod_status"] == "prod-not-validated", "the board does not show the published status"
    run_json = isolated_dast.read_json(isolated_dast.reports_dir / "_runs" / RUN / "run.json")
    assert [verdict["prod_status"] for verdict in run_json["verdicts"]] == ["prod-not-validated"], \
        "the run report does not show the published status"
