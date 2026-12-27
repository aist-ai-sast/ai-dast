"""The migration that re-keys a human triage decision, and the two ways it could destroy one.

`finding_uid` is derived from a finding's title, so `A109` moving the title's source moved the key, and
`_carry_dispositions_to_moved_uids` carries each status, Jira link, `dup_of` and note across. `A13` records
`triage` as the one table a rebuild cannot restore, so a wrong move here is unrecoverable — which is why
these cases exercise the guard directly rather than through a command: the collision they are about needs
two clusters whose keys meet from opposite directions, and constructing that through the CLI means solving
a fixed point over the escape-and-truncate pipeline the old reading used.
"""

import json
import sqlite3
from pathlib import Path

from dastlib.triage import board as triage, report_scanner as report_scanner_mod


def _db():
    connection = sqlite3.connect(":memory:")
    connection.execute(
        "CREATE TABLE triage (finding_id TEXT PRIMARY KEY, status TEXT, jira TEXT, dup_of TEXT, note TEXT,"
        " updated_by TEXT, updated_at TEXT)"
    )
    return connection


def _cluster(program, current_title, legacy_title=""):
    report = triage.ScannedFindingReport(
        program=program,
        severity="High",
        title=current_title,
        relative_path=f"{program}/report.html",
        filename="report.html",
        normalized_title=triage.norm_title(current_title),
        legacy_normalized_title=triage.norm_title(legacy_title) if legacy_title else "",
    )
    return triage.FindingReportCluster(
        program=program,
        normalized_title=triage.norm_title(current_title),
        reports=[report],
        representative_report=report,
    )


def _decide(connection, uid, status, note=""):
    connection.execute(
        "INSERT INTO triage (finding_id, status, jira, dup_of, note, updated_by, updated_at)"
        " VALUES (?,?,?,?,?,?,?)",
        (uid, status, "", "", note, "operator", "2026-08-03T00:00:00Z"),
    )


def test_siblings_with_one_label_keep_separate_board_rows_and_human_decision(tmp_path):
    """Two checks of one account input reach opposite verdicts and render reports under one title: each keeps
    its own board row, and a decision filed under the shared title is not guessed onto either."""
    from dastlib.domain.check_result_models import RecordedCheckResults

    run_id = "run-sibling-verdicts"
    program = tmp_path / "example"
    program.mkdir()
    records = [
        {"target": "https://stand.example.test", "item": "cp-admin@fixture", "status": "vuln",
         "evidence_seqs": "4100,4102", "check_id": "agent-first-question"},
        {"target": "https://stand.example.test", "item": "cp-admin@fixture", "status": "safe",
         "evidence_seqs": "4883,4886", "check_id": "agent-second-question"},
    ]
    indexed = []
    for index, row in enumerate(records):
        identity = RecordedCheckResults.from_list([row]).rows[0].identity
        base = program / f"{run_id}_{index}"
        base.with_suffix(".html").write_text("<h1>One shared title</h1>")
        base.with_suffix(".json").write_text(json.dumps({
            "title": "One shared title", "source_item": row["item"], "source_verdict_id": identity,
            "finding_key": f"question-{index}", "asset": row["target"],
        }))
        indexed.append(triage.CheckResultIndexRow(run_id, "example", triage.norm_title(row["item"]),
                                                  row["status"], identity))
    clusters = report_scanner_mod.cluster_report_rows(report_scanner_mod.scan_finding_reports(str(tmp_path)))
    assert len(clusters) == 2
    board_rows = []
    for cluster in clusters:
        verdict, runs = triage._cluster_verdict_and_runs(cluster, indexed, [run_id])
        board_rows.append(triage._cluster_row(cluster, verdict, runs))
    assert len({row[0] for row in board_rows}) == 2
    assert sorted(row[6] for row in board_rows) == ["safe", "vuln"]
    connection = _db()
    old_uid = triage._finding_uid("example", triage.norm_title("One shared title"))
    _decide(connection, old_uid, "risk_accepted", "Do not guess which sibling was reviewed")
    moved, skipped = triage._carry_dispositions_to_moved_uids(connection, clusters)
    assert moved == 0 and len(skipped) == 2
    assert connection.execute("SELECT status FROM triage WHERE finding_id=?", (old_uid,)).fetchone() == (
        "risk_accepted",
    )


def test_a_carry_never_takes_a_decision_that_is_another_findings_current_key():
    """A live finding keeps its judgement when another finding's old key happens to equal its new one.

    Reachable because the two titles meet from opposite directions: an older report whose rendered title
    already WAS the truncated form is keyed under that title, and it is exactly what a newer report's
    legacy key normalises to. Without the guard the newer cluster reads the older finding's row, files it
    against itself and deletes it — a live finding silently loses a sign-off, and a finding nobody judged
    displays one.
    """
    connection = _db()
    older = _cluster("camstack", "SSRF in the report proxy")
    newer = _cluster("camstack", "SSRF in the report proxy reaching cloud metadata",
                     legacy_title="SSRF in the report proxy")
    older_uid = triage._finding_uid("camstack", older.normalized_title)
    _decide(connection, older_uid, "risk_accepted", "signed off 2026-06")

    moved, skipped = triage._carry_dispositions_to_moved_uids(connection, [older, newer])

    kept = connection.execute(
        "SELECT status, note FROM triage WHERE finding_id=?", (older_uid,)
    ).fetchone()
    assert kept == ("risk_accepted", "signed off 2026-06"), "a live finding's decision was taken from it"
    assert moved == 0 and skipped == [], (moved, skipped)


def test_a_row_recording_no_decision_does_not_block_the_carry_forever():
    """A bare `triage set` leaves `status="not_reviewed"` and nothing else; that is not a judgement.

    Treating any existing row as "already decided" makes it block the carry, and because the migration is
    idempotent-by-absence it then never retries — so the real decision under the old key stays orphaned for
    good, which is the outcome the migration exists to prevent.
    """
    connection = _db()
    cluster = _cluster("camstack", "Full curated title", legacy_title="Truncated curated")
    new_uid = triage._finding_uid("camstack", cluster.normalized_title)
    old_uid = triage._finding_uid("camstack", cluster.reports[0].legacy_normalized_title)
    _decide(connection, new_uid, "not_reviewed")
    _decide(connection, old_uid, "action_item", "escalated")

    moved, _skipped = triage._carry_dispositions_to_moved_uids(connection, [cluster])

    assert moved == 1
    assert connection.execute(
        "SELECT status, note FROM triage WHERE finding_id=?", (new_uid,)
    ).fetchone() == ("action_item", "escalated")


def test_a_real_decision_under_the_new_key_is_kept_and_the_older_one_is_left_findable():
    """The more recent human act wins, and the one it displaces is not deleted.

    Overwriting would destroy a judgement; deleting the source would too. Leaving both on the board and
    naming the pair is what lets a person reconcile them.
    """
    connection = _db()
    cluster = _cluster("camstack", "Full curated title", legacy_title="Truncated curated")
    new_uid = triage._finding_uid("camstack", cluster.normalized_title)
    old_uid = triage._finding_uid("camstack", cluster.reports[0].legacy_normalized_title)
    _decide(connection, new_uid, "action_item", "current call")
    _decide(connection, old_uid, "risk_accepted", "older call")

    moved, skipped = triage._carry_dispositions_to_moved_uids(connection, [cluster])

    assert moved == 0
    assert skipped == [(old_uid, new_uid)], "the displaced decision was not reported for reconciliation"
    assert connection.execute(
        "SELECT status FROM triage WHERE finding_id=?", (new_uid,)
    ).fetchone() == ("action_item",)
    assert connection.execute(
        "SELECT status FROM triage WHERE finding_id=?", (old_uid,)
    ).fetchone() == ("risk_accepted",), "the displaced decision was deleted instead of left findable"


def test_a_severity_the_writer_did_not_grade_is_not_ranked_as_one(tmp_path: Path):
    """A label outside the graded vocabulary reads as ungraded rather than sorting as a grade.

    The sidecar is authored by an agent, where every earlier producer of this column was a regex that could
    only emit the four graded words. `severity_rank` sorts an unrecognised label with the blanks while the
    board displays it, so a writer emitting `Med` or `Informational` reproduces the defect `A109` closed:
    a queue that cannot be ordered by the field it is ordered by.
    """
    import json

    for label, expected in (("Medium", "Medium"), ("medium", "Medium"), ("Med", ""), ("Informational", "")):
        sidecar = tmp_path / f"{label}.json"
        sidecar.write_text(
            json.dumps({"title": "A finding", "severity": {"label": label}, "source_item": "item"}),
            encoding="utf-8",
        )
        severity = triage.board_severity(triage.read_finding_sidecar(str(sidecar)))
        assert severity == expected, f"{label!r} was read as {severity!r}, expected {expected!r}"


def test_a_run_artifact_is_never_offered_as_a_findings_report_link(tmp_path: Path):
    """A verdict's report link never points at a coverage report or an evidence dump.

    `report_lookup` picks the link and asks `triage.ignored_report`, the one statement of what is not a finding.
    Without it a `coverage-report` or `verdict-evidence` file sharing three title words with the verdict could be
    offered as its report, and a triager would land on a run artifact instead of the finding's evidence.

    Reached because the naming convention `report_lookup` tries first finds nothing here: no
    `<run_id>_<slug>.html` exists, which is the state of any report tree holding hand-named reports.
    """
    from dastlib.findings import report_lookup

    program = "camstack"
    (tmp_path / program).mkdir()
    item = "SSRF in the report proxy reaching cloud metadata"
    for name in ("camstack_coverage-report_ssrf-in-the-report-proxy.html",
                 "camstack_verdict-evidence_ssrf-in-the-report-proxy.html"):
        (tmp_path / program / name).write_text(f"<html><h1>{item}</h1></html>", encoding="utf-8")

    link = report_lookup.report_href(program, report_lookup.reported_finding(
        [], str(tmp_path), program, "2026-08-03_local_deep_camstack", item))

    assert link == "", f"a run artifact was offered as this verdict's report: {link!r}"


def test_one_unreadable_sidecar_degrades_its_own_row_and_not_the_board_rebuild(tmp_path: Path):
    """A malformed sidecar costs one row's precision, never the whole refresh.

    The reader decodes through the finding models, so what it can recover is what those models tolerate: a
    malformed value costs that field and the rest of the payload survives. What is unusable is the file or the
    JSON — not one bad key — and in that case the caller falls back to the rendered report.
    """
    # Unusable as a whole: no JSON, or JSON that is not a mapping. Nothing can be recovered.
    for body in ("{", "[]"):
        sidecar = tmp_path / "finding.json"
        sidecar.write_text(body, encoding="utf-8")
        assert triage.read_finding_sidecar(str(sidecar)) is None, body

    # Usable in part — the title survives and only the malformed field is lost, which is the better outcome and
    # is asserted so a later change cannot quietly widen the first case over this one. `impact: 5` belongs here
    # rather than above: a scalar where a list belongs used to raise out of the reader and take the whole row
    # with it, and the layer's rule is that one malformed key costs that key.
    for body in (
        '{"title": "x", "severity": 7}',
        '{"title": "x", "severity_estimate": ["High"]}',
        '{"title": "x", "impact": 5}',
        # The production verdict degrades the same way the grade does: a sentence where the vocabulary
        # belongs costs that field, and the row still names the finding.
        '{"title": "x", "prod_status": "Live test environment reached; branch not exercised"}',
        '{"title": "x", "prod_status": ["prod-safe"]}',
    ):
        sidecar = tmp_path / "finding.json"
        sidecar.write_text(body, encoding="utf-8")
        stored = triage.read_finding_sidecar(str(sidecar))
        assert (stored.title, triage.board_severity(stored), stored.source_item) == ("x", "", ""), body


def test_a_stale_severity_in_a_filename_never_outranks_the_writers_grade(tmp_path: Path):
    """The grade the writer stated wins over one left behind in a report's name.

    Hand-named reports carry a severity word in the filename — `A121` records that they exist — and a
    finding re-graded after its report was named leaves that word stale. Ordering the filename above the
    sidecar would show the old grade, which is a triage queue ordered on a value nobody currently holds.
    """
    import json

    program_dir = tmp_path / "camstack"
    program_dir.mkdir()
    stale = program_dir / "camstack_critical_cvss9.8_regraded-after-the-name-was-set.html"
    stale.write_text(
        "<html><h1>Regraded after the name was set</h1><p>Critical, CVSS 3.1 base score 9.8.</p></html>",
        encoding="utf-8",
    )
    stale.with_suffix(".json").write_text(
        json.dumps({"title": "Regraded after the name was set", "severity": {"label": "Medium"}}),
        encoding="utf-8",
    )

    row = report_scanner_mod._scanned_finding_report(str(tmp_path), str(program_dir), stale.name)

    assert row.severity == "Medium", (
        f"the board graded this {row.severity!r}; the filename says Critical and the rendering says "
        "Critical, but the writer states Medium"
    )
    assert row.title == "Regraded after the name was set"


def test_a_verdict_still_gets_its_report_link_when_one_exists(tmp_path: Path):
    """The companion to the run-artifact case: excluding artifacts must not exclude findings.

    Asserting only that an artifact is refused passes for a function that refuses everything, after which
    every verdict on the board loses its link with nothing failing.
    """
    from dastlib.findings import report_lookup

    program = "camstack"
    (tmp_path / program).mkdir()
    item = "SSRF in the report proxy reaching cloud metadata"
    (tmp_path / program / "camstack_coverage-report_ssrf-in-the-report-proxy.html").write_text(
        f"<html><h1>{item}</h1></html>", encoding="utf-8"
    )
    finding = tmp_path / program / "camstack_high_cvss8.1_ssrf-in-the-report-proxy.html"
    finding.write_text(f"<html><h1>{item}</h1></html>", encoding="utf-8")

    link = report_lookup.report_href(program, report_lookup.reported_finding(
        [], str(tmp_path), program, "2026-08-03_local_deep_camstack", item))

    assert link == f"../../{program}/{finding.name}", f"the verdict's own report was not linked: {link!r}"


def test_a_hand_named_report_is_linked_by_the_verdict_it_names_not_by_shared_words(tmp_path: Path):
    """The sidecar names the verdict its report was written from, so that is what picks the link.

    Two hand-named reports in one program, neither matching the `<run_id>_<slug>` convention: one authored
    from THIS verdict, one from a different verdict whose title shares more words with it. Scoring on shared
    title tokens picks the wrong report — `A121`'s subject — and a triager following the link reads the
    wrong finding's evidence. The decoy wins the token count on purpose, so a fix that merely reorders the
    fallback would still fail here.
    """
    import json

    program = "camstack"
    program_dir = tmp_path / program
    program_dir.mkdir()
    item = "SSRF in the report proxy reaching cloud metadata"

    decoy = program_dir / "camstack_high_cvss8.1_metadata-proxy-notes.html"
    decoy.write_text("<html><h1>SSRF report proxy cloud metadata reaching</h1></html>", encoding="utf-8")
    decoy.with_suffix(".json").write_text(
        json.dumps({
            "title": "SSRF report proxy cloud metadata reaching",
            "severity": {"label": "High"},
            "source_item": "A completely different verdict",
        }),
        encoding="utf-8",
    )

    authored = program_dir / "camstack_high_cvss8.1_the-authored-writeup.html"
    authored.write_text("<html><h1>Unrelated wording entirely</h1></html>", encoding="utf-8")
    authored.with_suffix(".json").write_text(
        json.dumps({
            "title": "Unrelated wording entirely",
            "severity": {"label": "High"},
            "source_item": item,
        }),
        encoding="utf-8",
    )

    from dastlib.findings import report_lookup

    link = report_lookup.report_href(program, report_lookup.reported_finding(
        [], str(tmp_path), program, "2026-08-03_local_deep_camstack", item))

    assert link == f"../../{program}/{authored.name}", (
        f"the link came from title overlap rather than from the sidecar's source_item: {link!r}"
    )
