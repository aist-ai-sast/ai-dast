"""What the triage board shows, and what it costs when the board re-derives it from the rendering.

The report writer holds a finding's title and severity as typed fields and renders the report from them,
storing the same values in a JSON sidecar beside it. The board used to recover both by matching patterns
against that rendering — a heading for the title, a word near "cvss" for the severity — which is a second
derivation of values the first already stated. These cases assert the consequences of the two derivations
disagreeing, through the commands an operator actually runs.

The rendered reports are unaffected and stay readable on their own, without the triage server: the sidecar
is what the BOARD reads, and `<h1>` still carries the writer's full title.
"""

import json
import sqlite3

import pytest
from dastlib.triage import board as triage_board

CAMSTACK_RUN = "2026-06-24_local_deep_camstack"

#: The program these findings are filed under. Declared here rather than taken from the registry: the
#: board's whole subject is which program a report lands in, and a registry edit must not decide it.
CAMSTACK_SPEC = """\
name: camstack
description: Synthetic on-premise video product whose findings this board indexes.
component_type: api-backend
product_family: camstack
environments:
  default_tier: test
  test: {host: "https://fixture.example.invalid", rules: full}
schema_urls: {}
required_checks:
  - {id: SSRF, skill: ssrf, scope: "the report proxy"}
"""


@pytest.fixture(autouse=True)
def _camstack_registered(isolated_dast):
    """Every case here files a report against this target, so every case has it."""
    isolated_dast.add_target("camstack", CAMSTACK_SPEC)

#: A title long enough to be truncated by the old scrape, containing `->` so that its escaped form is
#: longer than its plain form. That is the mechanism: the scrape cut at 140 characters of ESCAPED HTML,
#: so where it landed depended on how many characters the title needed escaping — and the cut produced a
#: different normalised title, which produced a different `finding_uid`.
LONG_TITLE = (
    "Unauthenticated request -> internal metadata service -> instance credentials, reachable through "
    "the report proxy because the host allowlist is applied before the redirect is followed"
)

#: The uid each title was filed under before the sidecar became the authority:
#: `sha1("camstack:" + norm_title(unescape(escape(title)[:140])))[:16]`, frozen rather than derived,
#: because what it stands for is a value already written into somebody's board.
LEGACY_UID_BY_TITLE = {
    LONG_TITLE: "ad0e60af0b8e258c",
    LONG_TITLE.replace("metadata service", "metadata endpoint"): "953ffec8865a0b57",
}


def _finding_json(title, severity_label):
    return json.dumps(
        {
            "target": "camstack",
            "title": title,
            "asset": "https://fixture.example.invalid",
            "severity": {"label": severity_label, "score": 8.1, "cvss_vector": "CVSS:3.1/AV:N/AC:L"},
            "summary": "Fixture finding for the triage board's reading path.",
            "impact": ["The board indexes this report."],
            "steps": [{"action": "Open the report", "request": "GET /", "expect": "200", "from_seqs": [1]}],
            "evidence": [{"label": "Fixture", "snippet": "Exercises set-finding and triage refresh."}],
            "prod_status": "prod-safe",
            "remediation": "None; fixture.",
            "references": ["CWE-918"],
            "cwe": 918,
            "endpoints": [{"protocol": "https", "host": "fixture.example.invalid"}],
            "source_item": title,
        }
    )


def _board_row(db_path, title_fragment):
    with sqlite3.connect(db_path) as connection:
        return connection.execute(
            "SELECT finding_uid, title, severity FROM triage_findings WHERE title LIKE ?",
            ("%" + title_fragment + "%",),
        ).fetchone()


def _reopen_the_disposition_carry(db_path):
    """Put the board back in the state the carry exists for: one that predates the sidecar switch.

    The carry is a one-shot migration and closes itself once a refresh leaves nothing to reconcile,
    so a case that builds its legacy decision by hand AFTER a first refresh is building it on a
    board that has already finished migrating. Clearing the marker is what makes the decision planted below
    mean what it means in production — one filed before the title source moved.

    Through the owner rather than by spelling the row out: how finishedness is STORED is decided in one
    place, and a blanket delete here would also clear a second migration's marker the day there is one.
    """
    from dastlib.triage import board as triage_board

    with sqlite3.connect(db_path) as connection:
        triage_board.reopen_migration(connection, triage_board.DISPOSITION_CARRY)


@pytest.mark.integration
def test_a_humans_triage_decision_survives_the_board_reading_the_curated_title(isolated_dast, tmp_path):
    """A status and a note filed by a person stay attached to their finding.

    `finding_uid` is derived from the finding's title, so changing where the title comes from moves the
    uid — and a disposition filed under the old one is left behind with no error, which is a person's
    triage judgement silently lost. This case files a decision, forces the board to re-key by refreshing
    after the title source changes, and asserts the decision is still attached to a live finding.
    """
    finding_file = tmp_path / "finding.json"
    finding_file.write_text(_finding_json(LONG_TITLE, "High"), encoding="utf-8")
    isolated_dast.run("set-finding", CAMSTACK_RUN, "--file", str(finding_file))
    isolated_dast.run("triage", "refresh")

    row = _board_row(isolated_dast.db_path, "internal metadata service")
    assert row, "the curated finding did not reach the board"
    finding_uid = row[0]

    isolated_dast.run(
        "triage", "set", finding_uid, "--status", "action_item", "--note", "escalated to the platform team"
    )

    # Re-file the same decision under the uid the OLD reading would have produced, then refresh: this is
    # the state an existing board is in when the title source changes underneath it.
    report_path = next(
        path
        for path in (isolated_dast.reports_dir / "camstack").glob("*.html")
        if not path.name.endswith("_inconclusive.html")
    )
    _reopen_the_disposition_carry(isolated_dast.db_path)
    with sqlite3.connect(isolated_dast.db_path) as connection:
        connection.execute("DELETE FROM triage WHERE finding_id=?", (finding_uid,))
        connection.execute(
            "INSERT INTO triage (finding_id, status, jira, dup_of, note, updated_by, updated_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (
                _legacy_uid(isolated_dast, report_path),
                "action_item", "", "", "escalated to the platform team", "op", "t",
            ),
        )

    refresh = isolated_dast.run("triage", "refresh")
    assert "carried 1 human disposition" in refresh.stdout, (
        f"the refresh did not report the carry it performed: {refresh.stdout!r}"
    )

    with sqlite3.connect(isolated_dast.db_path) as connection:
        surviving = connection.execute(
            "SELECT status, note FROM triage WHERE finding_id=?", (finding_uid,)
        ).fetchone()
        orphans = connection.execute(
            "SELECT COUNT(*) FROM triage WHERE COALESCE(status,'')!='' AND finding_id NOT IN "
            "(SELECT finding_uid FROM triage_findings)"
        ).fetchone()[0]

    assert surviving == ("action_item", "escalated to the platform team")
    assert orphans == 0, "a human triage decision is attached to no live finding"


def _legacy_uid(isolated_dast, report_path):
    """Return the frozen pre-sidecar uid for the fixture's curated title."""
    del isolated_dast
    title = json.loads(report_path.with_suffix(".json").read_text(encoding="utf-8"))["title"]
    return LEGACY_UID_BY_TITLE[title]


@pytest.mark.integration
def test_an_inconclusive_finding_reaches_the_board_carrying_the_writers_severity_estimate(isolated_dast, tmp_path):
    """An inconclusive lead is gradeable in the queue, which is the only way a human can order it.

    `set-inconclusive-finding` stores the writer's grade in `severity_estimate`, and the report it renders
    carries no severity adjacent to "cvss" — there is no settled score to render. So the pattern-matching
    reading finds nothing and the filename carries nothing, so it cannot recover the writer's grade.

    That matters because these are exactly the leads doctrine requires to be triage-visible so a human can
    pick them up; blank grades prevent ordering by the estimated severity.
    """
    payload = {
        "target": "camstack",
        "title": "Blind SSRF reachable from the report proxy, unconfirmed without an OOB host",
        "asset": "https://fixture.example.invalid",
        "confidence": "medium",
        "severity_estimate": "Medium",
        "summary": "Source-confirmed lead that needs a callback host to settle.",
        "business_impact": ["Internal metadata reachable if confirmed."],
        "why_not_confirmed": "No out-of-band listener was available during the run.",
        "blocking_precondition": ["An OOB callback host reachable from the target"],
        "cwe": 918,
        "endpoints": [{"protocol": "https", "host": "fixture.example.invalid"}],
        "source_item": "Blind SSRF reachable from the report proxy",
    }
    finding_file = tmp_path / "inconclusive.json"
    finding_file.write_text(json.dumps(payload), encoding="utf-8")

    isolated_dast.run("set-inconclusive-finding", CAMSTACK_RUN, "--file", str(finding_file))
    isolated_dast.run("triage", "refresh")

    row = _board_row(isolated_dast.db_path, "Blind SSRF reachable from the report proxy")
    assert row, "the inconclusive finding did not reach the board"
    assert row[2] == "Medium", (
        f"the board shows {row[2]!r} for a lead the writer estimated as Medium, so the queue cannot be "
        "ordered by severity"
    )


@pytest.mark.integration
def test_a_report_with_no_sidecar_still_reaches_the_board(isolated_dast):
    """Findings predating the sidecar stay visible, so the switch drops nothing already triaged.

    The fixture report tree carries reports written before the sidecar existed. If the board only indexed
    findings with one, those would vanish from the queue — losing work rather than improving it.
    """
    reports_dir = isolated_dast.reports_dir / "camstack"
    reports_dir.mkdir(parents=True, exist_ok=True)
    legacy = reports_dir / "camstack_high_cvss8.1_legacy-finding-without-a-sidecar.html"
    legacy.write_text(
        "<html><h1>Legacy finding without a sidecar — Example-DAST report</h1>"
        "<p>High severity, CVSS 3.1 base score 8.1.</p></html>",
        encoding="utf-8",
    )
    assert not legacy.with_suffix(".json").exists()

    isolated_dast.run("triage", "refresh")

    row = _board_row(isolated_dast.db_path, "Legacy finding without a sidecar")
    assert row, "a report with no sidecar was dropped from the board"
    assert row[1] == "Legacy finding without a sidecar"
    assert row[2] == "High", f"the fallback lost the severity, showing {row[2]!r}"

    isolated_dast.run("triage", "set", row[0], "--status", "action_item", "--note", "keep this decision")
    isolated_dast.run("triage", "refresh")
    with sqlite3.connect(isolated_dast.db_path) as connection:
        assert connection.execute(
            "SELECT status, note FROM triage WHERE finding_id=?", (row[0],)
        ).fetchone() == ("action_item", "keep this decision")


@pytest.mark.integration
def test_a_legacy_report_without_a_heading_uses_its_filename(isolated_dast):
    reports_dir = isolated_dast.reports_dir / "camstack"
    reports_dir.mkdir(parents=True, exist_ok=True)
    legacy = reports_dir / "camstack_medium_cvss6.5_filename-only-finding.html"
    legacy.write_text("<html><div>truncated", encoding="utf-8")

    isolated_dast.run("triage", "refresh")

    row = _board_row(isolated_dast.db_path, "filename only finding")
    assert row
    assert row[1] == "filename only finding"
    assert row[2] == "Medium"


@pytest.mark.integration
def test_a_date_prefixed_legacy_report_uses_the_finding_part_of_its_filename(isolated_dast):
    reports_dir = isolated_dast.reports_dir / "camstack"
    reports_dir.mkdir(parents=True, exist_ok=True)
    legacy = reports_dir / "2026-08-11_run_meta_date-fallback-finding.html"
    legacy.write_text("<html><div>truncated", encoding="utf-8")

    isolated_dast.run("triage", "refresh")

    row = _board_row(isolated_dast.db_path, "date fallback finding")
    assert row
    assert row[1] == "date fallback finding"


def test_a_generic_legacy_filename_is_kept_when_it_has_no_structured_prefix(tmp_path):
    legacy = tmp_path / "legacy-filename-only.html"
    legacy.write_text("<html><div>truncated", encoding="utf-8")

    assert triage_board.report_meta(str(legacy), legacy.name) == ("legacy filename only", "")


def test_legacy_severity_is_the_grade_adjacent_to_cvss(tmp_path):
    legacy = tmp_path / "legacy.html"
    legacy.write_text("<html><h1>Critical issue</h1><p>CVSS 3.1: High</p></html>", encoding="utf-8")

    assert triage_board.report_meta(str(legacy), legacy.name) == ("Critical issue", "High")


def test_legacy_severity_preceding_a_numeric_cvss_score_is_preserved(tmp_path):
    legacy = tmp_path / "legacy.html"
    legacy.write_text("<html><h1>Critical issue</h1><p>High (8.1 / 10 CVSS)</p></html>", encoding="utf-8")

    assert triage_board.report_meta(str(legacy), legacy.name) == ("Critical issue", "High")


def test_legacy_title_keeps_the_escaped_html_cutoff_that_defined_its_uid(tmp_path):
    legacy = tmp_path / "legacy.html"
    legacy.write_text(f"<html><h1>{LONG_TITLE.replace('>', '&gt;')}</h1></html>", encoding="utf-8")

    title, _severity = triage_board.report_meta(str(legacy), legacy.name)

    assert title == (
        "Unauthenticated request -> internal metadata service -> instance credentials, reachable through "
        "the report proxy because the host allo"
    )


def test_legacy_title_parser_keeps_nested_and_void_heading_markup_compatible(tmp_path):
    legacy = tmp_path / "legacy.html"
    legacy.write_text("<html><h1>Nested <span>legacy</span><br> title &gt; target</h1></html>", encoding="utf-8")

    assert triage_board.report_meta(str(legacy), legacy.name)[0] == "Nested legacy title > target"


@pytest.mark.integration
def test_a_refresh_names_both_uids_when_it_leaves_a_decision_for_a_human_to_reconcile(isolated_dast, tmp_path):
    """When two decisions meet on one finding, the message is the only thing that says so.

    The carry keeps the more recent human act and leaves the older one where a person can still find it —
    which means nothing is lost and also that nothing draws attention to the pair unless the refresh says so.
    A defect in that message surfaces only in the rare path, on the `triage` table, which no rebuild can
    restore.
    """
    finding_file = tmp_path / "finding.json"
    finding_file.write_text(_finding_json(LONG_TITLE, "High"), encoding="utf-8")
    isolated_dast.run("set-finding", CAMSTACK_RUN, "--file", str(finding_file))
    isolated_dast.run("triage", "refresh")

    row = _board_row(isolated_dast.db_path, "internal metadata service")
    assert row, "the curated finding did not reach the board"
    current_uid = row[0]
    report_path = next(
        path
        for path in (isolated_dast.reports_dir / "camstack").glob("*.html")
        if not path.name.endswith("_inconclusive.html")
    )
    legacy_uid = _legacy_uid(isolated_dast, report_path)

    # A decision under each key: the older one under the uid the scrape produced, the current one under the
    # uid the sidecar produces.
    isolated_dast.run("triage", "set", current_uid, "--status", "action_item", "--note", "current call")
    _reopen_the_disposition_carry(isolated_dast.db_path)
    with sqlite3.connect(isolated_dast.db_path) as connection:
        connection.execute(
            "INSERT INTO triage (finding_id, status, jira, dup_of, note, updated_by, updated_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (legacy_uid, "risk_accepted", "", "", "older call", "op", "t"),
        )

    refresh = isolated_dast.run("triage", "refresh")

    assert legacy_uid in refresh.stdout and current_uid in refresh.stdout, (
        f"the refresh did not name both uids of a pair a human must reconcile: {refresh.stdout!r}"
    )
    with sqlite3.connect(isolated_dast.db_path) as connection:
        assert connection.execute(
            "SELECT status FROM triage WHERE finding_id=?", (legacy_uid,)
        ).fetchone() == ("risk_accepted",), "the displaced decision was deleted rather than left findable"

    # The pair is still outstanding, so the migration is not over: closing it here would take the only
    # thing that draws attention to the pair away before anyone has reconciled it.
    assert legacy_uid in isolated_dast.run("triage", "refresh").stdout, (
        "the refresh stopped naming a pair a human has not yet reconciled"
    )


@pytest.mark.integration
def test_the_disposition_carry_stops_once_it_has_nothing_left_to_reconcile(isolated_dast, tmp_path):
    """The re-keying migration ends; it is not standing behaviour on every refresh.

    While it runs on every refresh its collision guard erodes, because the guard excludes a uid that
    is some LIVE cluster's current key and a decision left under a REMOVED finding's uid is in no live
    cluster — so a later report whose legacy key happens to normalise the same way is handed a decision
    nobody made about it. A refresh that leaves nothing to reconcile is the point at which no decision
    remains under a superseded uid, and this asserts the board stops looking from there on.
    """
    finding_file = tmp_path / "finding.json"
    finding_file.write_text(_finding_json(LONG_TITLE, "High"), encoding="utf-8")
    isolated_dast.run("set-finding", CAMSTACK_RUN, "--file", str(finding_file))

    isolated_dast.run("triage", "refresh")

    report_path = next(
        path
        for path in (isolated_dast.reports_dir / "camstack").glob("*.html")
        if not path.name.endswith("_inconclusive.html")
    )
    legacy_uid = _legacy_uid(isolated_dast, report_path)
    with sqlite3.connect(isolated_dast.db_path) as connection:
        connection.execute(
            "INSERT INTO triage (finding_id, status, jira, dup_of, note, updated_by, updated_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (legacy_uid, "risk_accepted", "", "", "filed after the migration finished", "op", "t"),
        )

    refresh = isolated_dast.run("triage", "refresh")

    assert "carried" not in refresh.stdout, (
        f"the carry ran again after it had finished: {refresh.stdout!r}"
    )
    with sqlite3.connect(isolated_dast.db_path) as connection:
        assert connection.execute(
            "SELECT status FROM triage WHERE finding_id=?", (legacy_uid,)
        ).fetchone() == ("risk_accepted",), "a finished migration moved a decision anyway"


@pytest.mark.integration
def test_importing_an_older_export_still_re_keys_the_decisions_it_carries(isolated_dast, tmp_path):
    """An import can introduce decisions keyed the way the board keyed them before the sidecar switch.

    `triage import` writes each decision under whatever uid the export carries and never re-keys; re-keying
    is the carry's, and the carry ends once a refresh leaves nothing to reconcile. So on a board
    that has already finished migrating, replaying an archived export would strand its decisions under
    superseded uids with no message at all. The import re-opens the migration for exactly that reason.
    """
    finding_file = tmp_path / "finding.json"
    finding_file.write_text(_finding_json(LONG_TITLE, "High"), encoding="utf-8")
    isolated_dast.run("set-finding", CAMSTACK_RUN, "--file", str(finding_file))
    isolated_dast.run("triage", "refresh")
    assert isolated_dast.db_rows(
        "SELECT COUNT(*) FROM triage_migrations WHERE name='carry-dispositions-to-sidecar-uids'"
    ) == [(1,)], "the migration did not finish on a board with nothing left to carry"

    report_path = next(
        path
        for path in (isolated_dast.reports_dir / "camstack").glob("*.html")
        if not path.name.endswith("_inconclusive.html")
    )
    (isolated_dast.reports_dir / "triage.json").write_text(
        json.dumps(
            {
                "statuses": [],
                "triage": {
                    _legacy_uid(isolated_dast, report_path): {
                        "status": "risk_accepted",
                        "jira": "",
                        "dup_of": "",
                        "note": "signed off before the title source moved",
                        "updated_by": "operator",
                        "updated_at": "2026-01-01T00:00:00Z",
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    isolated_dast.run("triage", "import")
    refresh = isolated_dast.run("triage", "refresh")

    row = _board_row(isolated_dast.db_path, "internal metadata service")
    assert "carried 1 human disposition" in refresh.stdout, (
        f"the import left the migration closed, so the decision was never re-keyed: {refresh.stdout!r}"
    )
    with sqlite3.connect(isolated_dast.db_path) as connection:
        assert connection.execute(
            "SELECT status, note FROM triage WHERE finding_id=?", (row[0],)
        ).fetchone() == ("risk_accepted", "signed off before the title source moved")

    # The other outcome the re-open claims: `export | import` is the routine reconcile, and a file whose
    # every uid is already a live finding brings nothing to re-key — re-opening for it would re-enter the
    # window this migration's collision guard erodes in, for no reason.
    isolated_dast.run("triage", "export")
    isolated_dast.run("triage", "import")

    assert isolated_dast.db_rows(
        "SELECT COUNT(*) FROM triage_migrations WHERE name='carry-dispositions-to-sidecar-uids'"
    ) == [(1,)], "a routine reconcile re-opened a migration that had nothing to do"


@pytest.mark.integration
def test_a_refresh_that_saw_less_than_the_board_holds_does_not_declare_the_migration_finished(
    isolated_dast, tmp_path
):
    """Closing the carry is permanent, so it may not be decided from a view of the tree that is incomplete.

    Two ways a scan can be incomplete and neither is distinguishable from "nothing left to do" by anything
    the scan itself sees: no reports at all, and fewer than the board already indexed. Both happen while a
    restored tree is being written, and `triage_refresh` is reached by `report` and `set-inconclusive-finding`
    as well as by the operator. A decision belonging to a report that has not arrived yet would be stranded
    under its superseded uid for good, on the `triage` table, which no rebuild can restore.
    """
    isolated_dast.run("init")
    marker = (
        "SELECT COUNT(*) FROM triage_migrations WHERE name='carry-dispositions-to-sidecar-uids'"
    )

    # Member one: a scan of no reports at all.
    isolated_dast.run("triage", "refresh")
    assert isolated_dast.db_rows(marker) == [(0,)], (
        "a refresh that saw no reports declared the migration finished"
    )

    # Two findings, so the board holds more than a later partial scan will show.
    for title in (LONG_TITLE, LONG_TITLE.replace("metadata service", "metadata endpoint")):
        finding_file = tmp_path / "finding.json"
        finding_file.write_text(_finding_json(title, "High"), encoding="utf-8")
        isolated_dast.run("set-finding", CAMSTACK_RUN, "--file", str(finding_file))
    isolated_dast.run("triage", "refresh")
    assert isolated_dast.db_rows("SELECT COUNT(*) FROM triage_findings") == [(2,)]
    _reopen_the_disposition_carry(isolated_dast.db_path)

    # Member two: the tree presents a subset, as it does mid-restore. The decision below belongs to the
    # report that is missing, which is exactly what closing here would strand.
    withheld = sorted(
        path
        for path in (isolated_dast.reports_dir / "camstack").glob("*.html")
        if not path.name.endswith("_inconclusive.html")
    )[0]
    legacy_uid = _legacy_uid(isolated_dast, withheld)
    with sqlite3.connect(isolated_dast.db_path) as connection:
        connection.execute(
            "INSERT INTO triage (finding_id, status, jira, dup_of, note, updated_by, updated_at)"
            " VALUES (?,?,?,?,?,?,?)",
            (legacy_uid, "risk_accepted", "", "", "signed off", "op", "t"),
        )
    # Both the page and its sidecar are held, so what comes back is what went away. Re-deriving the sidecar
    # from a title would write the OTHER finding's, and the two reports would then normalise to one cluster —
    # the closing assertions would still pass, against a tree that is not the one this withheld from.
    held_back = {path: path.read_bytes() for path in (withheld, withheld.with_suffix(".json"))}
    for path in held_back:
        path.unlink()

    isolated_dast.run("triage", "refresh")

    assert isolated_dast.db_rows(marker) == [(0,)], (
        "a refresh that saw fewer reports than the board holds declared the migration finished"
    )

    # The tree finishes arriving, and the decision is still carried rather than stranded.
    for path, body in held_back.items():
        path.write_bytes(body)
    completed = isolated_dast.run("triage", "refresh")

    assert "carried 1 human disposition" in completed.stdout, (
        f"the decision was stranded by the incomplete scan: {completed.stdout!r}"
    )
    assert isolated_dast.db_rows("SELECT COUNT(*) FROM triage_findings") == [(2,)], (
        "the restored tree is not the tree this case withheld from"
    )
    assert isolated_dast.db_rows(marker) == [(1,)], (
        "the migration never finished once the whole tree was present"
    )
