import json
import os
import socket
import sqlite3
import urllib.request

import prometheus_client.registry as prometheus_registry
from dastlib.observability import logs as logs_mod
from dastlib.triage import accounts

CAMSTACK_RUN = "2026-06-24_local_deep_camstack"

#: One curated finding, so the board has a row the server's routes can be driven against. Written through
#: `set-finding` rather than copied in as a file, because what the board reads is the sidecar the writer
#: produces and a hand-placed report would not have one.
FIXTURE_FINDING_JSON = json.dumps(
    {
        "target": "camstack",
        "title": "Fixture finding the board routes are driven against",
        "asset": "https://fixture.example.invalid",
        "severity": {"label": "High", "score": 8.1, "cvss_vector": "CVSS:3.1/AV:N/AC:L"},
        "summary": "Fixture finding for the board's own HTTP routes.",
        "impact": ["The board indexes this report."],
        "steps": [{"action": "Open the report", "request": "GET /", "meaning": "200", "from_seqs": [1]}],
        "evidence": [{"label": "Fixture", "snippet": "Exercises the board page and the set route."}],
        "prod_status": "prod-safe",
        "remediation": "None; fixture.",
        "references": ["CWE-918"],
        "cwe": 918,
        "endpoints": [{"protocol": "https", "host": "fixture.example.invalid"}],
        "source_item": "Fixture finding the board routes are driven against",
    }
)


PASSWORD = "correct horse battery staple"


def _provision(isolated_dast, username):
    """An active account holding `PASSWORD`, for a case that needs the board to admit someone.

    Every authorized route re-reads the account, so neither a pre-set session cookie nor a sign-in reaches
    anything without a row here — which is the control under review, not an obstacle to work around.
    """
    connection = sqlite3.connect(isolated_dast.db_path)
    try:
        accounts.add_user(connection, username, PASSWORD)
    finally:
        connection.close()


def test_cmd_triage_status_add_writes_export_and_board(isolated_dast):
    isolated_dast.run("init")

    result = isolated_dast.run(
        "triage",
        "status-add",
        "Ready for QA",
        "--color",
        "#123456",
        "--kind",
        "jira",
        "--open",
    )

    triage_export = isolated_dast.read_json(isolated_dast.reports_dir / "triage.json")
    triage_html = (isolated_dast.reports_dir / "triage.html").read_text(encoding="utf-8")
    status_keys = [row["key"] for row in triage_export["statuses"]]

    assert "added status 'Ready for QA' (ready_for_qa, kind=jira)" in result.stdout
    assert "ready_for_qa" in status_keys
    assert "Ready for QA" in triage_html
    assert "const ST = {}" in triage_html


def test_cmd_triage_status_add_files_the_status_after_the_ones_already_on_the_board(isolated_dast):
    """`ord` decides where a status sits on the board, and two callers take it from one function.

    Without this, `next_status_order` returning a constant passes the whole suite while every status an
    operator adds collides at one position — the seeded five are 0 to 4, so the sixth has to be 5.
    """
    isolated_dast.run("init")

    isolated_dast.run("triage", "status-add", "Ready for QA", "--kind", "jira")

    assert isolated_dast.db_rows("SELECT ord FROM triage_statuses WHERE key=?", ("ready_for_qa",)) == [(5,)]


def test_the_boards_status_endpoint_writes_one_status_and_refuses_a_repeat_of_it(isolated_dast, tmp_path):
    """The board's own route into the status vocabulary, which nothing else in the suite executes.

    Two properties, and the second is why the route cannot just call the shared writer's default: a repeated
    label has to be refused, and the row that is already there has to survive the attempt. The refusal comes
    from the primary key rather than from a `SELECT` before the write, because gunicorn serves this app with
    eight threads in one worker, so two requests naming one label can both pass a pre-write check.
    """
    isolated_dast.run("init")
    # The vocabulary is seeded by a triage command, and the deployed container runs `triage board` before
    # starting gunicorn for exactly that reason (`deployment/triage/Dockerfile`). The route is driven through a
    # test client rather than through `main()`, which is where the board's own seed call lives, so the seed has
    # to happen here or the endpoint would file the first status at position 1 instead of after the five.
    isolated_dast.run("triage", "board")
    _provision(isolated_dast, "tester")
    board = isolated_dast.load_board_module(tmp_path / "board-session-key")
    client = board.app.test_client()
    with client.session_transaction() as browser_session:
        browser_session["user"] = "tester"

    created = client.post("/api/status-add", json={"label": "Ready for QA", "color": "#123456"})

    assert created.status_code == 200
    assert isolated_dast.db_rows(
        "SELECT key,label,color,ord,open,kind FROM triage_statuses WHERE key=?", ("ready_for_qa",)
    ) == [("ready_for_qa", "Ready for QA", "#123456", 5, 1, "plain")]

    repeated = client.post("/api/status-add", json={"label": "Ready for QA", "color": "#654321"})

    assert repeated.status_code == 409
    assert isolated_dast.db_rows(
        "SELECT color FROM triage_statuses WHERE key=?", ("ready_for_qa",)
    ) == [("#123456",)]


def test_userdel_ends_an_accounts_access_to_the_board_and_userlist_shows_that_it_did(isolated_dast, tmp_path):
    """An account an operator removes can no longer sign in, and the removal is visible.

    An account created for someone who has left has to be removable and its removal visible. What `userdel`
    guarantees is not that it edits a row but that the account stops being able to ACT, and that is two
    members rather than one: a fresh sign-in is refused, AND the session the account already holds stops
    authorizing. Both are driven below, because a check that only drove the first read as protection while
    the browser that had the board open kept it.
    The row survives on purpose, so `userlist` still answers who once had access; deleting it would destroy
    that record on a table a rebuild cannot restore.
    """
    isolated_dast.run("init")
    _provision(isolated_dast, "leaver")

    board = isolated_dast.load_board_module(tmp_path / "board-session-key")
    signed_in = board.app.test_client().post(
        "/login", data={"username": "leaver", "password": PASSWORD}
    )
    assert signed_in.status_code == 302, "the account could not sign in before it was removed"

    # The session that already exists is the member a fresh sign-in never exercises: a browser holding it
    # keeps the whole report tree and the disposition route unless the account is re-read per request.
    live = board.app.test_client()
    live.post("/login", data={"username": "leaver", "password": PASSWORD})
    assert live.get("/").status_code == 200, "the account could not use the board before it was removed"

    removal = isolated_dast.run("triage", "userdel", "leaver")

    refused = board.app.test_client().post(
        "/login", data={"username": "leaver", "password": PASSWORD}
    )
    listing = isolated_dast.run("triage", "userlist")

    assert refused.status_code == 401, "a removed account could still sign in to the board"
    assert live.get("/", follow_redirects=False).status_code == 302, (
        "a session issued before the removal still reads the board"
    )
    assert live.post("/api/set", json={"fid": "anything"}).status_code == 401, (
        "a session issued before the removal still writes dispositions"
    )
    assert "deactivated" in removal.stdout
    assert "leaver" in listing.stdout and "deactivated" in listing.stdout, (
        f"the listing does not show that the account was removed: {listing.stdout!r}"
    )


def test_userdel_reports_a_removal_that_did_not_happen_rather_than_a_silent_success(isolated_dast):
    """A name that matches no active account exits non-zero and says so.

    The outcome that matters here is the one an operator acts on: told "deactivated" for a mistyped username,
    they stop, and the account they meant to close keeps working. Exit 2 and the message are what prevent that.
    """
    isolated_dast.run("init")

    result = isolated_dast.run("triage", "userdel", "nobody-by-that-name", check=False)

    assert result.returncode == 2, f"a removal that changed nothing reported success: {result!r}"
    assert "no active account named 'nobody-by-that-name'" in result.stdout


def test_the_boards_own_routes_record_a_disposition_and_render_it_back(isolated_dast, tmp_path):
    """The two routes a person uses: the page, and the disposition they set on it.

    `GET /` renders the board with the findings embedded and `POST /api/set` writes a decision, re-exports
    `triage.json` and rewrites the static page. Nothing else in the suite executes either, so the wiring
    between the server and the board — which values each call has to be given — is asserted here or nowhere.
    """
    isolated_dast.run("init")
    finding_file = tmp_path / "finding.json"
    finding_file.write_text(FIXTURE_FINDING_JSON, encoding="utf-8")
    isolated_dast.run("set-finding", CAMSTACK_RUN, "--file", str(finding_file))
    isolated_dast.run("triage", "refresh")
    finding_uid = isolated_dast.db_rows("SELECT finding_uid FROM triage_findings")[0][0]

    _provision(isolated_dast, "tester")
    board = isolated_dast.load_board_module(tmp_path / "board-session-key")
    client = board.app.test_client()
    with client.session_transaction() as browser_session:
        browser_session["user"] = "tester"

    page = client.get("/")
    recorded = client.post(
        "/api/set", json={"fid": finding_uid, "status": "risk_accepted", "note": "signed off"}
    )
    unknown = client.post("/api/set", json={"fid": "no-such-finding", "status": "risk_accepted"})
    bad_status = client.post("/api/set", json={"fid": finding_uid, "status": "not-a-status"})

    assert page.status_code == 200 and finding_uid in page.get_data(as_text=True), (
        "the board page did not render the finding it holds"
    )
    assert recorded.status_code == 200
    assert unknown.status_code == 400 and bad_status.status_code == 400
    assert isolated_dast.db_rows(
        "SELECT status, note, updated_by FROM triage WHERE finding_id=?", (finding_uid,)
    ) == [("risk_accepted", "signed off", "tester")]
    exported = isolated_dast.read_json(isolated_dast.reports_dir / "triage.json")
    assert exported["triage"][finding_uid]["status"] == "risk_accepted", (
        "the route wrote the decision but did not re-export it, so a restore would lose it"
    )
    assert "signed off" in (isolated_dast.reports_dir / "triage.html").read_text(encoding="utf-8"), (
        "the route wrote the decision but did not rewrite the static board"
    )


def test_the_board_refuses_a_password_a_person_could_guess(isolated_dast):
    """The only thing between an operator and a weak credential on a board holding every unreported finding.

    Pure functions over strings, so this needs no board and no database — which is also why nothing else in
    the suite reaches them: `password_strength_error` has exactly two references in the tree, its definition
    and the `useradd` prompt loop, and that loop cannot be driven from a subprocess. Inverting the score
    comparison, or the local `zxcvbn` import failing on a host without it, would let `triage useradd` accept
    `password1234` with everything else green.
    """
    assert accounts.password_strength_error("short") == "must be at least 12 characters"
    assert "zxcvbn score" in accounts.password_strength_error("password1234")
    assert accounts.password_strength_error("correct horse battery staple") == ""
    # The branch that decides what a stored value `add_user` did not write means. Answering True here would
    # authenticate any password against such a row.
    assert accounts.pw_check("not-a-stored-hash", "anything") is False
    assert accounts.pw_check(accounts.pw_hash("correct horse battery staple"), "wrong") is False


def test_triage_list_and_show_read_the_board_from_a_shell(isolated_dast, tmp_path):
    """The two subcommands an operator reads the board with, neither of which anything else executes.

    Both print a finding they had to fetch through the board's row builder, so a wrong match in `show` — which
    would print nothing and read as "the finding is not on the board" — and a wrong location argument in
    either arm are what this catches. `--help` and `ruff` see neither: the parser is fine and the failure is a
    run-time `TypeError`.
    """
    isolated_dast.run("init")
    finding_file = tmp_path / "finding.json"
    finding_file.write_text(FIXTURE_FINDING_JSON, encoding="utf-8")
    isolated_dast.run("set-finding", CAMSTACK_RUN, "--file", str(finding_file))
    isolated_dast.run("triage", "refresh")
    finding_uid = isolated_dast.db_rows("SELECT finding_uid FROM triage_findings")[0][0]

    listed = isolated_dast.run("triage", "list")
    shown = isolated_dast.run("triage", "show", finding_uid[:8])
    statuses = isolated_dast.run("triage", "status-list")

    assert finding_uid[:24] in listed.stdout and "1 finding(s)" in listed.stdout, (
        f"the finding did not reach `triage list`: {listed.stdout!r}"
    )
    assert finding_uid in shown.stdout, f"`triage show` matched nothing on its own uid: {shown.stdout!r}"
    assert "Fixture finding the board routes are driven against" in shown.stdout
    assert "not_reviewed" in statuses.stdout


def test_a_refused_board_sign_in_is_counted_and_recorded(isolated_dast, tmp_path):
    """A failed sign-in against the board is what a brute-force attempt looks like from outside, so it
    is a counted event rather than only a 401 nobody keeps."""
    isolated_dast.run("init")
    _provision(isolated_dast, "analyst")
    board = isolated_dast.load_board_module(tmp_path / "board-session-key")
    # Pinned to the literal, not read back from the module: `service` is what tells one stack's series
    # from the other's, and a label built from the value under test passes for any value including "".
    assert logs_mod.identity()[0] == "dast-triage"
    service, environment = logs_mod.identity()
    labels = {"service": service, "environment": environment, "surface": board.SURFACE}
    before = prometheus_registry.REGISTRY.get_sample_value("dast_auth_failures_total", labels) or 0.0

    refused = board.app.test_client().post(
        "/login", data={"username": "analyst", "password": "not-the-password"}
    )

    assert refused.status_code == 401
    assert prometheus_registry.REGISTRY.get_sample_value("dast_auth_failures_total", labels) == before + 1


def test_the_board_boots_with_a_metrics_port_and_answers_both_probes(isolated_dast, tmp_path):
    """The board's listener is the same opt-in mechanism as the gateway's, and this is the environment
    the compose file renders — so it is the only one where the board's startup path runs at all."""
    isolated_dast.run("init")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    isolated_dast.env["DAST_METRICS_PORT"] = str(port)

    isolated_dast.load_board_module(tmp_path / "board-session-key")

    with urllib.request.urlopen(f"http://127.0.0.1:{port}/livez") as response:
        assert json.loads(response.read()) == {"status": "ok"}
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/readyz") as response:
        assert json.loads(response.read()) == {"status": "ok"}
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics") as response:
        assert "dast_auth_failures_total" in response.read().decode()


def test_the_board_reports_not_ready_when_its_store_is_gone(isolated_dast, tmp_path):
    """A probe that answers "ready" for a removed database is worse than none: the readiness question is
    whether this worker can serve now, and `sqlite3.connect` would silently create the file it checks."""
    isolated_dast.run("init")
    board = isolated_dast.load_board_module(tmp_path / "board-session-key")
    assert board._is_ready()

    os.remove(board.LAYOUT.database_path)

    assert not board._is_ready()
