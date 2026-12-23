import json
import re
import subprocess
import zipfile
from pathlib import Path

import pytest
from bs4 import BeautifulSoup
from dastlib import layout
from dastlib.run import activity_writer

#: The target these cases arm, and the program its spec files it under — different on purpose, so a report
#: filed by the target's name instead of its spec's family lands where no assertion looks.
TARGET = "acme-api"
PROGRAM = "acme-family"
HOST = "https://api.acme.example.test"
#: The one repository the spec declares. `snapshot` records its HEAD, which is what "what changed" diffs.
SOURCE_REPO = "acme-core"
TARGET_SPEC = f"""\
name: {TARGET}
description: Synthetic API target for the report-rendering cases.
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
sources:
  - {{repo: {SOURCE_REPO}, path: ".", role: "the API source"}}
schema_urls: {{}}
assets:
  - id: api
    required_checks:
      - {{id: AUTHZ, skill: idor, scope: "toy bookmark ownership"}}
"""
RUN = "2026-08-20_prod_deep_acme-api"
#: A later run of the SAME target, which is what gives the report a previous run to diff against.
SECOND_RUN = "2026-08-21_prod_deep_acme-api"
#: The finding's title is the item its `vuln` verdict was recorded against: `run_insights.finding_report_href`
#: links a verdict to its report by the `<run_id>_<slug>.html` convention over the verdict's own item, so a
#: finding that matches no verdict leaves every `href` in the run payload empty.
FIXTURE_FINDING_TITLE = "AUTHZ: toy bookmark labels are visible to another sample user"


def _source_repo(isolated_dast):
    """The declared repository as a git checkout under the sources root; returns its committer."""
    repo = Path(isolated_dast.env["DAST_PROJ"]) / layout.TARGET_SOURCES_DIRNAME / SOURCE_REPO
    repo.mkdir(parents=True)
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.test"]
    subprocess.run([*git, "init", "-q"], check=True)

    def commit(message):
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", message], check=True)
        return subprocess.run([*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()

    return commit


def _armed(isolated_dast, run_id):
    """`run_id` armed against `TARGET` at a first commit; returns the repo's committer and that commit."""
    isolated_dast.run("init")
    isolated_dast.add_target(TARGET, TARGET_SPEC)
    commit = _source_repo(isolated_dast)
    first_head = commit("first")
    isolated_dast.arm(run_id, TARGET)
    return commit, first_head


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _fixture_finding_json(path: Path, **overrides) -> None:
    """The curated finding every page here is rendered from, with the fields a case is about replaced."""
    _write_text(
        path,
        json.dumps(
            {
                "target": TARGET,
                "title": FIXTURE_FINDING_TITLE,
                "asset": HOST,
                "severity": {
                    "label": "High",
                    "score": 8.1,
                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:L",
                },
                "summary": "Fixture finding used to verify browser rendering of generated reports.",
                "impact": [
                    "The run bundle renders without client-side errors.",
                    "The triage board can load the curated finding report iframe.",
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
                    {
                        "label": "Fixture evidence",
                        "snippet": "This report exists to exercise browser rendering validation.",
                    }
                ],
                "prod_status": "prod-safe",
                "remediation": "Keep the report and triage templates renderable in headless Chromium.",
                "references": ["CWE-918"],
                "cwe": 918,
                "endpoints": [{"protocol": "https", "host": "fixture.example.invalid"}],
                "source_item": FIXTURE_FINDING_TITLE,
                **overrides,
            },
            indent=2,
        ),
    )


def _read_html(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _parse_html(path: Path) -> BeautifulSoup:
    return BeautifulSoup(_read_html(path), "html.parser")


def _extract_json_assignment(html: str, variable_name: str) -> dict:
    match = re.search(rf"window\.{re.escape(variable_name)}=(.*?);</script>", html, re.S)
    assert match, f"missing {variable_name} bootstrap payload"
    return json.loads(match.group(1))


def _extract_const_json(html: str, const_name: str, next_token: str) -> dict:
    match = re.search(rf"const {re.escape(const_name)} = (.*?);\n{re.escape(next_token)}", html, re.S)
    assert match, f"missing {const_name} bootstrap payload"
    return json.loads(match.group(1))


def _inline_scripts(soup: BeautifulSoup) -> list[str]:
    return [script.get_text() for script in soup.find_all("script")]


INCONCLUSIVE_TITLE = "Deserialization reachable from the worker queue, unconfirmed without a broker"


def _inconclusive_finding_json(path: Path, **overrides) -> None:
    """The inconclusive finding its pages are rendered from, with the fields a case is about replaced."""
    _write_text(
        path,
        json.dumps(
            {
                "target": TARGET,
                "title": INCONCLUSIVE_TITLE,
                "asset": "https://fixture.example.invalid/worker",
                "confidence": "medium — source-confirmed, not live-verified",
                "severity_estimate": "High",
                "summary": "worker.py calls pickle.loads() on a payload it does not own.",
                "business_impact": ["Remote code execution on the worker host if the queue is reachable."],
                "why_not_confirmed": "No broker was reachable from this run.",
                "blocking_precondition": ["A provisioned broker the worker consumes from"],
                "setup_steps": [{"action": "Stand up a broker", "expect": "It answers on 5672"}],
                "repro_steps": [{"action": "Publish a pickled payload", "expect": "The worker executes it"}],
                "citations": [
                    {
                        "file": "worker/worker.py",
                        "line": "88",
                        "function": "handle_job",
                        "snippet": "def handle_job(body):\n    return pickle.loads(body)",
                        "language": "python",
                        "why": "The payload is attacker-controlled.",
                    }
                ],
                "cwe": 502,
                "endpoints": [{
                    "protocol": "https",
                    "host": "fixture.example.invalid",
                    "path": "worker",
                }],
                "source_item": "deserialization review",
                **overrides,
            },
            indent=2,
        ),
    )


@pytest.mark.integration
def test_an_inconclusive_report_can_never_be_read_as_a_confirmed_severity(isolated_dast, tmp_path):
    """An estimate is drawn as an estimate, and what would confirm it is split from what is already known.

    These two report families sit side by side in the same program directory, and a reader triages from the
    page rather than from the filename. So the marks that separate them are the product, not decoration: an
    UNCONFIRMED badge, a severity rendered as a DASHED outline (`sev-est`) and never as the solid `sev` pill a
    settled CVSS gets, and reproduction split into the environment tier (Part A) and the vulnerability tier
    (Part B) so what still needs discovering is not blurred with what this run confirmed in source. A report
    that lost any of them would present an unverified lead as a scored finding.

    The source citation is checked for the same reason it is highlighted at generation time: it is the whole
    evidence for a finding nobody reproduced live, and it has to be readable with no JS and no network.
    """
    _armed(isolated_dast, RUN)

    finding_json = tmp_path / "inconclusive-finding.json"
    _inconclusive_finding_json(finding_json)
    isolated_dast.run("set-inconclusive-finding", RUN, "--file", str(finding_json))

    pages = sorted((isolated_dast.reports_dir / PROGRAM).glob("*_inconclusive.html"))
    assert pages, "set-inconclusive-finding rendered no report"
    report = _parse_html(pages[0])
    report_html = _read_html(pages[0])

    assert report.title.get_text() == INCONCLUSIVE_TITLE
    bar = report.find("div", {"class": "bar"})
    assert bar is not None, "the report carries no header bar"
    assert "UNCONFIRMED" in bar.get_text()

    estimate = bar.find("span", {"class": "sev-est"})
    assert estimate is not None, "the severity estimate is not drawn as an estimate"
    assert "High" in estimate.get_text()
    assert bar.find("span", {"class": "sev"}) is None, (
        "an unconfirmed finding is carrying the solid severity pill a confirmed CVSS gets"
    )
    assert report.find("span", {"class": "cvss"}) is None, "an estimate is carrying a CVSS element"
    assert "not a CVSS score" in report_html, (
        "the page does not say in words that the grade above it is an estimate rather than a score"
    )

    tiers = [tier.get_text() for tier in report.find_all("div", {"class": "tierlabel"})]
    assert len(tiers) == 2 and tiers[0].startswith("Part A") and tiers[1].startswith("Part B"), tiers

    citation = report.find("pre", {"class": "cite-snip"})
    assert citation is not None, "the source citation did not reach the report"
    assert "pickle.loads" in citation.get_text()
    assert citation.find("span", {"class": "pyg-k"}) is not None, (
        "the citation is not syntax-highlighted, so the only evidence for this finding renders as flat text"
    )


def _logged_vuln(isolated_dast, run_id, *, command, output, evidence_text, finding_name, **overrides):
    """Arm a run, log one command the way the activity hook does, record a vuln verdict citing it, and
    write the fixture finding beside it, with `overrides` replacing its fields.

    The four steps every page in this file is rendered from, in one place: four copies of them drift,
    and a case that assembles a run differently from the product asserts against a page no run produces.
    """
    _armed(isolated_dast, run_id)
    logged = activity_writer.append(
        str(isolated_dast.history_dir / "runs"), run_id,
        activity_writer.ActivityRow(
            ts="2026-08-20T10:00:00+00:00", agent="main", command=command, exit_code=0, output=output,
        ),
        evidence_text=evidence_text,
    )
    isolated_dast.run(
        "check", "--run-id", run_id, "--target", HOST, "--item", FIXTURE_FINDING_TITLE,
        "--check-id", "AUTHZ", "--status", "vuln", "--reasoning", "the fictional owner's label was returned",
        "--evidence-seqs", str(logged.seq),
    )
    finding_json = isolated_dast.root / finding_name
    _fixture_finding_json(finding_json, **overrides)
    return logged, finding_json


def _published_tree(isolated_dast):
    """One run, published: the four commands that render every page this file reads.

    Returned rather than asserted, so each page below is its own case with its own name — a failure
    then says which page broke instead of which of eighty assertions did.
    """
    logged, finding_json = _logged_vuln(
        isolated_dast, RUN,
        command="curl -s 'https://api.acme.example.test/toy/bookmarks/red'",
        output="HTTP 200",
        evidence_text="captured response body",
        finding_name="fixture-finding.json",
    )
    isolated_dast.run("reindex")
    isolated_dast.run("set-finding", RUN, "--file", str(finding_json))
    isolated_dast.run("report", RUN)
    isolated_dast.run("triage", "refresh")
    return logged, isolated_dast.reports_dir.resolve()


@pytest.mark.integration
def test_the_hub_page_carries_its_inlined_assets_and_the_runs_it_lists(isolated_dast):
    """The tree's entry page: a reader opens this one and reaches everything else from it."""
    _logged, base_dir = _published_tree(isolated_dast)
    hub_path = base_dir / "index.html"
    assert hub_path.exists(), f"missing generated HTML artifact: {hub_path}"
    hub_html = _read_html(hub_path)
    hub = _parse_html(hub_path)

    assert hub.title is not None
    assert hub.title.get_text() == "DAST — Reports"
    assert hub.find("div", {"id": "root"}) is not None
    assert "Unified DAST design tokens" in (hub.style.get_text() if hub.style else "")

    hub_scripts = _inline_scripts(hub)
    assert len(hub_scripts) >= 3
    assert len(hub_scripts[0]) > 1000
    assert "ReactDOM.createRoot" in hub_scripts[-1]
    assert "DAST — Reports" in hub_scripts[-1]

    hub_payload = _extract_json_assignment(hub_html, "__HUB__")
    assert hub_payload["runs"][0]["run_id"] == RUN
    assert (base_dir / hub_payload["programs"][PROGRAM][0]["href"]).exists()


@pytest.mark.integration
def test_the_run_page_carries_its_inlined_assets_and_its_own_payload(isolated_dast):
    """The per-run SPA and the data it boots from, which every section of the page is drawn from."""
    _logged, base_dir = _published_tree(isolated_dast)
    run_path = base_dir / "_runs" / RUN / "index.html"
    assert run_path.exists(), f"missing generated HTML artifact: {run_path}"
    run_html = _read_html(run_path)
    run = _parse_html(run_path)

    assert run.title is not None
    assert run.title.get_text() == f"DAST run {RUN}"
    assert run.find("div", {"id": "root"}) is not None
    assert "Unified DAST design tokens" in (run.style.get_text() if run.style else "")

    run_scripts = _inline_scripts(run)
    assert len(run_scripts) >= 3
    assert len(run_scripts[0]) > 1000
    assert "ReactDOM.createRoot" in run_scripts[-1]
    assert "Command log" in run_scripts[-1]
    assert "What changed" in run_scripts[-1]
    assert "Target" in run_scripts[-1]
    assert "#log/#findings/#target/#changed/#regression" in run_scripts[-1]

    run_payload = _extract_json_assignment(run_html, "__RUN__")
    assert run_payload["run_id"] == RUN
    assert run_payload["status"]["counts"]["vuln"] == 1
    assert len(run_payload["activities"]) == 1
    assert run_payload["hub_href"] == "../../index.html"


@pytest.mark.integration
def test_a_confirmed_verdict_links_to_the_report_it_was_written_up_in(isolated_dast):
    """The link from a verdict to its report — the whole point of the finding tree.

    It resolves through the `<run_id>_<slug>.html` convention over the verdict's own item, and a break
    anywhere along it shows up as a run report whose finding links go nowhere.
    """
    _logged, base_dir = _published_tree(isolated_dast)
    run_path = base_dir / "_runs" / RUN / "index.html"
    finding_pages = sorted((base_dir / PROGRAM).glob(f"{RUN}_*.html"))
    assert finding_pages, "expected curated finding report to be generated"
    finding_page = finding_pages[0]
    finding_html = _read_html(finding_page)
    finding = _parse_html(finding_page)

    assert finding.title is not None
    assert finding.title.get_text() == FIXTURE_FINDING_TITLE
    assert finding.find("h1") is not None
    assert finding.find("h1").get_text() == FIXTURE_FINDING_TITLE
    assert "Command log →" in finding_html

    finding_links = _extract_json_assignment(_read_html(run_path), "__RUN__")["status"]["findings"]
    assert finding_links, "the run payload offers no finding link for a confirmed vuln"
    linked = [link for link in finding_links if link["title"] == FIXTURE_FINDING_TITLE]
    assert linked and linked[0]["href"], f"no href for the confirmed finding: {finding_links}"
    assert (run_path.parent / linked[0]["href"]).resolve() == finding_page.resolve()


@pytest.mark.integration
def test_the_triage_board_renders_with_its_data_rather_than_a_null(isolated_dast):
    """The board is static: it carries its rows, so a reader with no engine behind them still sees them."""
    _logged, base_dir = _published_tree(isolated_dast)
    triage_path = base_dir / "triage.html"
    assert triage_path.exists(), f"missing generated HTML artifact: {triage_path}"
    triage_html = _read_html(triage_path)

    assert _parse_html(triage_path).title.get_text() == "DAST Triage"
    assert "/*DATA*/null" not in triage_html
    assert "parseHash();render();" in triage_html
    assert "iframe.rpt" in triage_html

    report_link = _extract_json_assignment(
        _read_html(base_dir / "index.html"), "__HUB__")["programs"][PROGRAM][0]["href"]
    triage_payload = _extract_const_json(triage_html, "T", "const ST = {}")
    assert triage_payload["edit"] is False
    assert len(triage_payload["findings"]) == 1
    triage_finding = triage_payload["findings"][0]
    assert triage_finding["title"] == FIXTURE_FINDING_TITLE
    assert triage_finding["report"] == report_link
    assert (base_dir / triage_finding["report"]).exists()
    assert triage_payload["runs"][0]["run_id"] == RUN


@pytest.mark.integration
def test_the_run_bundle_stands_alone_with_its_evidence_and_its_offline_archive(isolated_dast):
    """What a run is handed off as: the captured output travels with the bundle, and the archive carries
    the run report AND every finding report it links to — a zip missing the second is a handoff of the
    summary without the findings."""
    logged, base_dir = _published_tree(isolated_dast)
    bundle = base_dir / "_runs" / RUN
    report_link = _extract_json_assignment(
        _read_html(base_dir / "index.html"), "__HUB__")["programs"][PROGRAM][0]["href"]

    assert (bundle / "evidence" / "auto" / f"{logged.seq:04d}.txt").read_text(encoding="utf-8") == (
        "captured response body"
    )

    archive_path = bundle / f"{RUN}.zip"
    assert archive_path.exists(), "report wrote no offline archive"
    with zipfile.ZipFile(archive_path) as archive:
        names = set(archive.namelist())
        assert "index.html" in names, "the archive has no front page"
        assert f"_runs/{RUN}/index.html" in names
        assert report_link in names, f"the archive does not carry the finding report: {sorted(names)}"
        assert "DAST — offline archive" in archive.read("index.html").decode("utf-8")


@pytest.mark.integration
def test_the_board_serves_its_own_pages_from_the_one_template_root(isolated_dast, tmp_path):
    """The door to the evidence store renders, and it escapes the way every other page does.

    These two pages are the board's login and logout forms. They render through the engine's template
    environment rooted at `report_templates_dir`, not through Flask's own folder — so a template that
    stopped resolving under that root is `TemplateNotFound` on the only way in to a board holding every
    unreported finding, with nothing else failing. The escaping is asserted for the same reason it is
    asserted on a finding report: this is the one page whose bytes the move changed, and what it changed
    to is the spelling the rest of the project already produces.
    """
    isolated_dast.run("init")
    isolated_dast.run("triage", "board")
    board = isolated_dast.load_board_module(tmp_path / "board-session-key")
    client = board.app.test_client()

    login = client.get("/login")
    assert login.status_code == 200
    login_body = login.get_data(as_text=True)
    assert 'name="username"' in login_body and 'name="password"' in login_body

    rejected = client.post("/login", data={"username": "nobody", "password": "wrong"})
    assert rejected.status_code == 401
    assert "Invalid credentials" in rejected.get_data(as_text=True)

    with client.session_transaction() as browser_session:
        browser_session["user"] = "tester"
    logout = client.get("/logout")
    assert logout.status_code == 200
    assert "Sign out" in logout.get_data(as_text=True)

    quoted = board._page("login.html", err="""Locked "now" — it's the third try""")
    assert "&quot;now&quot;" in quoted and "it&#x27;s" in quoted, (
        "the board's own page escapes differently from every other page the engine renders"
    )


@pytest.mark.integration
def test_a_second_run_of_one_target_reports_what_changed_since_the_first(isolated_dast):
    """"What changed" is what a monthly run is read for, and it is computed only when a prior run exists.

    Every location this section resolves — the runs directory it reads both snapshots from, the target
    registry it scopes repositories by, the project root and repository map it diffs source against —
    arrives as an argument rather than off a namespace object, and only two runs of one target reach it.
    What a break costs is larger than a wrong section:
    `cmd_report` guards only `PermissionError` around the bundle write, so an exception here aborts the
    whole command and the run publishes nothing — no bundle, no hub, no board refresh.
    """
    commit, first_head = _armed(isolated_dast, RUN)
    second_head = commit("second")
    isolated_dast.arm(SECOND_RUN, TARGET)
    runs = isolated_dast.history_dir / "runs"
    # An offline snapshot captures no endpoint inventory and no response headers — both are fetched from the
    # live target, and no product writer fills them without one. They are written in the shape `snapshot`
    # leaves, one endpoint retired and one added between the runs, and one header that changed.
    for run_id, endpoints, hsts in (
        (RUN, [{"method": "GET", "path": "/toy/labels/retired"}], "max-age=0"),
        (SECOND_RUN, [{"method": "GET", "path": "/toy/labels/current"}], "max-age=31536000"),
    ):
        _write_text(runs / run_id / "snapshot" / "endpoints.json", json.dumps({"toy-catalog": endpoints}))
        _write_text(
            runs / run_id / "snapshot" / "headers.json",
            json.dumps({"api.acme.example.test": {"strict-transport-security": hsts}}),
        )
    isolated_dast.run("reindex")
    isolated_dast.run("report", SECOND_RUN)

    run_path = isolated_dast.reports_dir / "_runs" / SECOND_RUN / "index.html"
    changed = _extract_json_assignment(_read_html(run_path), "__RUN__")["changed"]

    assert changed["has_prev"] is True and changed["prev_run"] == RUN, changed
    assert changed["sources_changed"] is True, changed

    # The HEAD `snapshot` recorded for the declared repository on each run, as git reports it.
    moved = {head["repo"]: head for head in changed["source_heads"]}
    assert set(moved) == {SOURCE_REPO}, moved
    assert moved[SOURCE_REPO]["changed"] is True
    assert (moved[SOURCE_REPO]["prev"], moved[SOURCE_REPO]["cur"]) == (first_head[:12], second_head[:12])

    # Both runs are on one stand, which is what makes the live comparison meaningful — across stands the
    # report says so and diffs source alone.
    assert changed["endpoints_captured"] is True
    assert "toy-catalog GET /toy/labels/current" in changed["endpoints_added"], changed["endpoints_added"]
    assert "toy-catalog GET /toy/labels/retired" in changed["endpoints_removed"], changed["endpoints_removed"]
    assert any("strict-transport-security" in line for line in changed["mitigations"]), changed["mitigations"]
    assert not any("different stand" in note for note in changed["notes"]), changed["notes"]


@pytest.mark.integration
def test_a_step_whose_cited_evidence_cannot_be_read_says_so_on_the_page(isolated_dast):
    """A step names the activity row that proves it, and the report inlines that row's captured output.

    When the file behind it has gone, an empty response reads as a command that returned nothing — the
    opposite conclusion from the one a reader should draw — so the page names what it could not read.
    """
    run_id = "2026-08-20_prod_deep_acme-lost-evidence"
    _logged, finding_json = _logged_vuln(
        isolated_dast, run_id,
        command="curl -s http://169.254.169.254/latest/meta-data/",
        output="ami-id",
        evidence_text="ami-id\niam/security-credentials/\n",
        finding_name="lost-evidence-finding.json",
    )
    evidence_dir = isolated_dast.history_dir / "runs" / run_id / "evidence" / "auto"
    removed = sorted(evidence_dir.iterdir())
    assert removed, "the fixture recorded no evidence file, so this case would prove nothing"
    for path in removed:
        path.unlink()

    isolated_dast.run("reindex")
    isolated_dast.run("set-finding", run_id, "--file", str(finding_json))

    report = next(isolated_dast.reports_dir.glob(f"*/{run_id}_*.html"))
    page = report.read_text(encoding="utf-8")
    assert "curl -s http://169.254.169.254/latest/meta-data/" in page, \
        "the cited command did not reach the report at all"
    assert "could not be read" in page, \
        "the report drew a blank response for evidence it could not read"


@pytest.mark.integration
def test_a_finding_is_published_although_its_cited_tool_output_contains_an_emoji(isolated_dast):
    """A report embeds the tool output its steps cite, and some tools print a tick mark.

    The page is a client deliverable and carries no emoji; a third party's bytes are marked where they
    enter it, so a finding is not lost over a character its author never wrote and could not edit.
    """
    run_id = "2026-08-20_prod_deep_acme-emoji"
    _logged, finding_json = _logged_vuln(
        isolated_dast, run_id,
        command="gh auth status && echo '✓ checked'",
        output="github.com",
        evidence_text="github.com\n  ✓ Logged in to github.com account tester\n",
        finding_name="emoji-finding.json",
        # The likelier route: the author pastes the tool's own output into the finding's evidence.
        evidence=[{"label": "login state", "snippet": "\u2713 Logged in as tester"}],
    )

    # The step's cited row is read from the activity table, which this populates.
    isolated_dast.run("reindex")
    isolated_dast.run("set-finding", run_id, "--file", str(finding_json))

    report = next(isolated_dast.reports_dir.glob(f"*/{run_id}_*.html"))
    page = report.read_text(encoding="utf-8")
    assert "Logged in to github.com account tester" in page, \
        "the cited tool output did not reach the report at all"
    assert "gh auth status" in page, "the cited command did not reach the report at all"
    assert "Logged in as tester" in page, "the authored evidence snippet did not reach the report"
    assert "✓" not in page, "an emoji reached a published client deliverable"
    # Marked, not deleted: `✓` and `✗` are one emoji class here, so a page that drops them renders a
    # tool's pass line and its fail line as the same sentence.
    assert page.count("«emoji»") == 3, \
        "the cited command, the cited output and the authored snippet each must say a character was removed"
    assert "echo &#x27;«emoji» checked&#x27;" in page, "the cited command lost its tick without saying so"
    assert "«emoji» Logged in to github.com account tester" in page, \
        "the cited tool output lost its tick without saying so"
    assert "«emoji» Logged in as tester" in page, \
        "the authored snippet lost its tick without saying so"


@pytest.mark.integration
def test_a_report_renders_its_markdown_and_keeps_the_verdicts_argument_collapsed(isolated_dast):
    """A developer reads the description, impact and fix as formatted text; the verdict's own reasoning is
    there for a reviewer to open, and a URL inside prose survives rendering."""
    run_id = "2026-08-20_prod_deep_acme-markdown"
    _logged, finding_json = _logged_vuln(
        isolated_dast, run_id,
        command="curl -s http://169.254.169.254/latest/meta-data/",
        output="ami-id",
        evidence_text="ami-id\n",
        finding_name="markdown-finding.json",
        summary="Any tenant reads https://api.example.test/qa/v2 of another.\n\n**Cause.** `load()` skips <b>it</b>.",
        impact=["**Data leak.** Metadata is exposed."],
        remediation="- **Check the tenant.** Compare it first.\n- **Log it.** Record refusals.",
    )
    isolated_dast.run("set-finding", run_id, "--file", str(finding_json))

    page = _parse_html(next(isolated_dast.reports_dir.glob(f"*/{run_id}_*.html")))
    headings = [heading.get_text() for heading in page.find_all("h2")]
    sections = {heading.get_text(): heading for heading in page.find_all("h2")}

    first, cause = sections["Description"].find_next_siblings("p", limit=2)
    assert first.get_text() == "Any tenant reads https://api.example.test/qa/v2 of another."
    assert (cause.strong.get_text(), cause.code.get_text()) == ("Cause.", "load()")
    assert "<b>it</b>" in cause.get_text(), "captured markup was rendered instead of shown"
    assert sections["Impact"].find_next("li").strong.get_text() == "Data leak."
    assert len(sections["Remediation"].find_next_sibling("ul").find_all("li")) == 2
    assert headings.index("Remediation") < headings.index("Steps to reproduce")
    analysis = page.find("summary", string="▸ Full analysis for reviewers")
    assert "open" not in analysis.parent.attrs
    assert analysis.find_next_sibling("div").get_text() == "the fictional owner's label was returned"


@pytest.mark.integration
def test_an_inconclusive_report_renders_its_markdown_too(isolated_dast, tmp_path):
    _armed(isolated_dast, RUN)
    reasoning = "The payload {\"__proto__\": 1} reaches `loads`.\n# no broker answered ![x](https://a.example/x)"
    isolated_dast.run(
        "check", "--run-id", RUN, "--target", HOST, "--item", INCONCLUSIVE_TITLE,
        "--check-id", "AUTHZ", "--status", "inconclusive", "--reasoning", reasoning,
    )
    finding_json = tmp_path / "inconclusive-finding.json"
    _inconclusive_finding_json(
        finding_json,
        source_item=INCONCLUSIVE_TITLE,
        asset=HOST,
        summary="The worker unpickles what the queue hands it.\n\n**Not checked.** Nobody queued a payload.",
    )

    isolated_dast.run("set-inconclusive-finding", RUN, "--file", str(finding_json))

    page = _parse_html(sorted((isolated_dast.reports_dir / PROGRAM).glob("*_inconclusive.html"))[0])
    sections = {heading.get_text(): heading for heading in page.find_all("h2")}
    assert "Summary" not in sections
    assert sections["Description"].find_next_siblings("p", limit=2)[1].strong.get_text() == "Not checked."
    # Evidence is not Markdown: a reviewer reads the characters the check recorded, and the page loads nothing.
    assert page.find("summary", string="▸ Full analysis for reviewers").find_next_sibling("div").get_text() == reasoning
    assert page.find("img") is None
