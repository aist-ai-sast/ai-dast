import json
import os
from argparse import Namespace

import pytest
from dastlib.run import activity_writer
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow.engine_jobs import check_job
from dastlib.workflow.store import WorkflowStore

TARGET = "acme-web"
QA = "https://qa.acme.example.test"
PROD = "https://acme.example.test"
SPEC = f"""\
name: {TARGET}
description: Synthetic web target for the history queries.
component_type: spa-frontend
product_family: acme
environments:
  default_tier: qa
  qa: {{rules: full, addresses: {{web: "{QA}"}}}}
  prod: {{rules: controlled-write, addresses: {{web: "{PROD}"}}}}
auth:
  methods:
    - {{id: form-login, type: form}}
  accounts:
    - {{ref: acme-user, role: "standard user"}}
schema_urls: {{}}
assets:
  - id: web
    required_checks:
      - {{id: AUTHN, skill: auth, scope: "login/session handling"}}
      - {{id: AUTHZ, skill: idor, scope: "object access across users"}}
    explore:
      - {{id: XPL-xss, skill: xss, scope: "reflected/stored in app inputs"}}
"""
RUN_ID = "2026-08-20_qa_deep_acme-web"
LEAD_JOB = "agent-lead-forged-role"
SESSION_REASONING = "Replayed the session cookie after logout and the server answered 401 every time; " * 2
INVOICE_REASONING = "Tenant B's token read tenant A's invoice 1001 through GET /api/invoices/1001; " * 2
HEADER_REASONING = "An X-Role: admin header sent by a standard user reached the admin settings action; " * 2
#: The run's verdicts: two on planned floor rows and one on work an agent added for a lead it found.
VERDICTS = (
    {"check_id": "AUTHN", "item": "session cookie survives logout", "status": "safe",
     "hypothesis": "logout may not invalidate the session", "reasoning": SESSION_REASONING, "evidence_seqs": "1"},
    {"check_id": "AUTHZ", "item": "invoice readable across tenants", "status": "vuln",
     "hypothesis": "invoice ids are looked up without a tenant filter", "reasoning": INVOICE_REASONING,
     "evidence_seqs": "2,3"},
    {"check_id": LEAD_JOB, "item": "forged role header reaches admin", "status": "vuln",
     "hypothesis": "a proxy trusts the role header", "reasoning": HEADER_REASONING, "evidence_seqs": "4"},
)


def _armed(isolated_dast, run_id=RUN_ID):
    """A run armed against the stated spec, through `snapshot` and `plan-build`."""
    isolated_dast.run("init")
    isolated_dast.add_target(TARGET, SPEC)
    return isolated_dast.arm(run_id, TARGET, tier="qa", env_rules="full")


def _add_lead(isolated_dast, run_id, *, job_id=LEAD_JOB, scope=(QA,)):
    """Check work an agent registered for a lead, through the store that owns the ledger."""
    store = WorkflowStore(
        str(isolated_dast.history_dir / "runs"),
        project_root=isolated_dast.env["DAST_PROJ"],
        redactor=ProjectRedactor((), ()),
    )
    store.add_job(run_id, check_job(
        job_id=job_id, origin="agent", phase="6", objective="Check whether a forged role header reaches admin",
        skill="trusted-headers", inputs=["forged role header"], scope=list(scope)))


def _record(isolated_dast, run_id, *, check_id, item, status, target=QA, hypothesis="", reasoning="",
            evidence_seqs="", evidence_files=""):
    isolated_dast.run(
        "check", "--run-id", run_id, "--target", target, "--item", item, "--status", status,
        "--check-id", check_id, "--hypothesis", hypothesis, "--reasoning", reasoning,
        "--evidence-seqs", evidence_seqs, "--evidence-files", evidence_files)


def _recorded_run(isolated_dast, run_id=RUN_ID):
    """An armed run holding `VERDICTS`, each recorded through `dast check`."""
    run_dir = _armed(isolated_dast, run_id)
    _add_lead(isolated_dast, run_id)
    for verdict in VERDICTS:
        _record(isolated_dast, run_id, **verdict)
    return run_dir


@pytest.mark.integration
def test_list_command_reports_run_rows_and_open_finding_count(isolated_dast):
    _recorded_run(isolated_dast)
    isolated_dast.run("reindex")

    result = isolated_dast.run("list")

    assert "RUN_ID" in result.stdout
    row = next(line for line in result.stdout.splitlines() if line.startswith(RUN_ID))
    # The two `vuln` verdicts of `VERDICTS` are the run's open findings; the `safe` one is not.
    assert "(open/new findings: 2)" in row


@pytest.mark.integration
def test_reindex_refuses_rather_than_dropping_a_run_it_cannot_read(
    isolated_dast, monkeypatch, capsys
):
    """`reindex` REPLACES the history projection from the run folders, so a folder it cannot read is a run
    whose whole recorded history the rebuild would delete while reporting the runs it did read as a success.

    Gateway-launched runs are owned by the gateway's user, so an operator reindexing by hand meets exactly
    this. The run indexed here must still be queryable afterwards — a refusal that had already cleared the
    tables would be the same data loss with a message attached.
    """
    from dastlib.store import indexing as indexing_mod

    _recorded_run(isolated_dast)
    isolated_dast.run("reindex")
    unreadable = isolated_dast.history_dir / "runs" / "gateway-owned"
    unreadable.mkdir()
    real_access = os.access
    monkeypatch.setattr(
        indexing_mod.os,
        "access",
        lambda path, mode: False if os.fspath(path) == os.fspath(unreadable) else real_access(path, mode),
    )

    # Drive the public registry handlers in-process so the injected OS refusal also works when CI itself
    # runs as root. The real index and triage projection still execute against the workspace database.
    result = isolated_dast.load_command("reindex")(Namespace(cmd="reindex"))
    refresh = isolated_dast.load_command("triage")(
        Namespace(cmd="triage", taction="refresh")
    )
    error = capsys.readouterr().err

    assert result == 3
    assert "gateway-owned" in error
    assert refresh == 3
    assert RUN_ID in isolated_dast.run("list").stdout
    assert isolated_dast.db_rows("SELECT COUNT(*) FROM check_results WHERE run_id=?", (RUN_ID,)) == [(3,)]


@pytest.mark.integration
def test_recorded_answers_mid_run_when_nothing_has_been_indexed_yet(isolated_dast):
    """The resume this answers happens inside Phase 6, and the run's verdicts reach the history database only
    at Phase 8's `reindex` — so an answer taken from that projection reports nothing recorded for a run that
    recorded plenty, and the orchestrator relaunches every check it already ran.

    `--status` narrows. Each row comes back as what a resume decides with — its status, asset, and exact
    item lookup key. Reasoning stays out because it is report prose, while item must remain verbatim so the
    next `dast verdict` call can address the same finding without another identity path.
    """
    _recorded_run(isolated_dast)

    listing = isolated_dast.run("recorded", RUN_ID).stdout
    only_vuln = isolated_dast.run("recorded", RUN_ID, "--status", "vuln").stdout

    rows = [json.loads(line) for line in listing.splitlines() if line.startswith("{")]
    assert {(row["check_id"], row["item"], row["status"], row["target"]) for row in rows} == {
        ("AUTHN", "session cookie survives logout", "safe", QA),
        ("AUTHZ", "invoice readable across tenants", "vuln", QA),
        (LEAD_JOB, "forged role header reaches admin", "vuln", QA),
    }
    refs = {row["check_id"]: row["ref"] for row in rows}
    assert refs["AUTHN"]["kind"] == "plan" and refs["AUTHZ"]["kind"] == "plan"
    assert refs[LEAD_JOB] == {"kind": "workflow_job", "origin": "agent", "id": LEAD_JOB}
    # Reasoning prose stays out of the listing; exact item text is the public lookup value.
    for reasoning in (SESSION_REASONING, INVOICE_REASONING, HEADER_REASONING):
        assert reasoning[:80] not in listing
    vuln_rows = [json.loads(line) for line in only_vuln.splitlines() if line.startswith("{")]
    assert {row["check_id"] for row in vuln_rows} == {"AUTHZ", LEAD_JOB}


@pytest.mark.integration
def test_verdict_returns_one_finding_whole_from_the_run_that_recorded_it(isolated_dast):
    """A report is written from one finding's prose, and reaching it through `check_results.json` loads every
    other verdict's prose with it. The text must not shrink — the writer builds nearly every report field out
    of `reasoning` — so this returns the same bytes the artifact holds.

    Check ids repeat across runs by design, so the answer is scoped to the run asked about; and a run
    legitimately holds one item under two assets, which `--target` is what separates.
    """
    _recorded_run(isolated_dast)
    other_run = "2026-08-27_qa_deep_acme-web"
    _armed(isolated_dast, other_run)
    other_reasoning = "On the later run the invoice endpoint answered 403 for tenant B's token; " * 2
    _record(isolated_dast, other_run, check_id="AUTHZ", item="invoice readable across tenants", status="safe",
            reasoning=other_reasoning)

    payload = json.loads(
        isolated_dast.run("verdict", RUN_ID, "--item", "invoice readable across tenants", "--target", QA).stdout)
    missing = isolated_dast.run("verdict", RUN_ID, "--item", "NO-SUCH-ITEM", check=False)

    assert payload["reasoning"] == INVOICE_REASONING
    assert payload["hypothesis"] == "invoice ids are looked up without a tenant filter"
    assert payload["evidence_seqs"] == "2,3"
    assert payload["item"] == "invoice readable across tenants"
    for other in (SESSION_REASONING, HEADER_REASONING, other_reasoning):
        assert other[:80] not in json.dumps(payload)
    assert missing.returncode == 3


@pytest.mark.integration
def test_activity_answers_the_seqs_a_verdict_cites_without_the_rest_of_the_trail(isolated_dast):
    """A report writer turns `evidence_seqs` into repro steps, and the trail it takes them from is the whole
    run's commands — megabytes by the end of a deep run — for the handful of rows one finding cites.

    A cited row must come back with what makes it evidence: its outcome, and the handles to the stored
    output (`out_sha1`, `evidence_file`). A trail that cannot be read is refused rather than answered
    empty, because a writer that reads "no such file" as "no such command" cites nothing and cannot tell.
    """
    _armed(isolated_dast)
    runs_dir = str(isolated_dast.history_dir / "runs")
    heredoc = "cat > /tmp/probe.py <<'EOF'\n" + "print('probe the invoice endpoint')\n" * 40 + "EOF"
    trail = [
        activity_writer.ActivityRow(agent="check-runner", exit_code=0, output=f"output-{index}", command=command)
        for index, command in enumerate((
            "curl -ks https://qa.acme.example.test/login",
            heredoc,
            "curl -ks https://qa.acme.example.test/api/invoices/1001",
            "id",
        ))
    ]
    for record in trail:
        assert activity_writer.append(runs_dir, RUN_ID, record, evidence_text=f"$ {record.command}\n").appended
    # What the writer actually stored, read back from the trail it wrote. Recomputing the digest here
    # with the writer's own formula would restate `activity_writer.published()` instead of checking
    # that the query answers with the row the writer put there — the boundary a citation crosses.
    with open(os.path.join(runs_dir, RUN_ID, "activity.jsonl"), encoding="utf-8") as handle:
        stored = [json.loads(line) for line in handle if line.strip()]

    answer = isolated_dast.run("activity", RUN_ID, "--seq", "2,3")
    missing = isolated_dast.run("activity", "no-such-run", check=False)

    rows = [json.loads(line) for line in answer.stdout.splitlines()]
    assert [row["seq"] for row in rows] == [2, 3]
    assert [row["out_sha1"] for row in rows] == [row["out_sha1"] for row in stored[1:3]]
    assert [row["evidence_file"] for row in rows] == ["evidence/auto/0002.txt", "evidence/auto/0003.txt"]
    # The rows it was not asked for stay out, and so does the bulk of the one it was: the heredoc is over a
    # kilobyte of the agent's own script.
    assert len(answer.stdout) < len(heredoc)
    assert missing.returncode == 3
    # `--full` is what the report writer runs, because a repro step quotes the command verbatim and the
    # default answer clips it.
    whole = json.loads(isolated_dast.run("activity", RUN_ID, "--seq", "2", "--full").stdout)
    assert whole["command"] == heredoc
    # And the default answer for that same row carries the bound rather than the command: 300 characters
    # with the ellipsis inside them, which is what every publisher of a free-form value here does.
    clipped = json.loads(isolated_dast.run("activity", RUN_ID, "--seq", "2").stdout)
    assert len(clipped["command"]) == 300 and clipped["command"].endswith("…")
    # A `--seq` nothing parsed out of is refused: answered as "no filter" it prints the whole trail, which
    # is the dump this query exists to avoid. `evidence_seqs` is JSON, so the bracketed form still works.
    unparseable = isolated_dast.run("activity", RUN_ID, "--seq", "twelve", check=False)
    bracketed = isolated_dast.run("activity", RUN_ID, "--seq", "[2, 3]")
    assert unparseable.returncode == 3
    assert [json.loads(line)["seq"] for line in bracketed.stdout.splitlines()] == [2, 3]


@pytest.mark.integration
def test_verdict_refuses_an_address_that_names_two_rows(isolated_dast):
    """Two assets recording one item is what the recorder deliberately keeps as separate rows, so an address
    matching both is a question the command cannot answer — and answering the first would put another
    finding's prose in a report.
    """
    api = f"{QA}/api"
    _armed(isolated_dast)
    # The planned row owns the target host, the agent's lead owns its API: one item, two registered assets.
    _add_lead(isolated_dast, RUN_ID, scope=(api,))
    item = "forged role header reaches admin"
    _record(isolated_dast, RUN_ID, check_id="AUTHZ", item=item, status="vuln", target=QA)
    _record(isolated_dast, RUN_ID, check_id=LEAD_JOB, item=item, status="safe", target=api)

    ambiguous = isolated_dast.run("verdict", RUN_ID, "--item", item, check=False)
    narrowed = isolated_dast.run("verdict", RUN_ID, "--item", item, "--target", api)

    assert ambiguous.returncode == 3 and "--verdict-id" in ambiguous.stderr
    assert json.loads(narrowed.stdout)["target"] == api
    assert json.loads(narrowed.stdout)["status"] == "safe"


@pytest.mark.integration
def test_verdict_carries_prod_for_planned_and_agent_authored_findings(isolated_dast):
    """Phase 7b links both planned and agent-authored findings through their registered check ids."""
    _recorded_run(isolated_dast)
    _record(isolated_dast, RUN_ID, check_id=f"PRODVAL-{LEAD_JOB}", item="forged role header reaches admin",
            status="safe", target=PROD, evidence_seqs="7,8", evidence_files="evidence/role.txt")
    _record(isolated_dast, RUN_ID, check_id="PRODVAL-AUTHZ", item="invoice readable across tenants",
            status="vuln", target=PROD, evidence_seqs="9", evidence_files="evidence/invoice.txt")

    for_planned = json.loads(isolated_dast.run(
        "verdict", RUN_ID, "--item", "invoice readable across tenants", "--target", QA).stdout)
    for_extra = json.loads(isolated_dast.run(
        "verdict", RUN_ID, "--item", "forged role header reaches admin", "--target", QA).stdout)

    assert for_planned["prod_validation"] == {"status": "vuln", "evidence_seqs": "9"}
    assert for_extra["prod_validation"] == {"status": "safe", "evidence_seqs": "7,8"}
    assert for_planned["prod_status"] == "prod-vulnerable"
    assert for_extra["prod_status"] == "prod-safe"


@pytest.mark.integration
def test_schema_states_what_a_run_artifact_holds(isolated_dast):
    """Agents read these artifacts and had no statement of what their fields mean, so they read the engine's
    own models to find out. The schemas come from those models, so the answer cannot drift from them.
    """
    isolated_dast.run("init")

    names = isolated_dast.run("schema").stdout.split()
    verdict_schema = json.loads(isolated_dast.run("schema", "verdict").stdout)

    assert "verdict" in names and "check-plan" in names
    assert all(json.loads(isolated_dast.run("schema", name).stdout)["properties"] for name in names)
    assert verdict_schema["properties"]["reasoning"]["description"]
    # The claim the redactor's own contract forbids making: it recognises our credentials store and tokens we
    # minted, not a secret the run took off the target.
    assert "not a secret the run obtained from the target" in \
        verdict_schema["properties"]["reasoning"]["description"]


@pytest.mark.integration
def test_recorded_refuses_a_run_it_cannot_read(isolated_dast):
    """The resume relaunches whatever has no verdict, so "could not read this run" answered as "nothing
    recorded" relaunches the whole run against a live target.
    """
    isolated_dast.run("init")

    refusal = isolated_dast.run("recorded", "no-such-run", check=False)

    assert refusal.returncode == 3 and "no verdicts artifact" in refusal.stderr


@pytest.mark.integration
def test_run_files_answers_what_the_run_has_produced_without_listing_the_folder(isolated_dast):
    """The question a `ls -la runs/<id>/` was being written for — measured as what remains of the
    artifact-by-hand class once the verdicts, the plan and the trail have queries.

    Three things a step decides on: whether the artifact it owes has landed, how much is in the one it is
    about to read, and whether an artifact it must not parse by hand is flagged as having a query. A run
    folder that is not there is refused, because "the folder is absent" answered as "the run produced
    nothing" leaves a step waiting for an artifact nobody is writing.
    """
    folder = _recorded_run(isolated_dast)
    runs_dir = str(isolated_dast.history_dir / "runs")
    for command in ("curl -ks https://qa.acme.example.test/login", "id"):
        activity_writer.append(runs_dir, RUN_ID,
                               activity_writer.ActivityRow(command=command, exit_code=0),
                               evidence_text=f"$ {command}\n")
    # The artifacts a wait is actually about, as the agent that owes each one leaves it: one an agent
    # writes, one directory that fills a file per candidate, and the Phase-9 proposal/result pair. Their
    # content is the agent's; only their presence and size are what this query reports.
    (folder / "artifacts" / "verify").mkdir(parents=True)
    (folder / "artifacts" / "verify" / "cand-a.json").write_text("{}")
    (folder / "artifacts" / "verify" / "cand-b.json").write_text("{}")
    (folder / "artifacts" / "discovery.json").write_text(json.dumps([{"cve": "CVE-1"}, {"cve": "CVE-2"}]))
    (folder / "artifacts" / "runbook.json").write_text("{ truncated")
    (folder / "artifacts" / "skill-growth.json").write_text(json.dumps({
        "version": 1, "run_id": RUN_ID, "proposals": [],
    }))
    (folder / "artifacts" / "skill-growth-apply.json").write_text(json.dumps({
        "version": 1, "run_id": RUN_ID, "ok": True, "applied": [],
    }))

    listed = isolated_dast.run("run-files", RUN_ID)
    one = isolated_dast.run("run-files", RUN_ID, "--name", "activity.jsonl")
    missing = isolated_dast.run("run-files", "no-such-run", check=False)
    unknown = isolated_dast.run("run-files", RUN_ID, "--name", "no-such-artifact", check=False)

    rows = {row["artifact"]: row for row in
            (json.loads(line) for line in listed.stdout.splitlines())}
    # What the run holds, and what it does not — both are answers a step acts on.
    assert rows["check_results.json"]["present"] and rows["check_results.json"]["rows"] == 3
    assert rows["activity.jsonl"]["present"] and rows["activity.jsonl"]["rows"] == 2
    assert rows["generic-aist-report.json"]["present"] is False
    # An artifact with a query says so, so a caller does not reach for it with a shell one-liner.
    assert rows["check_results.json"]["queried"] is True
    # `decisions.json` earned its own query (`dast decision`), which is what makes the hint truthful: a deep
    # run records hundreds of traces, and a caller told there is no query opens all of them for one.
    assert rows["decisions.json"]["queried"] is True
    assert "queried" not in rows["run-state.json"]
    # A directory answers with how many files it holds; Phase-9 proposals have explicit artifact rows.
    assert rows["artifacts/verify/"]["files"] == 2
    assert rows["artifacts/skill-growth.json"]["present"] is True
    assert rows["artifacts/skill-growth-apply.json"]["present"] is True
    assert rows["artifacts/discovery.json"]["rows"] == 2
    # Present but unreadable is a third answer: a step checking that the artifact it owed has landed must
    # not read a half-written one as landed.
    assert rows["artifacts/runbook.json"]["present"] is True
    assert rows["artifacts/runbook.json"]["rows"] is None
    assert [json.loads(line)["artifact"] for line in one.stdout.splitlines()] == ["activity.jsonl"]
    assert missing.returncode == 3
    assert unknown.returncode == 3


@pytest.mark.integration
def test_every_listed_artifact_is_addressable_by_the_name_it_prints(isolated_dast, capsys):
    """`--name` is a machine-matched key: a caller narrows with a name it read out of the listing.

    A row whose printed name is not its path — `command-assets.jsonl` for a file under `artifacts/` — is a
    name the engine prints and then refuses, and the caller has no way to tell which spelling is meant.

    Every name, because the claim is over the whole listing rather than a representative; and through the
    registry handler rather than a spawn per name, because the run inventory has dozens of rows and an
    engine start costs about a second. The spawned path is what `test_run_files_answers_what_the_run_has
    _produced_without_listing_the_folder` above drives, including this command's refusals.
    """
    _recorded_run(isolated_dast)
    run_files = isolated_dast.load_command("run-files")

    def listed(name=""):
        capsys.readouterr()
        # 0, not "not 3": the command answers 3 for a name it cannot address, which is the failure this
        # case is about, and that refusal prints no row — so an unasserted status reads as an empty list.
        assert run_files(Namespace(cmd="run-files", run_id=RUN_ID, name=name)) == 0, name
        return [json.loads(line)["artifact"] for line in capsys.readouterr().out.splitlines()]

    names = listed()

    assert names
    for name in names:
        assert listed(name) == [name]
