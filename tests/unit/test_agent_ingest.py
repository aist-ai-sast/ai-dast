"""Whether a subagent's commands reach the run they were issued for.

A DAST run spreads its work over subagents, and each one's Bash calls are the evidence its verdicts rest on.
`ingest-agents` copies those calls out of the subagent transcripts into the run's `activity.jsonl` and its
`evidence/auto/` tree, which `R13` makes the audit's ground truth.

Every failure on this path is a silent zero. `ingest_transcript` returns 0 when it cannot find the run folder,
and `cmd_audit` wraps ingestion in a bare `except`. So a wrong run-folder address does not raise — it produces
a run whose subagent commands are simply absent, and an audit that then downgrades every subagent-recorded
verdict to `UNVERIFIED` with no error anywhere to say why. These cases drive the CLI, so they cover the address
the engine passes in as well as the one the module composes.
"""

import io
import json
import os
from pathlib import Path

import pytest
from dastlib import run_folder
from dastlib.findings import agent_ingest as agent_ingest_mod
from dastlib.run import activity_writer as activity_writer_mod, session_registry as session_registry_mod

RUN_ID = "2026-08-20_prod_deep_ingest-web"

INGEST_TARGET = """\
name: ingest-web
description: A web target whose run receives subagent evidence.
component_type: spa-frontend
product_family: ingest
environments:
  default_tier: prod
  prod: {rules: read-only, addresses: {web: "https://ingest.example.test"}}
auth:
  methods:
    - {id: form-login, type: form}
  accounts:
    - {ref: ingest-user, role: "standard user"}
schema_urls: {}
assets:
  - id: web
    required_checks:
      - {id: AUTHN, skill: auth, scope: "login/session handling"}
"""


def _armed_run(isolated_dast) -> Path:
    """A run armed the way an operator arms one, so ingestion meets the folder the engine created."""
    isolated_dast.add_target("ingest-web", INGEST_TARGET)
    return isolated_dast.arm(RUN_ID, "ingest-web")


def _subagent_transcript(directory: Path, agent: str, command: str, output: str, **result) -> Path:
    """A subagent transcript in the shape the parser reads: a `tool_use` Bash call and its `tool_result`."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"agent-{agent}.jsonl"
    tool_use_id = f"toolu_{agent}"
    rows = [
        {
            "timestamp": "2026-06-22T10:00:00",
            "message": {
                "content": [
                    {"type": "tool_use", "id": tool_use_id, "name": "Bash", "input": {"command": command}}
                ]
            },
        },
        {
            "timestamp": "2026-06-22T10:00:01",
            "message": {
                "content": [
                    {"type": "tool_result", "tool_use_id": tool_use_id, "content": output, **result}
                ]
            },
        },
    ]
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return path


def _session_layout(tmp_path: Path, session: str = "session"):
    """The `~/.claude/projects/<proj>/<session>.jsonl` + `<session>/subagents/` pair the pointer implies."""
    transcript = tmp_path / f"{session}.jsonl"
    transcript.write_text("", encoding="utf-8")
    return transcript, tmp_path / session / "subagents"


def _activity_records(run_dir: Path):
    log = run_dir / "activity.jsonl"
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_session_attribution_uses_runner_registered_identity_without_parsing_a_prompt(tmp_path):
    runs_dir = tmp_path / "runs"
    run_id = "run-typed-attribution"
    (runs_dir / run_id).mkdir(parents=True)
    session_registry_mod.register(
        str(runs_dir),
        run_id,
        session_id="job-session",
        facts=session_registry_mod.SessionUpdate(
            job_id="row-floor-auth",
            attempt=2,
            phase="6",
            agent_type="dast-check-runner",
        ),
    )

    attribution = session_registry_mod.attribution(
        str(runs_dir), run_id, session_id="job-session", agent_id="nested-agent")

    assert attribution == session_registry_mod.SessionAttribution(
        job_id="row-floor-auth", attempt=2, phase="6")


@pytest.mark.integration
def test_the_subagent_stop_hook_attributes_the_finished_agent_and_ingests_its_commands(
    isolated_dast, tmp_path, monkeypatch,
):
    """The installed `SubagentStop` entry point, driven as the harness drives it.

    `ingest-agents` is the backfill; this hook is the live path, and it is the only one that knows a
    subagent finished. Its entry point names any exception on stderr and still exits 0, so if its
    registry write or its ingest call stops happening the run holds no record of that agent's commands
    and the audit downgrades every verdict resting on them.

    The agent's row is already open when the hook fires, because the PostToolUse hook opened it on an
    earlier attempt — which is the case the hook's own attribution lookup exists for. A row inherits
    its parent's attempt at the moment it is created, and only this hook moves it forward.

    `job_id` is not asserted here. The hook does state it, but the row inherited the same value when it
    was opened, so blanking the hook's write leaves the assertion passing. The inheritance itself is
    `test_session_registry.py::test_a_new_agent_row_carries_the_job_its_parent_session_is_serving`.
    """
    import activity_logger_subagent
    from dastlib.layout import resolve_project_layout

    run_dir = _armed_run(isolated_dast)
    runs_dir = str(run_dir.parent)
    parent_transcript, subagents_dir = _session_layout(tmp_path)
    session_registry_mod.register(
        runs_dir,
        RUN_ID,
        session_id="session",
        facts=session_registry_mod.SessionUpdate(
            transcript=str(parent_transcript), job_id="row-floor-auth", attempt=1, phase="3"),
    )
    session_registry_mod.register(
        runs_dir, RUN_ID, session_id="session", agent_id="xyz",
        facts=session_registry_mod.SessionUpdate(),
    )
    session_registry_mod.register(
        runs_dir,
        RUN_ID,
        session_id="session",
        facts=session_registry_mod.SessionUpdate(attempt=2, phase="6"),
    )
    agent_transcript = _subagent_transcript(
        subagents_dir, "xyz", "curl -sS https://fixture.example.invalid/login", "HTTP/1.1 401")
    payload = {
        "hook_event_name": "SubagentStop",
        "session_id": "session",
        "agent_id": "xyz",
        "agent_type": "dast-check-runner",
        "agent_transcript_path": str(agent_transcript),
        "task_description": "probe the login endpoint",
    }
    monkeypatch.setattr(
        activity_logger_subagent, "_LAYOUT", resolve_project_layout(isolated_dast.env))
    monkeypatch.setattr(
        activity_logger_subagent, "current_run", lambda _session_id="": RUN_ID)
    monkeypatch.setattr(
        activity_logger_subagent.sys, "stdin", io.StringIO(json.dumps(payload)))

    before = len(_activity_records(run_dir))
    activity_logger_subagent.main()

    row = session_registry_mod.lookup(runs_dir, RUN_ID, session_id="session", agent_id="xyz")
    assert row is not None, "the hook registered nothing for the agent that just finished"
    assert (row.agent_type, row.transcript, row.task) == (
        "dast-check-runner", str(agent_transcript), "probe the login endpoint")
    assert (row.attempt, row.phase) == (2, "6"), (
        "the agent's row still cites the attempt it inherited when it was created, so its commands "
        "are filed against work that has already been superseded"
    )
    records = _activity_records(run_dir)
    assert len(records) == before + 1
    assert "fixture.example.invalid/login" in records[-1]["command"]
    assert records[-1]["agent"] == "xyz"


def test_the_hook_locates_a_child_transcript_the_payload_did_not_name(isolated_dast, tmp_path, monkeypatch):
    """A `SubagentStop` payload carrying only the PARENT transcript still has to reach the child's, or
    that subagent's commands never enter the run log.

    What makes this worth its own case: a path this fallback gets wrong now carries an `agent_id`, so
    it is filed as a transcript the platform never wrote — and the audit passes, saying the spawn
    logged no command, about a subagent that ran.
    """
    import activity_logger_subagent
    from dastlib.layout import resolve_project_layout

    run_dir = _armed_run(isolated_dast)
    runs_dir = str(run_dir.parent)
    parent_transcript, subagents_dir = _session_layout(tmp_path)
    session_registry_mod.register(
        runs_dir, RUN_ID, session_id="session",
        facts=session_registry_mod.SessionUpdate(transcript=str(parent_transcript)),
    )
    agent_transcript = _subagent_transcript(
        subagents_dir, "derived", "curl -sS https://fixture.example.invalid/derived", "HTTP/1.1 204")
    monkeypatch.setattr(
        activity_logger_subagent, "_LAYOUT", resolve_project_layout(isolated_dast.env))
    monkeypatch.setattr(
        activity_logger_subagent, "current_run", lambda _session_id="": RUN_ID)
    monkeypatch.setattr(activity_logger_subagent.sys, "stdin", io.StringIO(json.dumps({
        "hook_event_name": "SubagentStop",
        "session_id": "session",
        "agent_id": "derived",
        "agent_type": "dast-check-runner",
        # No `agent_transcript_path`: the parent's path plus the agent id is all the hook gets.
        "transcript_path": str(parent_transcript),
    })))

    before = len(_activity_records(run_dir))
    activity_logger_subagent.main()

    row = session_registry_mod.lookup(runs_dir, RUN_ID, session_id="session", agent_id="derived")
    assert row is not None, "the hook registered nothing for the agent that just finished"
    assert (row.transcript, row.transcript_unwritten) == (str(agent_transcript), ""), (
        "the composed path was filed as one the platform never wrote, so the audit will report this "
        "agent as having logged no command"
    )
    records = _activity_records(run_dir)
    assert len(records) == before + 1
    assert "fixture.example.invalid/derived" in records[-1]["command"]


@pytest.mark.integration
def test_a_subagents_commands_reach_the_run_they_were_issued_for(isolated_dast, tmp_path):
    """The run's activity log gains the subagent's command, and the evidence file it points at exists.

    This is the whole point of the path: without it the run holds no record that the command was ever run,
    so nothing in the audit can cite it.
    """
    run_dir = _armed_run(isolated_dast)
    transcript, subagents_dir = _session_layout(tmp_path)
    session_registry_mod.register(
        str(run_dir.parent),
        RUN_ID,
        session_id="session",
        facts=session_registry_mod.SessionUpdate(
            transcript=str(transcript),
            job_id="row-floor-auth",
            attempt=2,
            phase="6",
        ),
    )
    _subagent_transcript(subagents_dir, "abc", "curl -sS https://fixture.example.invalid/health",
                         "HTTP/1.1 200 OK", is_error=True)

    before = len(_activity_records(run_dir))
    result = isolated_dast.run("ingest-agents", RUN_ID)

    assert "1 entr" in result.stdout and "1 subagent transcript" in result.stdout, (
        f"the ingest reported nothing it did: {result.stdout!r}"
    )
    records = _activity_records(run_dir)
    assert len(records) == before + 1, "the subagent's command did not reach the run's activity log"

    appended = records[-1]
    assert appended["agent"] == "abc"
    assert (appended["session"], appended["job_id"], appended["attempt"], appended["phase"]) == (
        "session", "row-floor-auth", 2, "6")
    assert "fixture.example.invalid/health" in appended["command"]
    assert appended["failed"] is True, "the platform marked the call as failed and the row does not say so"
    evidence = run_dir / appended["evidence_file"]
    assert evidence.is_file(), (
        f"the log points at {appended['evidence_file']}, which was not written"
    )
    assert "HTTP/1.1 200 OK" in evidence.read_text(encoding="utf-8"), (
        "the evidence file holds no response, so the record cites nothing"
    )


@pytest.mark.integration
def test_ingesting_twice_does_not_duplicate_a_subagents_evidence(isolated_dast, tmp_path):
    """Re-running the backfill is safe, which is what lets the audit call it as a safety net.

    `cmd_audit` ingests on every audit. If that appended each time, a run's evidence would grow a copy per
    audit and the seq numbers a finding's steps cite would stop meaning one command.
    """
    run_dir = _armed_run(isolated_dast)
    transcript, subagents_dir = _session_layout(tmp_path)
    session_registry_mod.register(
        str(run_dir.parent),
        RUN_ID,
        session_id="session",
        facts=session_registry_mod.SessionUpdate(transcript=str(transcript)),
    )
    _subagent_transcript(subagents_dir, "abc", "nmap -sV fixture.example.invalid", "22/tcp open ssh")

    isolated_dast.run("ingest-agents", RUN_ID)
    after_first = _activity_records(run_dir)
    second = isolated_dast.run("ingest-agents", RUN_ID)

    assert _activity_records(run_dir) == after_first, "the second ingest duplicated the subagent's commands"
    assert "0 entr" in second.stdout, f"the second ingest claimed to append something: {second.stdout!r}"


@pytest.mark.integration
def test_a_corrupt_transcript_is_handed_to_an_operator_and_does_not_stop_the_others(isolated_dast, tmp_path):
    """A row the reader cannot parse before the end of the file is corruption, not a truncated tail.

    Two things have to hold at once. The session cannot be written off as
    "no Bash calls" — its commands are then missing from the trail and the audit downgrades the
    verdicts resting on them with nothing saying why — and it cannot take the rest of the run with
    it, because one unreadable file would leave every later session unreconciled.
    """
    run_dir = _armed_run(isolated_dast)
    corrupt = _subagent_transcript(tmp_path / "corrupt", "broken", "echo first", "first ok")
    corrupt.write_text(
        corrupt.read_text(encoding="utf-8").replace("\n", "\n{ this is not json\n", 1), encoding="utf-8")
    intact = _subagent_transcript(tmp_path / "intact", "sound", "echo second", "second ok")
    for session, path in (("broken-session", corrupt), ("sound-session", intact)):
        session_registry_mod.register(
            str(run_dir.parent),
            RUN_ID,
            session_id=session,
            facts=session_registry_mod.SessionUpdate(
                transcript=str(path),
                job_id=f"row-{session}",
                attempt=1,
                phase="6",
            ),
        )
    runtime = isolated_dast.load_runtime()

    files, entries = agent_ingest_mod.ingest_run_transcripts(runtime.layout, RUN_ID)

    assert (files, entries) == (1, 1), "the sound session did not survive the corrupt one"
    assert [row["tool_use_id"] for row in _activity_records(run_dir)] == ["toolu_sound"]
    issues = json.loads(
        (run_dir / "artifacts" / "operator-actions.json").read_text(encoding="utf-8"))["issues"]
    unreadable = [row for row in issues if row["classification"] == "evidence_corrupt"]
    assert len(unreadable) == 1, issues
    assert unreadable[0]["session_id"] == "broken-session"
    assert "TranscriptUnreadable" in unreadable[0]["error"]


@pytest.mark.integration
def test_reconciliation_includes_the_registered_top_level_session(isolated_dast, tmp_path):
    run_dir = _armed_run(isolated_dast)
    transcript = _subagent_transcript(
        tmp_path, "main", "curl -sS https://fixture.example.invalid/top-level", "top-level ok")
    session_registry_mod.register(
        str(run_dir.parent),
        RUN_ID,
        session_id="main-session",
        facts=session_registry_mod.SessionUpdate(
            transcript=str(transcript),
            job_id="row-floor-main",
            attempt=1,
            phase="6",
            agent_type="dast-job",
        ),
    )
    runtime = isolated_dast.load_runtime()

    files, entries = agent_ingest_mod.ingest_run_transcripts(runtime.layout, RUN_ID)

    assert (files, entries) == (1, 1)
    appended = _activity_records(run_dir)[-1]
    assert appended["session"] == "main-session"
    assert appended["tool_use_id"] == "toolu_main"
    assert appended["source"] == "transcript-reconciliation"


@pytest.mark.integration
def test_reconciliation_isolates_a_torn_activity_tail_before_appending(isolated_dast, tmp_path):
    run_dir = _armed_run(isolated_dast)
    activity_writer_mod.append(
        str(run_dir.parent), RUN_ID,
        activity_writer_mod.ActivityRow(ts="2026-08-20T10:00:00Z", command="echo recorded-before"),
        evidence_text="$ echo recorded-before\n\nrecorded-before",
    )
    activity = run_dir / "activity.jsonl"
    with activity.open("ab") as handle:
        handle.write(b'{"seq": 999, "command": "torn')
    transcript = _subagent_transcript(
        tmp_path, "repair", "curl -sS https://fixture.example.invalid/recovered", "recovered")
    session_registry_mod.register(
        str(run_dir.parent),
        RUN_ID,
        session_id="repair-session",
        facts=session_registry_mod.SessionUpdate(
            transcript=str(transcript),
            job_id="row-reconcile",
            attempt=2,
            phase="8",
        ),
    )
    runtime = isolated_dast.load_runtime()

    files, entries = agent_ingest_mod.ingest_run_transcripts(runtime.layout, RUN_ID)

    assert (files, entries) == (1, 1)
    records = _activity_records(run_dir)
    assert [row["seq"] for row in records] == [1, 2]
    assert records[0]["command"] == "echo recorded-before"
    tails = list((run_dir / "artifacts").glob("activity-corrupt-tail-*.txt"))
    assert len(tails) == 1
    assert '"seq": 999' in tails[0].read_text(encoding="utf-8")
    issues = json.loads((run_dir / "artifacts" / "operator-actions.json").read_text())["issues"]
    assert issues[-1]["classification"] == "evidence_corrupt"


@pytest.mark.integration
def test_a_run_with_no_subagent_transcripts_is_reported_as_none_rather_than_failing(isolated_dast):
    """A run that spawned no subagent is an ordinary outcome, not an error.

    Stated because it is also the shape every failure on this path takes — so this case pins that the zero
    is reachable legitimately, and the two above pin that it is not what a real transcript produces.
    """
    _armed_run(isolated_dast)

    result = isolated_dast.run("ingest-agents", RUN_ID)

    assert result.returncode == 0
    assert "0 entr" in result.stdout and "0 subagent transcript" in result.stdout


#: A session id the cases below pin rather than inherit. Without one, `current_run.session_id()` answers
#: `""`, `write` touches only the global pointer and `read_for_session` falls back to it — so the
#: session-scoped path these cases exist for is never taken, and they pass on code that gets it wrong.
SELFTEST_SESSION = "selftest-session"


def _in_a_session(isolated_dast, session=SELFTEST_SESSION):
    isolated_dast.env["CLAUDE_CODE_SESSION_ID"] = session
    return isolated_dast


def _without_the_durability_gate(isolated_dast):
    """The workspace with the durable push opted out, which is what the logger rows are asserted under.

    The fixture points the durable repository and its password file at paths it deliberately never
    creates, so `selftest`'s host rows report that a push from here could not complete — true, and not
    what a case about the activity logger is asking.
    """
    isolated_dast.env["DAST_REQUIRE_DURABLE"] = "0"
    return isolated_dast


@pytest.mark.integration
def test_the_hook_and_the_engine_agree_on_where_a_runs_commands_are_logged(isolated_dast):
    """`selftest` is the engine's own check that the activity hook writes where the audit reads.

    The hook runs in its own process on every command and resolves the run tree independently of the engine.
    If the two disagree, a run's commands land where no audit looks: the evidence is missing, and
    `audit_runtime` downgrades every verdict that rested on it to `UNVERIFIED` with nothing saying why. The
    check covers the whole path — the pointer the hook reads, the log it appends, the evidence file it writes,
    and that a non-Bash tool is left alone — so one command asserts all of it.
    """
    result = _without_the_durability_gate(_in_a_session(isolated_dast)).run("selftest", check=False)

    assert result.returncode == 0, (
        f"the hook and the engine disagree about where a run's commands are logged:\n{result.stdout}"
    )
    assert "[FAIL]" not in result.stdout, f"a selftest check reported FAIL:\n{result.stdout}"


@pytest.mark.integration
def test_selftest_refuses_a_host_whose_runtime_tree_this_account_cannot_read(isolated_dast):
    """Preflight rejects unreadable runtime state before the run starts.

    A directory another account created 0770 under the runtime tree fails `restic backup` — it walks the
    whole tree in one pass — and with it every durable sync the run makes. Found at the first sync, that
    costs the phases after it; found here, the run refuses to start and names the path.

    The exclude list is honoured in the same case, because ignoring it reports the healthy state as broken:
    the gateway's own `.deployment` is unreadable to this account by design and excluded by design.
    """
    if os.geteuid() == 0:
        pytest.skip("root reads a 0000 directory, so this host cannot stage the fault")
    # Pinned rather than inherited: with the soft skip exported by the box, every row passes and the
    # refusal this case is about does not happen.
    isolated_dast.env["DAST_REQUIRE_DURABLE"] = "1"
    workspace = _in_a_session(isolated_dast)
    history = Path(workspace.env["DAST_HIST"])
    (history / "runs").mkdir(parents=True, exist_ok=True)
    excluded = history / ".deployment"
    excluded.mkdir()
    excluded.chmod(0o000)

    passes = workspace.run("selftest", check=False)

    opaque = history / "runs" / "2026-08-25_stand01_deep_probe-target"
    opaque.mkdir()
    opaque.chmod(0o000)
    try:
        refuses = workspace.run("selftest", check=False)
    finally:
        opaque.chmod(0o700)
        excluded.chmod(0o700)

    assert "[PASS] durable tree readable by this process" in passes.stdout, (
        f"an excluded directory was reported as a fault:\n{passes.stdout}")
    # The other rows' pass side, on the same healthy tree: a row that fails here refuses every run on a
    # host whose push works, and nothing else asserts these two from the CLI.
    assert "[PASS] durable exclude list readable" in passes.stdout, passes.stdout
    assert "[PASS] runtime tree's own groups held by this process" in passes.stdout, passes.stdout
    assert "[FAIL] durable tree readable by this process" in refuses.stdout, (
        f"the unreadable directory was not reported:\n{refuses.stdout}")
    assert str(opaque) in refuses.stdout, (
        f"the refusal does not name the directory to fix:\n{refuses.stdout}")
    assert refuses.returncode != 0, f"the run was allowed to start:\n{refuses.stdout}"


@pytest.mark.integration
def test_running_the_diagnostic_leaves_a_live_runs_arming_exactly_as_it_was(isolated_dast):
    """A session's own run keeps collecting its commands after the diagnostic has run in it.

    The diagnostic arms a throwaway run, so it has to restore what it displaced — and the pointer is two
    files, one global and one per session, which `current_run` reads through different functions on purpose.
    Restoring the global value into the session's slot is the failure: a session that armed nothing starts
    logging every later command into a run it never armed, and a finished run gains evidence for commands
    that were never its probes. Restoring nothing where a run was armed is the mirror — the rest of that run
    is logged nowhere.

    Asserted through the pointers because that is what the hook reads: the audit's ground truth is whichever
    run they name at the moment a command finishes.
    """
    workspace = _in_a_session(isolated_dast)
    history = Path(workspace.env["DAST_HIST"])
    live_run = "2026-08-04_stand01_deep_probe-target"
    other_session_run = "2026-07-30_stand02_light_other-target"
    # The state an ordinary box is in: a global pointer from an earlier run that nothing cleared, and this
    # session holding a run of its own.
    (history / ".current_run").write_text(other_session_run, encoding="utf-8")
    (history / f".current_run.{SELFTEST_SESSION}").write_text(live_run, encoding="utf-8")

    workspace.run("selftest", check=False)

    assert (history / f".current_run.{SELFTEST_SESSION}").read_text(encoding="utf-8").strip() == live_run, (
        "the diagnostic moved this session's arming, so its later commands would be logged into another run"
    )
    assert (history / ".current_run").read_text(encoding="utf-8").strip() == other_session_run, (
        "the diagnostic changed the global pointer that engine commands resolve through"
    )


@pytest.mark.integration
def test_a_session_that_armed_nothing_is_not_armed_by_running_the_diagnostic(isolated_dast):
    """The diagnostic does not enrol its session into whatever run the box last armed.

    This is the case a one-session box never shows, and the one an operator hits: checking "is logging
    alive?" from a session with no run of its own, while a global pointer from an earlier run is still set —
    which is the normal state, since no production path clears it. If the diagnostic leaves a session pointer
    behind, every command in that session is appended to a finished run's evidence store and reaches its
    published report.
    """
    workspace = _in_a_session(isolated_dast)
    history = Path(workspace.env["DAST_HIST"])
    stale_global = "2026-07-30_stand02_light_other-target"
    (history / ".current_run").write_text(stale_global, encoding="utf-8")

    workspace.run("selftest", check=False)

    session_pointer = history / f".current_run.{SELFTEST_SESSION}"
    assert not session_pointer.exists(), (
        f"the diagnostic armed this session onto {session_pointer.read_text(encoding='utf-8').strip()!r}, "
        "a run it never armed"
    )
    assert (history / ".current_run").read_text(encoding="utf-8").strip() == stale_global


def test_a_session_with_no_transcript_of_its_own_claims_no_child(tmp_path):
    """The parent search matches a loose transcript against each registered session's children by path
    prefix. A session that names no transcript must answer with no directory at all: joined to a
    separator, a blank one is the prefix `/`, which every absolute path on the host starts with — so
    the first such session would adopt every subagent transcript of every other.
    """
    assert run_folder.subagents_dir("") == ""
    assert run_folder.subagent_transcript("", "sub-7") == ""

    parent = str(tmp_path / "session.jsonl")
    child = run_folder.subagent_transcript(parent, "sub-7")

    assert child.startswith(run_folder.subagents_dir(parent) + os.sep)
    assert run_folder.subagent_id(child) == "sub-7"
    # The parent's own transcript sits beside that directory and is not a child of it: read as one,
    # a session would ingest its own calls a second time under an agent id of "".
    assert run_folder.subagent_id(parent) == ""
