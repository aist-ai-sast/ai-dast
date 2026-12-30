"""The engagement boundary: what the target excludes stays out, and a declared asset always stays in."""

import io
import json
import pathlib
import sys
import time
from types import SimpleNamespace

import boundary_guard
import pytest
from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import host_scope
from dastlib.domain.retest_models import RetestSubject
from dastlib.run import hook_activity, retest_planning
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow import relation_admission

from tests.conftest import write_check_plan

EXCLUDE = ["*.example.com", "help.example.org", "10.0.0.0/8", "2001:db8::/32"]
SPEC = {
    "name": "estate",
    "environments": {"default_tier": "prod", "prod": {"rules": "controlled-write", "addresses": {
        "site": "https://example.com", "admin": "https://admin.example.com"}}},
    "assets": [{"id": "site", "required_checks": [{"id": "A", "skill": "auth"}]},
               {"id": "admin", "required_checks": [{"id": "B", "skill": "idor"}]}],
    "exclude": EXCLUDE,
}
IN_SCOPE = ["https://example.com", "https://admin.example.com"]


@pytest.mark.parametrize(("target", "entry"), [
    ("https://go.example.com/api", "*.example.com"),
    ("help.example.org", "help.example.org"),
    ("10.2.3.4", "10.0.0.0/8"),
    ("http://167772161/", "10.0.0.0/8"),
    ("http://[2001:db8::1]:8080/", "2001:db8::/32"),
    ("https://admin.example.com/users", ""),
    ("https://example.com", ""),
    ("hacktricks.wiki", ""),
])
def test_exclusion_names_the_entry_and_a_declared_address_outranks_a_pattern(target, entry):
    assert host_scope.excluded(target, EXCLUDE, in_scope=IN_SCOPE) == entry


@pytest.fixture
def guarded_run(tmp_path, monkeypatch):
    """A run armed for this session, launched with `SPEC`, and a way to feed the guard one tool call."""
    runs_dir = tmp_path / "runs"
    run_id = "run-guard"
    (runs_dir / run_id).mkdir(parents=True)
    kernel_mod.jdump(run_folder.workflow_launch_spec_file(str(runs_dir), run_id), SPEC)
    kernel_mod.jdump(run_folder.workflow_launch_file(str(runs_dir), run_id),
                     {"hosts": IN_SCOPE, "engagement_assets": IN_SCOPE})
    layout = SimpleNamespace(runs_dir=str(runs_dir), history_dir=str(tmp_path), project_root=str(tmp_path),
                             database_path=str(tmp_path / "history.db"))
    monkeypatch.setattr(boundary_guard, "_LAYOUT", layout)
    monkeypatch.setattr("dastlib.secret_scrub.project_redactor", lambda *_args: ProjectRedactor((), ()))

    def call(payload, *, armed=True, capsys=None):
        monkeypatch.setattr(boundary_guard.current_run_mod, "read_for_session",
                            lambda *_args: run_id if armed else None)
        monkeypatch.setattr(boundary_guard.sys, "stdin", io.StringIO(json.dumps(payload)))
        return boundary_guard.main()

    call.runs_dir = str(runs_dir)
    call.run_id = run_id
    call.trail = runs_dir / run_id / "activity.jsonl"
    call.run_dir = runs_dir / run_id
    return call


def _decision(capsys):
    out = capsys.readouterr().out.strip()
    return json.loads(out)["hookSpecificOutput"] if out else None


def test_a_bash_call_naming_an_excluded_host_is_denied_and_recorded_as_not_run(guarded_run, capsys):
    guarded_run({"session_id": "s", "tool_name": "Bash", "tool_use_id": "tu-1",
                 "tool_input": {"command": "curl -s https://go.example.com/admin"}})
    decision = _decision(capsys)
    assert decision["permissionDecision"] == "deny"
    assert "go.example.com" in decision["permissionDecisionReason"]
    rows = [row for row, _line in kernel_mod.jsonl_rows(run_folder.activity_log_file(
        str(guarded_run.run_dir.parent), guarded_run.run_dir.name)) if row]
    assert [(row["tool_use_id"], row["source"], row["evidence_file"]) for row in rows] == [
        ("tu-1", "refused-before-execution", None)]


@pytest.mark.parametrize("command", [
    "curl -s https://admin.example.com/users",
    "curl -s https://book.hacktricks.wiki/en/index.html",
    "curl -s 'https://crt.sh/?q=%25.admin.example.com&output=json'",
])
def test_a_bash_call_to_an_asset_or_a_public_research_site_runs(guarded_run, capsys, command):
    guarded_run({"session_id": "s", "tool_name": "Bash", "tool_use_id": "tu-2", "tool_input": {"command": command}})
    assert _decision(capsys) is None


@pytest.mark.parametrize("data", ["deadbeef" * 16_000, "a+" * 64_000, "x" * 128_000 + ".example.com"])
def test_a_long_unbroken_token_is_read_in_the_time_of_one_pass(guarded_run, capsys, data):
    """A command that carries encoded data is checked before it runs, so the check itself must not stall."""
    started = time.monotonic()
    guarded_run({"session_id": "s", "tool_name": "Bash", "tool_use_id": "tu-1",
                 "tool_input": {"command": f"curl help.example.org -d {data}"}})
    assert _decision(capsys)["permissionDecision"] == "deny"
    assert time.monotonic() - started < 5


def test_a_session_that_armed_no_run_is_not_guarded(guarded_run, capsys):
    guarded_run({"session_id": "s", "tool_name": "Bash", "tool_input": {"command": "curl help.example.org"}},
                armed=False)
    assert _decision(capsys) is None


def test_a_web_fetch_of_an_excluded_url_is_denied(guarded_run, capsys):
    guarded_run({"session_id": "s", "tool_name": "WebFetch", "tool_input": {"url": "https://help.example.org/x"}})
    assert _decision(capsys)["permissionDecision"] == "deny"


def test_a_script_written_with_an_excluded_host_is_denied_but_a_note_naming_it_is_not(guarded_run, capsys):
    guarded_run({"session_id": "s", "tool_name": "Write",
                 "tool_input": {"file_path": "/w/probe.py", "content": "requests.get('https://go.example.com')"}})
    assert _decision(capsys)["permissionDecision"] == "deny"
    guarded_run({"session_id": "s", "tool_name": "Write",
                 "tool_input": {"file_path": "/w/notes.md", "content": "go.example.com is excluded"}})
    assert _decision(capsys) is None


def _bash(command):
    return {"session_id": "s", "tool_name": "Bash", "tool_use_id": "tu", "tool_input": {"command": command}}


def test_a_monitor_command_naming_an_excluded_host_is_denied(guarded_run, capsys):
    guarded_run({"session_id": "s", "tool_name": "Monitor", "tool_input": {"command": "curl -N help.example.org"}})
    assert _decision(capsys)["permissionDecision"] == "deny"


@pytest.mark.parametrize("command", [
    "curl http://167772161/",
    "curl -g 'http://[2001:db8::1]/'",
    "curl -g 'http://[2001:DB8:0::1]/'",
    "curl -g 'http://[::ffff:10.0.0.1]/'",
    "curl http://go.example.com;echo done",
    "(curl http://go.example.com)",
    "curl http://go.example.com|sh",
    "echo http://go.example.com,next",
    "curl http://%67o.example.com/",
    "curl http://my_app.example.com/",
    "curl http://www-.example.com/",
    "curl http://xn--zzz-.example.com/",
    "curl 'http://svc:p%5Bw@go.example.com/'",
    "curl 'http://svc:p%E2%84%80w@10.0.0.1/'",
    "curl 'http://svc:p%2Fw@167772161/'",
    "curl 'https://ok.example.net/?next=http%3A%2F%2Fgo.example.com'",
])
def test_an_excluded_address_in_another_spelling_is_denied(guarded_run, capsys, command):
    guarded_run(_bash(command))
    assert _decision(capsys)["permissionDecision"] == "deny"


def _staged(guarded_run):
    """A stage run of `SPEC` that tested `admin` on stage, whose production address sits under `*.example.com`."""
    staged = {**SPEC, "environments": {
        **SPEC["environments"], "stage": {"rules": "full", "addresses": {"admin": "https://admin.stage.example.net"}}}}
    kernel_mod.jdump(run_folder.workflow_launch_spec_file(guarded_run.runs_dir, guarded_run.run_id), staged)
    kernel_mod.jdump(run_folder.armed_target_spec_file(guarded_run.runs_dir, guarded_run.run_id), staged)
    kernel_mod.jdump(run_folder.resolved_target_file(guarded_run.runs_dir, guarded_run.run_id),
                     {"addresses": {"admin": "https://admin.stage.example.net"}})
    kernel_mod.jdump(run_folder.workflow_launch_file(guarded_run.runs_dir, guarded_run.run_id),
                     {"engagement_assets": ["https://admin.stage.example.net"]})


def test_a_production_counterpart_under_an_excluded_zone_is_reachable_from_a_stage_run(guarded_run, capsys):
    """A stage run re-tests its findings on production: that address is never excluded, even where an
    exclusion pattern covers it, while the zone's other hosts stay out."""
    _staged(guarded_run)

    guarded_run(_bash("curl -s https://admin.example.com/users/2"))
    assert _decision(capsys) is None
    guarded_run(_bash("curl -s https://billing.example.com/"))
    assert _decision(capsys)["permissionDecision"] == "deny"


@pytest.mark.parametrize(("asked", "recorded"), [
    (["https://billing.example.com"], "https://admin.stage.example.net"),
    ([], "https://billing.example.com"),
])
def test_an_address_the_run_re_tests_a_finding_at_is_reachable_under_an_excluded_zone(
    guarded_run, capsys, asked, recorded
):
    _staged(guarded_run)
    subject = RetestSubject(finding_id="f-1", addresses=asked)
    kernel_mod.jdump(run_folder.workflow_launch_file(guarded_run.runs_dir, guarded_run.run_id), {
        "engagement_assets": ["https://admin.stage.example.net"], "invocation": {"retest": [subject.model_dump()]}})
    write_check_plan(guarded_run.run_dir, retest=[{"id": retest_planning.row_id(subject), "target": recorded}])

    guarded_run(_bash("curl -s https://billing.example.com/"))
    assert _decision(capsys) is None
    guarded_run(_bash("curl -s https://go.example.com/"))
    assert _decision(capsys)["permissionDecision"] == "deny"


def test_only_a_job_that_re_tests_on_production_has_the_production_address_in_scope(guarded_run):
    """Every other job of a stage run leaves production alone: the address is a production counterpart, never
    excluded, but in scope only for the jobs that re-test a finding there."""
    from dastlib.domain.workflow_models import WorkflowJob
    from dastlib.workflow import facts

    def of(contract, **fields):
        job = WorkflowJob(job_id=contract, purpose=contract, agent_contract=contract, phase="6",
                          scope=["https://admin.stage.example.net"], **fields)
        return facts.engagement_boundary(guarded_run.runs_dir, guarded_run.run_id, job=job)

    _staged(guarded_run)
    checking = of("check")
    validating = of("prodval", validation_asset="https://admin.example.com")

    assert checking.in_scope == ["https://admin.stage.example.net"]
    assert checking.production == ["https://admin.example.com"]
    for boundary in (validating, of("retest", plan_rows=["RETEST-1"])):
        assert boundary.in_scope == ["https://admin.stage.example.net", "https://admin.example.com"]
    assert checking.exclusion_of("https://admin.example.com") == ""


def test_a_run_armed_by_hand_is_guarded_by_its_armed_spec(guarded_run, capsys):
    run_folder_path = run_folder.workflow_launch_spec_file(guarded_run.runs_dir, guarded_run.run_id)
    pathlib.Path(run_folder_path).unlink()
    kernel_mod.jdump(run_folder.armed_target_spec_file(guarded_run.runs_dir, guarded_run.run_id), SPEC)
    guarded_run(_bash("curl -s https://go.example.com/"))
    assert _decision(capsys)["permissionDecision"] == "deny"


def test_a_call_the_guard_cannot_judge_inside_an_armed_run_is_refused(guarded_run, capsys):
    pathlib.Path(run_folder.workflow_launch_spec_file(guarded_run.runs_dir, guarded_run.run_id)).write_text("{torn")
    assert guarded_run(_bash("curl -s https://example.com/")) == 2
    assert "not run" in capsys.readouterr().err


def test_the_refusal_stands_when_the_trail_cannot_be_written(guarded_run, capsys, monkeypatch):
    def unwritable(*_args, **_kwargs):
        raise OSError(30, "Read-only file system")

    monkeypatch.setattr(hook_activity, "record", unwritable)
    assert guarded_run(_bash("curl -s https://go.example.com/")) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "refusal not recorded" in captured.err


@pytest.mark.parametrize("command", [
    "curl -m 10.5 https://example.com/",
    "python3 -c 'print(10.0)'",
    "date -d 12:30:45",
])
def test_a_number_in_a_command_is_not_read_as_an_excluded_address(guarded_run, capsys, command):
    guarded_run(_bash(command))
    assert _decision(capsys) is None


def _judge(guarded_run, asset):
    return relation_admission.judge_related_asset(
        guarded_run.runs_dir, guarded_run.run_id, asset=asset, seed="https://example.com",
    )


def test_a_related_host_the_target_excludes_is_refused_even_below_an_armed_host(guarded_run):
    accepted, because = _judge(guarded_run, "https://go.example.com")
    assert not accepted and "*.example.com" in because


def test_a_declared_asset_under_an_excluded_zone_is_accepted(guarded_run):
    assert _judge(guarded_run, "https://admin.example.com")[0]


def test_a_target_without_exclusions_keeps_accepting_hosts_below_its_armed_host(guarded_run):
    kernel_mod.jdump(run_folder.workflow_launch_spec_file(guarded_run.runs_dir, guarded_run.run_id),
                     {**SPEC, "exclude": []})
    assert _judge(guarded_run, "https://go.example.com")[0]


def test_a_relation_on_a_target_no_scenario_implements_is_unjudgeable_rather_than_a_crash(guarded_run):
    kernel_mod.jdump(run_folder.workflow_launch_spec_file(guarded_run.runs_dir, guarded_run.run_id),
                     {**SPEC, "scenario_type": "pci", "exclude": []})
    with pytest.raises(relation_admission.RelationUnjudgeable, match="pci"):
        _judge(guarded_run, "https://go.example.com")


#: One call naming an excluded host for every tool a job session may use that can reach one.
_REACHING_CALLS = {
    "Bash": {"command": "curl -s https://go.example.com/"},
    "Monitor": {"ws": {"url": "wss://go.example.com/socket"}},
    "WebFetch": {"url": "https://go.example.com/", "prompt": "read it"},
    "Write": {"file_path": "/tmp/probe.sh", "content": "curl https://go.example.com/\n"},
    "Edit": {"file_path": "/tmp/probe.py", "old_string": "a", "new_string": "get('https://go.example.com/')"},
}


@pytest.mark.parametrize("tool", sorted(_REACHING_CALLS))
def test_every_tool_a_session_may_reach_a_host_with_is_refused_an_excluded_one(guarded_run, capsys, tool):
    """The hooks run for every tool; this is the guard's answer for each one a job session may use."""
    from dastlib import scan_launch

    assert tool in scan_launch.ALLOWED_TOOLS
    guarded_run({"session_id": "s", "tool_name": tool, "tool_use_id": "tu", "tool_input": _REACHING_CALLS[tool]})
    assert _decision(capsys)["permissionDecision"] == "deny"


#: The tools a job session may use that reach no host: reading and searching the run's own files.
_NO_HOST_TOOLS = {"Read", "Grep", "Glob"}


def test_a_session_tool_that_reaches_no_host_is_not_judged(guarded_run, capsys):
    """Every tool a session may use is either judged above or listed here as reaching no host, so a tool added
    to the session's allowance that reaches one cannot pass unjudged."""
    from dastlib import scan_launch

    assert set(scan_launch.ALLOWED_TOOLS) <= set(_REACHING_CALLS) | _NO_HOST_TOOLS | {"Task"}
    for tool in _NO_HOST_TOOLS:
        assert guarded_run({"session_id": "s", "tool_name": tool, "tool_use_id": "tu",
                            "tool_input": {"pattern": "go.example.com", "file_path": "go.example.com"}}) == 0
        assert _decision(capsys) is None


@pytest.mark.parametrize("command", [
    "dast job x#y ; curl https://help.example.org/",
    "dast workflow-add-scope --url https://example.com/#/a && curl https://help.example.org/",
])
def test_a_hash_inside_a_word_does_not_hide_the_rest_of_an_engine_call(guarded_run, capsys, command):
    """bash starts a comment only at the start of a word, so the call chained after it runs: it is judged."""
    guarded_run({"session_id": "s", "tool_name": "Bash", "tool_use_id": "tu", "tool_input": {"command": command}})
    assert _decision(capsys)["permissionDecision"] == "deny"


def test_a_guard_whose_engine_cannot_load_refuses_an_armed_call_and_passes_an_unarmed_one(guarded_run, monkeypatch):
    """Whether the session armed a run is read before the engine loads: a session that armed none is never
    guarded, and an armed run's call the guard cannot judge is refused."""
    import dastlib

    # The engine module the judging needs cannot be imported, as on an interpreter too old for it.
    monkeypatch.delattr(dastlib, "message_blocks")
    monkeypatch.setitem(sys.modules, "dastlib.message_blocks", None)
    call = {"session_id": "s", "tool_name": "Read", "tool_use_id": "tu", "tool_input": {"file_path": "/x"}}

    assert guarded_run(call, armed=False) == 0
    assert guarded_run(call) == 2


def test_an_engine_cli_call_whose_prose_names_an_excluded_host_runs(guarded_run, capsys):
    guarded_run({"session_id": "s", "tool_name": "Bash", "tool_use_id": "tu", "tool_input": {
        "command": 'dast set-check run-guard --reasoning "help.example.org is excluded, so it was not asked"'}})
    assert _decision(capsys) is None
    guarded_run({"session_id": "s", "tool_name": "Bash", "tool_use_id": "tu", "tool_input": {
        "command": "dast perimeter-reachable --host help.example.org"}})
    assert _decision(capsys)["permissionDecision"] == "deny"
    guarded_run({"session_id": "s", "tool_name": "Bash", "tool_use_id": "tu", "tool_input": {
        "command": 'dast set-check --reasoning "x"; curl "https://help.example.org/"'}})
    assert _decision(capsys)["permissionDecision"] == "deny"


@pytest.mark.parametrize("command", ["nmap -sV 8.0.0.0/6", "masscan 2001:d00::/24 -p443", "curl help.example.org/12"])
def test_a_range_holding_an_excluded_range_and_a_path_on_an_excluded_address_are_refused(guarded_run, capsys, command):
    guarded_run({"session_id": "s", "tool_name": "Bash", "tool_use_id": "tu", "tool_input": {"command": command}})
    assert _decision(capsys)["permissionDecision"] == "deny"


def _scope(guarded_run, action, stdin="", capsys=None):
    """`dast scope ACTION` for the guarded run, as a check calls it: `(exit, stdout, stderr)`."""
    from dastlib.cli import scope_query

    runtime = SimpleNamespace(layout=SimpleNamespace(runs_dir=guarded_run.runs_dir, history_dir="/nonexistent"))
    args = SimpleNamespace(action=action, run=guarded_run.run_id)
    stdin_stream = io.TextIOWrapper(io.BytesIO(stdin.encode()), encoding="utf-8")
    original = sys.stdin
    sys.stdin = stdin_stream
    try:
        code = scope_query.run_scope(args, runtime)
    finally:
        sys.stdin = original
    out = capsys.readouterr()
    return code, out.out, out.err


def test_the_engine_filters_a_url_list_by_the_one_exclusion_rule(guarded_run, capsys):
    """The corpus hands its URL lists to the engine's rule: a declared address under an excluded zone stays,
    and every spelling of an excluded host — a user part, an IPv4-mapped address, a malformed label — goes."""
    urls = [
        "https://admin.example.com/users?id=1",
        "https://go.example.com/api",
        "http://user@help.example.org/x",
        "http://[::ffff:10.0.0.5]/",
        "https://evil.example.net?@admin.example.com/x",
        "https://xn--zz.example.com/",
        "https://cdn.vendor.net/app.js",
        "/relative/path",
    ]
    code, out, err = _scope(guarded_run, "filter", "\n".join(urls) + "\n", capsys)

    assert code is None
    assert out.split() == ["https://admin.example.com/users?id=1", "https://evil.example.net?@admin.example.com/x",
                           "https://cdn.vendor.net/app.js", "/relative/path"]
    for host in ("go.example.com", "help.example.org", "::ffff:10.0.0.5", "xn--zz.example.com"):
        assert host in err


def test_a_crawler_is_given_a_pattern_that_spares_the_declared_addresses(guarded_run, capsys):
    import re

    code, out, _err = _scope(guarded_run, "crawler-pattern", capsys=capsys)
    pattern = re.compile(out.strip())

    assert code is None
    assert pattern.search("https://go.example.com/x") and pattern.search("https://help.example.org./")
    assert not pattern.search("https://admin.example.com/login") and not pattern.search("https://example.com/")
