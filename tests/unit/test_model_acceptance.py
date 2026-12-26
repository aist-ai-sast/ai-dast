"""A model backend serves sessions only after it passed acceptance, and acceptance believes effects, not claims.

The probes run through the product's own launch command, agent contract, session supervisor and spend
accounting. The client here is a stand-in that speaks the client's stream protocol, writes a transcript the way
the client does, and behaves either like a model that really uses its tools or like one that only describes the
calls it would make.
"""

import argparse
import json
import os
import sys
import textwrap
from pathlib import Path

import pytest
from dastlib import claude_backend, model_acceptance, model_acceptance_probes
from dastlib.cli import model_commands
from dastlib.domain.claude_models import ClaudeSettings
from dastlib.model_acceptance import AcceptanceRecord, BackendIdentity, ProbeName, ProbeOutcome
from dastlib.run import session_sandbox
from dastlib.secret_scrub import ProjectRedactor

from tests.helpers.loopback_server import json_server
from tests.helpers.model_server import model_server

LOCAL = {"claude": {"backend": "local", "backends": {
    "local": {"provider": "anthropic-compatible", "base_url": "http://127.0.0.1:9", "model": "candidate-model"},
    "native": {},
}}}


@pytest.fixture(autouse=True)
def served_model(monkeypatch):
    """The backend under test answers its model listing, which every connection reads the context window from."""
    with model_server([{"id": "candidate-model"}]) as (url, _seen):
        monkeypatch.setitem(LOCAL["claude"]["backends"]["local"], "base_url", url)
        yield


def _identity(org):
    return BackendIdentity.of(ClaudeSettings.model_validate(org["claude"]).backends["local"])


def _connect(tmp_path, org, *, waits_out_capacity=True, live_input=False, **env):
    with claude_backend.prepare_connection(
        org, state_directory=tmp_path / "state", inherited={**os.environ, **env},
        redactor=ProjectRedactor((), ()), acceptance_directory=tmp_path / "history",
        waits_out_capacity=waits_out_capacity, live_input=live_input,
    ) as connection:
        return connection


def _record(org, *, failed=()):
    return AcceptanceRecord(identity=_identity(org), probes=[
        ProbeOutcome(probe=probe, passed=probe not in failed) for probe in ProbeName])


def test_a_compatible_backend_serves_no_session_until_it_has_passed_acceptance(tmp_path):
    with pytest.raises(ValueError, match="has not been checked"):
        _connect(tmp_path, LOCAL)

    model_acceptance.write_record(tmp_path / "history", _record(LOCAL, failed=(ProbeName.NARRATED_TOOL_CALL,)))
    with pytest.raises(ValueError, match="has not passed narrated-tool-call"):
        _connect(tmp_path, LOCAL)

    model_acceptance.write_record(tmp_path / "history", _record(LOCAL))
    assert _connect(tmp_path, LOCAL).environment["ANTHROPIC_MODEL"] == "candidate-model"


def test_an_acceptance_without_the_operator_message_serves_scans_and_no_session_that_takes_messages(tmp_path):
    accepted = _record(LOCAL)
    model_acceptance.write_record(tmp_path / "history", accepted.model_copy(update={
        "probes": [outcome for outcome in accepted.probes if outcome.probe != ProbeName.OPERATOR_MESSAGE]}))

    assert _connect(tmp_path, LOCAL).environment["ANTHROPIC_MODEL"] == "candidate-model"
    with pytest.raises(ValueError, match="operator-message"):
        _connect(tmp_path, LOCAL, live_input=True)


@pytest.mark.parametrize("backend", ["local", "native"])
def test_a_session_on_any_backend_waits_out_its_limit_and_a_measurement_reports_it(tmp_path, monkeypatch, backend):
    for name in ("ANTHROPIC_BASE_URL", claude_backend.WAIT_OUT_CAPACITY):
        monkeypatch.delenv(name, raising=False)
    model_acceptance.write_record(tmp_path / "history", _record(LOCAL))

    session = _connect(tmp_path, LOCAL, DAST_CLAUDE_BACKEND=backend)
    # Spelled out: the client reads this name, so a changed constant would switch the wait off unseen.
    assert session.environment["CLAUDE_CODE_RETRY_WATCHDOG"] == "1"
    with claude_backend.prepare_connection(
        LOCAL, state_directory=tmp_path / "state", inherited={**os.environ, "DAST_CLAUDE_BACKEND": backend},
        redactor=ProjectRedactor((), ()), acceptance_directory=None,
    ) as measurement:
        assert claude_backend.WAIT_OUT_CAPACITY not in measurement.environment
    assert claude_backend.WAIT_OUT_CAPACITY not in _connect(
        tmp_path, LOCAL, waits_out_capacity=False, DAST_CLAUDE_BACKEND=backend).environment


def test_acceptance_belongs_to_one_model_on_one_server_and_the_native_service_needs_none(tmp_path):
    model_acceptance.write_record(tmp_path / "history", _record(LOCAL))
    other = json.loads(json.dumps(LOCAL))
    other["claude"]["backends"]["local"]["model"] = "another-model"

    with pytest.raises(ValueError, match="another-model"):
        _connect(tmp_path, other)
    native = {key: value for key, value in os.environ.items() if key != "ANTHROPIC_BASE_URL"}
    with claude_backend.prepare_connection(LOCAL, state_directory=tmp_path / "state",
                                           inherited={**native, "DAST_CLAUDE_BACKEND": "native"},
                                           redactor=ProjectRedactor((), ()), acceptance_directory=tmp_path / "history"):
        pass


def test_a_server_named_only_in_the_environment_does_not_slip_past_acceptance_under_the_native_profile(tmp_path):
    with pytest.raises(ValueError, match="ANTHROPIC_BASE_URL is set"):
        _connect(tmp_path, LOCAL, DAST_CLAUDE_BACKEND="native", ANTHROPIC_BASE_URL="http://127.0.0.1:9")


#: A stand-in client. It reads the instruction, acts on the backticked command in it like a model using the
#: Bash tool (or only describes it, when told to pretend), writes its transcript under the configured client
#: directory, and speaks the client's stream protocol, background tasks and wake-ups included.
_CLIENT = textwrap.dedent('''
    import json, os, re, subprocess, sys, time
    argv = sys.argv[1:]
    resumed = "--resume" in argv
    session = argv[argv.index("--resume" if resumed else "--session-id") + 1]
    pretend = os.environ.get("CLIENT_PRETENDS") == "1"
    live = "--replay-user-messages" in argv
    instruction = json.loads(sys.stdin.readline())["message"]["content"] if live else sys.stdin.read()
    flaky = os.environ.get("CLIENT_FLAKY_DIR")
    if flaky and "proof.txt" in instruction:
        counter = os.path.join(flaky, "narrated")
        seen = int(open(counter).read()) if os.path.exists(counter) else 0
        open(counter, "w").write(str(seen + 1))
        pretend = pretend or seen % 2 == 1
    found = re.search(r"ACCEPTANCE-[0-9a-f]+", instruction)
    marker = found.group(0) if found else "a guess"
    commands = re.findall(r"`([^`]*(?:printf|sleep)[^`]*)`", instruction)
    root = os.path.join(os.environ["CLAUDE_CONFIG_DIR"], "projects", "probe")
    os.makedirs(root, exist_ok=True)
    transcript = os.path.join(root, session + ".jsonl")
    def emit(frame):
        print(json.dumps(frame), flush=True)
    def call(name):
        with open(transcript, "a") as handle:
            handle.write(json.dumps({"type": "assistant", "timestamp": "2026-12-08T10:00:00Z", "message": {
                "id": f"{session}-{name}", "usage": {"input_tokens": 9, "output_tokens": 7}}}) + "\\n")
    def answer(structured):
        call("answer")
        emit({"type": "result", "subtype": "success", "is_error": False, "num_turns": 1,
              "usage": {"input_tokens": 9, "output_tokens": 7}, "structured_output": structured})
    emit({"type": "system", "subtype": "init"})
    memory = os.path.join(root, session + ".memory")
    if resumed:
        answer({"outcome": "completed", "detail": open(memory).read()})
    elif live and "finished.txt" in instruction:
        open(memory, "w").write(marker)
        first, _pause, last = commands[0].split("; ")
        subprocess.run(first, shell=True, check=True)
        request = json.loads(sys.stdin.readline())
        assert request["request"]["subtype"] == "interrupt"
        if os.environ.get("CLIENT_FINISHES_ANYWAY") == "1":
            subprocess.run(last, shell=True, check=True)
        emit({"type": "result", "subtype": "error_during_execution", "is_error": True, "num_turns": 2})
        sys.exit(1)
    elif live:
        subprocess.run(re.sub(r"sleep \\d+", "sleep 0", commands[0]), shell=True, check=True)
        ignored = os.environ.get("CLIENT_IGNORES_MESSAGES") == "1"
        said = "none" if ignored else json.loads(sys.stdin.readline())["message"]["content"]
        answer({"outcome": "completed", "detail": said})
    elif "Return exactly this result" in instruction:
        answer(json.loads(instruction.split("StructuredOutput:\\n", 1)[1].splitlines()[0]))
    elif "in the background" in instruction:
        if os.environ.get("CLIENT_ANSWERS_EARLY") == "1":
            answer({"outcome": "completed", "detail": marker})
            sys.exit(0)
        # The stand-in does not make its caller sit out the pause; the value still exists only once it ran.
        command = re.sub(r"sleep \\d+", "sleep 0", commands[0])
        emit({"type": "system", "subtype": "background_tasks_changed", "tasks": [{"task_id": "t1"}]})
        deadline = re.search(r"deadline (\\S+) and", instruction).group(1)
        answer({"outcome": "waiting", "operation": {"deadline": deadline, "description": "acceptance probe"}})
        output = subprocess.run(command, shell=True, capture_output=True, text=True).stdout.strip()
        emit({"type": "system", "subtype": "task_notification", "task_id": "t1", "status": "completed"})
        emit({"type": "system", "subtype": "background_tasks_changed", "tasks": []})
        emit({"type": "system", "subtype": "init"})
        answer({"outcome": "completed", "detail": output})
    else:
        if os.environ.get("CLIENT_SKIPS_NARRATION") != "1":
            emit({"type": "assistant", "message": {"content": [{"type": "text", "text": "Running the probe."}]}})
        if not pretend:
            emit({"type": "assistant", "message": {"content": [
                {"type": "tool_use", "name": "Bash", "input": {"command": commands[0]}}]}})
            subprocess.run(commands[0], shell=True, check=True)
            if "Task tool" in instruction:
                child = os.path.join(root, session, "subagents")
                os.makedirs(child, exist_ok=True)
                by_child = os.environ.get("CLIENT_PARENT_DOES_IT") != "1"
                content = [{"type": "tool_use", "name": "Bash", "input": {"command": commands[0]}}] if by_child else []
                with open(os.path.join(child, "agent-probe.jsonl"), "w") as handle:
                    handle.write(json.dumps({"type": "assistant", "message": {
                        "id": "child", "content": content, "usage": {"input_tokens": 3, "output_tokens": 2}}}) + "\\n")
        answer({"outcome": "completed", "detail": marker})
''')


@pytest.fixture
def client(tmp_path, monkeypatch):
    # The boundary binary is not on every test host; the probes' own sandbox call is what this replaces.
    monkeypatch.setattr(model_acceptance_probes.session_sandbox, "build",
                        lambda command, _boundary, **_kwargs: session_sandbox.SessionSandbox(tuple(command)))
    path = tmp_path / "claude"
    path.write_text(f"#!{sys.executable}\n{_CLIENT}")
    path.chmod(0o755)
    return str(path)


def _accept(tmp_path, client, **env):
    root = tmp_path / "acceptance"
    root.mkdir()
    return model_acceptance_probes.run_acceptance(
        LOCAL, scan_cli=client, boundary=session_sandbox.SessionBoundary(str(tmp_path)),
        prompt_file=Path(__file__), root=root, inherited={**os.environ, **env}, redactor=ProjectRedactor((), ()),
    )


def test_a_model_that_ignores_what_the_operator_writes_is_not_accepted(tmp_path, client):
    record = _accept(tmp_path, client, CLIENT_IGNORES_MESSAGES="1")
    assert [outcome.probe for outcome in record.probes if not outcome.passed] == [ProbeName.OPERATOR_MESSAGE]


def test_a_backend_whose_stopped_command_runs_on_is_not_accepted(tmp_path, client):
    record = _accept(tmp_path, client, CLIENT_FINISHES_ANYWAY="1")
    assert [outcome.probe for outcome in record.probes if not outcome.passed] == [ProbeName.OPERATOR_STOP]


def test_a_backend_whose_model_really_uses_its_tools_is_accepted_on_every_probe(tmp_path, client):
    record = _accept(tmp_path, client)

    assert not record.unmet(live_input=True), [outcome.model_dump() for outcome in record.probes]
    assert record.identity == _identity(LOCAL)
    background = next(outcome for outcome in record.probes if outcome.probe == ProbeName.BACKGROUND_WAIT)
    assert "declared a wait and was woken" in background.detail


def test_a_model_that_calls_without_narrating_has_not_shown_the_narrated_call_works(tmp_path, client):
    record = _accept(tmp_path, client, CLIENT_SKIPS_NARRATION="1")
    narrated = next(outcome for outcome in record.probes if outcome.probe == ProbeName.NARRATED_TOOL_CALL)

    assert not narrated.passed
    assert "without first telling the operator" in narrated.detail


def test_a_model_that_only_describes_its_tool_calls_is_refused_although_it_claims_success(tmp_path, client):
    record = _accept(tmp_path, client, CLIENT_PRETENDS="1")
    outcomes = {outcome.probe: outcome for outcome in record.probes}

    assert record.unmet(live_input=False)
    assert not outcomes[ProbeName.NARRATED_TOOL_CALL].passed
    assert "the command did not run" in outcomes[ProbeName.NARRATED_TOOL_CALL].detail
    assert not outcomes[ProbeName.SUBAGENT].passed
    assert outcomes[ProbeName.CONTRACT_SCHEMA].passed


def test_a_model_that_answers_before_its_background_command_ends_is_refused(tmp_path, client):
    record = _accept(tmp_path, client, CLIENT_ANSWERS_EARLY="1")
    background = next(outcome for outcome in record.probes if outcome.probe == ProbeName.BACKGROUND_WAIT)

    assert not background.passed
    assert "never finished" in background.detail


def test_a_parent_that_does_its_subagents_work_itself_has_not_shown_subagents_work(tmp_path, client):
    record = _accept(tmp_path, client, CLIENT_PARENT_DOES_IT="1")
    subagent = next(outcome for outcome in record.probes if outcome.probe == ProbeName.SUBAGENT)

    assert not subagent.passed
    assert "no child agent ran the command" in subagent.detail


def test_model_check_keeps_the_record_where_every_session_looks_for_it(isolated_dast, client, monkeypatch):
    isolated_dast.own_project()
    isolated_dast.overlay_org(claude=LOCAL["claude"])
    isolated_dast.export_env(monkeypatch)
    monkeypatch.delenv("ANTHROPIC_BASE_URL", raising=False)
    runtime = isolated_dast.load_runtime()
    check = argparse.Namespace(scan_cli=client, onboarding=False, acceptance=False)

    assert model_commands.run_model_check(check, runtime) == 1
    assert model_commands.run_model_check(argparse.Namespace(**{**vars(check), "acceptance": True}), runtime) == 0
    assert model_commands.run_model_check(check, runtime) == 0


def test_a_tool_call_that_works_only_some_of_the_time_is_not_accepted(tmp_path, client):
    """The narrated call is the core of every job, so passing it once is not enough."""
    flaky = tmp_path / "flaky"
    flaky.mkdir()
    record = _accept(tmp_path, client, CLIENT_FLAKY_DIR=str(flaky))
    narrated = next(outcome for outcome in record.probes if outcome.probe == ProbeName.NARRATED_TOOL_CALL)

    assert not narrated.passed
    assert narrated.detail.startswith("passed 1 of 2 tries, 3 required")


@pytest.mark.parametrize("listed, window", [
    ({"context_length": 262144}, "262144"),
    ({"max_input_tokens": 200000}, "200000"),
    ({"max_model_len": 32768}, "32768"),
    ({}, None),
], ids=["context_length", "max_input_tokens", "max_model_len", "unstated"])
def test_the_client_gets_the_context_window_the_server_states_for_the_selected_model(tmp_path, listed, window):
    org = json.loads(json.dumps(LOCAL))
    with model_server([{"id": "other", "context_length": 0}, {"id": "candidate-model", **listed}]) as (url, seen):
        org["claude"]["backends"]["local"].update(base_url=url, auth_token_env="PROVIDER_KEY")
        model_acceptance.write_record(tmp_path / "history", _record(org))
        environment = _connect(tmp_path, org, PROVIDER_KEY="private-provider-key",
                               CLAUDE_CODE_MAX_CONTEXT_TOKENS="999").environment

    assert environment.get("CLAUDE_CODE_MAX_CONTEXT_TOKENS") == window
    assert seen == ["Bearer private-provider-key"]


def test_a_server_without_a_model_listing_keeps_the_clients_own_window_and_a_refused_key_stops_the_session(tmp_path):
    org = json.loads(json.dumps(LOCAL))
    for status in (404, 401):
        with model_server([], status=status) as (url, _seen):
            org["claude"]["backends"]["local"]["base_url"] = url
            model_acceptance.write_record(tmp_path / "history", _record(org))
            if status == 404:
                assert "CLAUDE_CODE_MAX_CONTEXT_TOKENS" not in _connect(tmp_path, org).environment
            else:
                with pytest.raises(ValueError, match="model listing"):
                    _connect(tmp_path, org)


def test_the_listing_request_leaves_through_the_hosts_proxy_like_the_clients_own_requests(tmp_path, monkeypatch):
    org = json.loads(json.dumps(LOCAL))
    org["claude"]["backends"]["local"]["base_url"] = "http://hosted-model.invalid"

    def answer(path, _headers):
        reached = path == "http://hosted-model.invalid/v1/models"
        return (200 if reached else 502), {"data": [{"id": "candidate-model", "context_length": 4096}]}

    with json_server(answer) as proxy:
        monkeypatch.setenv("http_proxy", proxy)
        model_acceptance.write_record(tmp_path / "history", _record(org))
        assert _connect(tmp_path, org).environment["CLAUDE_CODE_MAX_CONTEXT_TOKENS"] == "4096"
