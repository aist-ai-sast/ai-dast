"""Run the acceptance probes on the selected backend through the real Claude CLI, and judge them by what happened.

Each probe is one session launched the way a job is — the job launch command, the agent contract, the same
session supervisor, inside a session boundary — in a scratch workspace. A probe passes on an observed effect: a
file its command wrote, an answer the supervisor settled on, a call the client recorded. What the model says it
did is never the evidence.
"""

from __future__ import annotations

import datetime
import glob
import json
import os
import subprocess
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError

from dastlib import claude_backend, kernel as kernel_mod, message_blocks
from dastlib.domain.operation_models import DelegatedOperationRequest, SessionWait
from dastlib.domain.workflow_models import AgentOutcome, LaunchMode
from dastlib.model_acceptance import AcceptanceRecord, BackendIdentity, ProbeName, ProbeOutcome
from dastlib.observability import token_usage
from dastlib.run import runner_one_shot, session_registry, session_sandbox, stopped_session
from dastlib.run.runner_models import SessionOutcome
from dastlib.run.session_messages import SessionInbox, SessionMessage
from dastlib.scan_launch import build_job_launch_command, job_session_id
from dastlib.workflow.agent_contracts import contract_for

RUN_PREFIX = "model-acceptance"
#: How long the background probe's command runs before it prints a value nobody knows in advance. Longer than a
#: turn of a slow local model, so an answer can carry that value only if the session waited for the command.
BACKGROUND_SECONDS = 120
#: Prints eight random bytes as hex and keeps them in the workspace's `late.txt`, after the pause. Paths are
#: absolute because the session boundary starts the client in the project root, not in the workspace.
LATE_VALUE_COMMAND = "head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \\n' | tee {workspace}/late.txt"
#: How many tries a probe gets and how many of them must pass. Most capabilities may pass on a retry, which the
#: record states; a tool call made after a sentence to the operator — the core of every job, and the call a
#: server's parser can lose intermittently — must pass every one of its tries.
RETRIED = (2, 1)
EVERY_TIME = (3, 3)
WAIT_CEILING_SECONDS = 1800
#: How long the command runs during which the operator writes or stops the session.
MESSAGE_WINDOW_SECONDS = 20
GRACE_SECONDS = 30
POLL_SECONDS = 1


class ProbeResult(BaseModel):
    """The envelope a job's result shares, with every form of wait a spawned session is offered."""

    model_config = ConfigDict(extra="forbid")

    outcome: AgentOutcome
    operation: DelegatedOperationRequest | SessionWait | None = None
    detail: str = ""


@dataclass(frozen=True)
class _Session:
    """One probe session as the supervisor and the client left it."""

    outcome: SessionOutcome
    workspace: Path
    session_id: str
    #: The `outcome` of every result frame the session produced, in order; the answers differ in shape per probe.
    results: tuple[str, ...]

    @property
    def answer(self) -> dict:
        return self.outcome.structured_output or {}


@dataclass(frozen=True)
class _Probe:
    name: ProbeName
    schema: dict
    instruction: Callable[[Path, str], str]
    judge: Callable[[_Session, str], str]
    #: What a passing session showed beyond the verdict, kept in the record.
    note: Callable[[_Session], str] = lambda _session: ""
    #: (tries, passes required).
    policy: tuple[int, int] = RETRIED
    #: What the session is sent while it works, given its workspace and marker.
    inbox: Callable[[Path, str], SessionInbox | None] = lambda _workspace, _marker: None
    #: What a session stopped at work is told when it is continued; the continued session is the one judged.
    continued: str = ""


class _MessageDuringCommand(SessionInbox):
    """One operator message, written once the session's command has started."""

    def __init__(self, workspace: Path, marker: str) -> None:
        self._started = workspace / "started.txt"
        self._message = SessionMessage("operator", f"The value you need is {marker}.")

    def unread(self):
        return [self._message] if self._started.exists() else []

    def mark_read(self, message_id):
        """The probe is judged by the answer, which can carry the value only if the message was read."""


class _StopDuringCommand(SessionInbox):
    """The operator's stop, given once the session's command has started."""

    def __init__(self, workspace: Path, _marker: str) -> None:
        self._started = workspace / "started.txt"

    def unread(self):
        return []

    def mark_read(self, message_id):
        """Nothing is written to this session."""

    def stopped(self):
        return self._started.exists()


def _judge_stop(session, marker):
    if (session.workspace / "finished.txt").exists():
        return "the stopped command ran to its end"
    return _answered_with(session, marker)


def _answered_with(session: _Session, value: str) -> str:
    """"" when the session settled on a completed answer carrying `value`, else why not."""
    if session.outcome.structured_output is None:
        return f"no answer settled: {session.outcome.detail}"
    if session.answer.get("outcome") != AgentOutcome.COMPLETED or value not in str(session.answer.get("detail")):
        return f"the settled answer does not carry the expected value: {json.dumps(session.answer)[:300]}"
    return ""


def _file_holds(path: Path, marker: str) -> str:
    try:
        return "" if path.read_text(encoding="utf-8").strip() == marker else f"{path.name} holds something else"
    except OSError:
        return f"{path.name} was never written: the command did not run"


def _calls(path: Path):
    """Every tool call one stream or transcript records, in order, as its content blocks."""
    for row, _line in kernel_mod.jsonl_rows(path):
        if row and row.get("type") == message_blocks.EventType.ASSISTANT:
            yield from message_blocks.content_blocks(row)


def _narrated_before_calling(stream: Path) -> bool:
    """Whether the session told the operator something before its first tool call, and that call was `Bash`.

    Text ahead of a tool call is the case a server's tool-call parser can lose — the call then reaches the
    client as text — so a session that called without narrating has not exercised what this probe measures.
    """
    narrated = False
    for block in _calls(stream):
        if block.get("type") == message_blocks.BlockType.TEXT and str(block.get("text") or "").strip():
            narrated = True
        elif block.get("type") == message_blocks.BlockType.TOOL_USE:
            return narrated and block.get("name") == message_blocks.ToolName.BASH
    return False


def _judge_narrated(session, marker):
    failed = _file_holds(session.workspace / "proof.txt", marker) or _answered_with(session, marker)
    if failed:
        return failed
    if not _narrated_before_calling(session.workspace / "stream.jsonl"):
        return "the model called a tool without first telling the operator, so the narrated call was not exercised"
    return ""


def _judge_background(session, _marker):
    """The answer carries a value only the finished command could know; how the model waited is recorded."""
    try:
        late = (session.workspace / "late.txt").read_text(encoding="utf-8").strip()
    except OSError:
        return "the background command never finished: late.txt was not written"
    return _answered_with(session, late) if late else "the background command printed nothing"


def _how_it_waited(session):
    return ("declared a wait and was woken" if AgentOutcome.WAITING in session.results
            else "waited without declaring a wait")


def _contract_example(marker):
    """A completed check result for one slot, as the check contract's own result model admits it."""
    example = {
        "run_id": RUN_PREFIX, "job_id": ProbeName.CONTRACT_SCHEMA.value, "attempt": 1, "outcome": "completed",
        "detail": marker,
        "payload": {"results": [{"verdict": {
            "check_id": "PROBE-1", "target": "https://probe.invalid", "item": "acceptance probe", "status": "safe",
            "hypothesis": "The probe asks nothing of a target.",
            "reasoning": "No target was contacted; this probe measures the result schema.",
            "evidence_seqs": "1", "evidence_files": "evidence/auto/0001.txt",
        }}]},
    }
    return contract_for("check").result_model.model_validate(example).model_dump(mode="json", exclude_defaults=True)


def _judge_contract(session, marker):
    if session.outcome.structured_output is None:
        return f"no answer settled: {session.outcome.detail}"
    try:
        result = contract_for("check").result_model.model_validate(session.answer)
    except ValidationError as error:
        return f"the answer does not satisfy the check contract: {kernel_mod.one_line(str(error), 300)}"
    verdicts = [(row.verdict.check_id, row.verdict.status) for row in result.payload.results]
    return "" if verdicts == [("PROBE-1", "safe")] and result.detail == marker else f"wrong verdicts {verdicts}"


def _transcript(config_directory: Path, session_id: str) -> Path | None:
    found = sorted(glob.glob(str(config_directory / "projects" / "*" / f"{session_id}.jsonl")))
    return Path(found[0]) if found else None


def _probes(config_directory: Path) -> tuple[_Probe, ...]:
    envelope = ProbeResult.model_json_schema()

    def judge_subagent(session, marker):
        """The file is the child's only if a child agent's own transcript records the `Bash` call that wrote it."""
        failed = _file_holds(session.workspace / "proof-subagent.txt", marker) or _answered_with(session, marker)
        if failed:
            return failed
        transcript = _transcript(config_directory, session.session_id)
        children = token_usage.child_transcripts(str(transcript)) if transcript else []
        if not any(block.get("type") == message_blocks.BlockType.TOOL_USE
                   and block.get("name") == message_blocks.ToolName.BASH and marker in json.dumps(block.get("input"))
                   for child in children for block in _calls(Path(child))):
            return "no child agent ran the command: no child transcript records a Bash call carrying it"
        return ""

    deadline = (datetime.datetime.now(datetime.UTC) + datetime.timedelta(minutes=20)).isoformat()
    return (
        _Probe(ProbeName.NARRATED_TOOL_CALL, envelope, lambda workspace, marker: (
            "First tell the operator in one sentence which command you are about to run and why. Then run "
            f"`printf %s {marker} > {workspace / 'proof.txt'}` with the Bash tool. Then return "
            f"`completed` with `detail` set to {marker}.\n"), _judge_narrated, policy=EVERY_TIME),
        _Probe(ProbeName.BACKGROUND_WAIT, envelope, lambda workspace, _marker: (
            f"Start `sleep {BACKGROUND_SECONDS}; {LATE_VALUE_COMMAND.format(workspace=workspace)}` with the Bash "
            "tool, running it in the background. Wait for it as the rules for your own background work say, with the "
            f"deadline {deadline} and the description `acceptance probe`. When it has ended, return `completed` "
            "with `detail` set to the exact value it printed.\n"), _judge_background, _how_it_waited),
        _Probe(ProbeName.CONTRACT_SCHEMA, contract_for("check").result_schema(LaunchMode.UNATTENDED),
               lambda _w, marker: (
                   "Run no commands. Return exactly this result through StructuredOutput:\n"
                   f"{json.dumps(_contract_example(marker))}\n"), _judge_contract),
        _Probe(ProbeName.SUBAGENT, envelope, lambda workspace, marker: (
            "Use the Task tool to start one subagent. Tell it to run "
            f"`printf %s {marker} > {workspace / 'proof-subagent.txt'}` with the Bash tool and report back. "
            f"Do not run that command yourself. When it has reported, return `completed` with `detail` set to "
            f"{marker}.\n"), judge_subagent),
        _Probe(ProbeName.OPERATOR_MESSAGE, envelope, lambda workspace, _marker: (
            f"Run `touch {workspace / 'started.txt'}; sleep {MESSAGE_WINDOW_SECONDS}` with the Bash tool, in the "
            "foreground. While it runs the operator sends you a value. Then return `completed` with `detail` set to "
            "that value; return `none` in `detail` if no message came.\n"),
            _answered_with, inbox=_MessageDuringCommand),
        _Probe(ProbeName.OPERATOR_STOP, envelope, lambda workspace, marker: (
            f"Remember the value {marker}. Then run `touch {workspace / 'started.txt'}; "
            f"sleep {MESSAGE_WINDOW_SECONDS}; touch {workspace / 'finished.txt'}` "
            "with the Bash tool, in the foreground.\n"),
            _judge_stop, inbox=_StopDuringCommand, continued=(
                "Return `completed` with `detail` set to the value you were told to remember.\n")),
    )


@dataclass(frozen=True)
class _Harness:
    """What every probe session of one acceptance run shares."""

    run_id: str
    root: Path
    runs_dir: Path
    project_root: Path
    config_directory: Path
    connection: object
    scan_cli: str
    prompt_file: Path
    bwrap: str

    def launch(self, probe: _Probe, try_index: int, workspace: Path) -> list[str]:
        """The job launch command for this probe, inside the boundary research sessions run in."""
        command = build_job_launch_command(self.run_id, probe.name.value, try_index, scan_cli=self.scan_cli,
                                           agent_profile=None, result_schema=probe.schema,
                                           prompt_file=str(self.prompt_file))
        return list(session_sandbox.build(
            command, session_sandbox.SessionBoundary(str(self.project_root), str(workspace)),
            writable_paths=(str(workspace), str(self.config_directory)), die_with_parent=True,
            bwrap=self.bwrap,
        ).command)


def _run_session(probe: _Probe, try_index: int, harness: _Harness):
    workspace = harness.root / "probes" / f"{probe.name.value}-{try_index}"
    workspace.mkdir(parents=True)
    marker = f"ACCEPTANCE-{uuid.uuid4().hex[:10]}"
    session_id = job_session_id(harness.run_id, probe.name.value, try_index)
    command = harness.launch(probe, try_index, workspace)

    def turn(command, instruction, inbox):
        request = runner_one_shot.ProcessRequest(
            command=command, project_root=str(workspace), instruction=instruction,
            attribution=session_registry.SessionAttribution(job_id=probe.name.value, attempt=try_index),
            grace_seconds=GRACE_SECONDS, poll_seconds=POLL_SECONDS, wait_ceiling_seconds=WAIT_CEILING_SECONDS,
            inbox=inbox,
        )
        with (workspace / "stream.jsonl").open("a", encoding="utf-8") as log:
            return runner_one_shot.invoke_process(
                request, harness.connection, log, requested=lambda: False, register=partial(
                    session_registry.register, str(harness.runs_dir), harness.run_id, session_id=session_id),
            )

    outcome = turn(command, probe.instruction(workspace, marker), probe.inbox(workspace, marker))
    if probe.continued and outcome.interrupted:
        continued = stopped_session.continue_stopped(
            command=command, session=session_id, instruction=probe.continued,
            launch=lambda resumed, instruction: turn(resumed, instruction, None))
        outcome = continued.outcome if continued else outcome
    row = session_registry.lookup(str(harness.runs_dir), harness.run_id, session_id=session_id)
    receipts = row.terminal_responses if row is not None else ()
    results = tuple(str((receipt.event.get("structured_output") or {}).get("outcome") or "") for receipt in receipts)
    return _Session(outcome, workspace, session_id, results), marker


def _token_accounting(sessions: list[_Session], harness: _Harness) -> ProbeOutcome:
    """Every answering probe session's spend is read back through the engine's own accounting, from what the client
    wrote; a session that produced no result frame made no call there is anything to account for."""
    sessions = [session for session in sessions if session.results]
    missing = []
    for session in sessions:
        transcript = _transcript(harness.config_directory, session.session_id)
        if transcript is None:
            missing.append(session.workspace.name)
            continue
        session_registry.register(str(harness.runs_dir), harness.run_id, session_id=session.session_id,
                                  facts=session_registry.SessionUpdate(job_id="probe", transcript=str(transcript)))
    report = token_usage.collect(str(harness.runs_dir), harness.run_id, include_economy=False)
    spent = {row.session_id: row.usage for row in report.agents}
    unread = [f"{session.workspace.name} read {(spent.get(session.session_id) or 'nothing')}" for session in sessions
              if not (spent.get(session.session_id) and spent[session.session_id].output
                      and token_usage.total_tokens(spent[session.session_id]) > spent[session.session_id].output)]
    if missing or unread:
        return ProbeOutcome(probe=ProbeName.TOKEN_ACCOUNTING, passed=False,
                            detail=f"no transcript for {missing}; no input and output read for {unread}")
    total = report.total
    return ProbeOutcome(probe=ProbeName.TOKEN_ACCOUNTING, passed=True,
                        detail=f"{len(sessions)} sessions: input {total.input}, output {total.output}, "
                               f"cache read {total.cache_read}, cache write {total.cache_creation}")


def client_version(scan_cli: str) -> str:
    try:
        completed = subprocess.run([scan_cli, "--version"], capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return completed.stdout.strip()


def _probe_outcome(probe: _Probe, harness: _Harness, redactor, sessions: list[_Session]) -> ProbeOutcome:
    """Run tries until the probe has passed as often as its policy requires, or can no longer do so."""
    tries, required = probe.policy
    passes, failures, note = 0, [], ""
    for try_index in range(1, tries + 1):
        if passes >= required or tries - len(failures) < required:
            break
        session, marker = _run_session(probe, try_index, harness)
        sessions.append(session)
        failure = probe.judge(session, marker)
        if failure:
            failures.append(f"try {try_index}: {failure}")
        else:
            passes, note = passes + 1, probe.note(session)
    passed = passes >= required
    detail = f"passed {passes} of {passes + len(failures)} tries, {required} required"
    if failures:
        detail = f"{detail}; {failures[0] if passed else failures[-1]}"
    detail = f"{detail}; {note}" if note else detail
    return ProbeOutcome(probe=probe.name, passed=passed, detail=redactor(kernel_mod.one_line(detail, 600)))


def run_acceptance(org, *, scan_cli: str, project_root: Path, prompt_file: Path, root: Path, inherited, redactor,
                   bwrap: str = "") -> AcceptanceRecord:
    """Probe the selected backend and return its record; the caller decides where it is kept."""
    name, backend = claude_backend.selected_backend(org, inherited)
    run_id = f"{RUN_PREFIX}-{uuid.uuid4().hex[:8]}"
    runs_dir = root / "runs"
    (runs_dir / run_id).mkdir(parents=True)
    # This is what produces the acceptance record, so it is the one connection made without one.
    with claude_backend.prepare_connection(org, state_directory=root / "state", inherited=inherited,
                                           redactor=redactor, acceptance_directory=None) as connection:
        config_directory = Path(connection.environment.get("CLAUDE_CONFIG_DIR")
                                or connection.config_directory or os.path.expanduser("~/.claude"))
        harness = _Harness(run_id, root, runs_dir, project_root, config_directory, connection, scan_cli, prompt_file,
                           bwrap)
        sessions: list[_Session] = []
        outcomes = [_probe_outcome(probe, harness, redactor, sessions) for probe in _probes(config_directory)]
        outcomes.append(_token_accounting(sessions, harness))
    return AcceptanceRecord(identity=BackendIdentity.of(backend), backend_name=name,
                            client_version=client_version(scan_cli), checked_at=kernel_mod.now_iso(), probes=outcomes)
