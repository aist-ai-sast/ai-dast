"""Launch and supervise the one-shot protocol used by runner job sessions: one packet, one answer."""

from __future__ import annotations

import contextlib
import dataclasses
import datetime
import json
import logging
import os
import subprocess
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any

from dastlib import claude_backend, kernel as kernel_mod, message_blocks, org_config, secret_scrub
from dastlib.domain.agent_execution_models import declared_session_wait
from dastlib.domain.operation_models import SessionWait
from dastlib.domain.workflow_models import JobStatus
from dastlib.run import session_processes, session_registry
from dastlib.run.runner_models import SessionOutcome
from dastlib.run.session_messages import MessageCourier, SessionInbox, user_frame
from dastlib.scan_launch import LIVE_INPUT_FLAGS
from dastlib.workflow.store import WorkflowStore

logger = logging.getLogger("dast-runner")

#: How much of a session's own text a settled failure publishes. One bound, because both sentences
#: `settle` composes are the same operator-facing detail and a pair that drifts truncates one of them
#: differently with nothing reporting it.
PUBLISHED_DETAIL_CHARS = 300

#: How long the owner waits for a helper thread before continuing without it. One bound, because at
#: both waits the turn's outcome is already decided and the thread is only finishing.
THREAD_DRAIN_SECONDS = 5

#: How long a session that has answered is given to exit on its own. Its end hooks run within seconds;
#: whatever still runs after this is work outside the answered turn, and the run-stop grace is not owed
#: to it.
RESULT_DRAIN_SECONDS = 30


@dataclass(frozen=True)
class ProcessRequest:
    """One protocol packet and the process controls shared by scan and research sessions."""

    command: list[str]
    project_root: str
    instruction: str
    attribution: session_registry.SessionAttribution
    grace_seconds: float
    poll_seconds: float
    sentinel_path: str = ""
    #: Whether the run stop ends this session while it works. One that waits out the backend's limit without a
    #: bound ends either way.
    watches_stop: bool = True
    mirror_path: str = ""
    #: How long, in all, the session may wait on its own background work before answering; 0 offers none.
    wait_ceiling_seconds: float = 0
    #: Messages for the session while it works; without one it reads its packet and nothing after it.
    inbox: SessionInbox | None = None


@dataclass(frozen=True)
class DeclaredWait:
    """An interim wait the session declared, with the stream facts its supervisor judges it by."""

    wait: SessionWait
    #: Background tasks the client listed as running when the wait was declared; none means nothing wakes it.
    running_tasks: int
    #: When the session's first wait was declared: every later one is bounded from here, not renewed.
    first_declared_at: datetime.datetime


@dataclass(frozen=True, kw_only=True)
class OneShotRequest(ProcessRequest):
    """A shared process invocation with the scan's durable identity and activity context."""

    runs_root: str
    run_id: str
    session_identity: str
    scan_run_dir: str
    popen: Callable[..., Any]
    engine_run: Callable[..., Any]
    connection: claude_backend.ClaudeConnection | None = None
    #: Whether this invocation may wait on its own background work. A correction turn never may, whatever it
    #: corrects: it is told to settle from the evidence it holds, and a wait there would open a second bound.
    waits_allowed: bool = True


@dataclass(frozen=True)
class OneShotServices:
    """Late-bound filesystem and process operations owned by the entry point."""

    arm_activity: Callable[..., bool]
    job_layout: Callable[..., Any]
    project_redactor: Callable[..., secret_scrub.ProjectRedactor]
    #: `register`'s return type. What guards the facts crossing this seam is `SessionUpdate`'s
    #: `extra="forbid"`, not this annotation: `Callable[..., X]` declares no parameters.
    register_session: Callable[..., session_registry.SessionRecord | None]
    watch_for_stop: Callable[..., None]
    thread: Callable[..., Any]
    open_session_log: Callable[..., Any]
    stream_appender: Callable[..., Any]


class OneShotStream:
    """Settle on the session's answer while publishing logs.

    The answer is the first result that is neither an interim wait nor a frame for a turn the model took no
    part in.

    The session writes on two channels and they are read as two: `consume` reads the protocol channel,
    where a line that is not a frame is corruption, and `note_diagnostic` reads the channel the CLI
    writes its own messages on, which carries no protocol and so settles nothing.

    The client stays alive after the answer while background tasks the session started still run, and
    wakes it for each one that ends; result frames from those turns are retained as receipts and settle
    nothing. A session that must wait for such work declares an interim wait instead of answering.
    """

    def __init__(self, redactor: secret_scrub.ProjectRedactor, *, on_terminal=None,
                 courier: MessageCourier | None = None) -> None:
        self._redactor = redactor
        self.courier = courier
        #: The client has opened the session's turn.
        self.working = False
        #: The session takes no more input: it answered, or its process ended.
        self.input_over = threading.Event()
        self._on_terminal = on_terminal
        self.terminal: message_blocks.TerminalEvent | None = None
        self.terminal_count = 0
        self.results_after_answer = 0
        self.malformed = 0
        self.first_cause = ""
        self.protocol_events = 0
        self.blocked = ""
        self.background_tasks = 0
        self.wait: DeclaredWait | None = None
        self.wait_ended = ""
        #: The client is repeating a call the backend refuses for capacity, so the session, which still owes its
        #: answer, takes no turn.
        self.awaits_capacity = False

    def note_stream_failure(self, reason: str) -> bool:
        """Record that the session's stream broke, and answer whether this is the cause it kept.

        First cause wins, decided here rather than at each writer, so a later failure cannot mask the
        one that started it and no caller can disagree with what `settle` publishes.
        """
        if self.blocked:
            return False
        self.blocked = reason
        return True

    def note_wait_ended(self, reason: str) -> None:
        """Record that the supervisor ended the declared wait before an answer; the first reason stands."""
        if not self.wait_ended:
            self.wait_ended = reason

    @property
    def waiting(self) -> bool:
        """The session has declared a wait, has not answered, and its supervisor has not ended the wait."""
        return self.terminal is None and self.wait is not None and not self.wait_ended

    def wait_refusal(self, ceiling_seconds: float, now: datetime.datetime) -> str:
        """Why the supervisor must end the declared wait now, or "" while it may continue."""
        if not self.waiting:
            return ""
        declared = self.wait
        subject = self._wait_subject()
        if ceiling_seconds <= 0:
            return f"this session may not wait on its own background work ({subject})"
        if not declared.running_tasks:
            return self._idle_wait()
        bound = min(declared.wait.deadline,
                    declared.first_declared_at + datetime.timedelta(seconds=ceiling_seconds))
        if now >= bound:
            return (f"the declared wait for {subject} reached its deadline {bound.isoformat()}; "
                    "its background work was stopped")
        return ""

    def note_diagnostic(self, raw_line: str, sink: Callable[[str], None]) -> None:
        """Record a line from the session's diagnostic channel, which is never protocol."""
        line = raw_line.strip()
        if not line:
            return
        safe = self._redactor(line)
        self._keep_cause(safe)
        sink(safe)

    def _published(self, text: str) -> str:
        """The session's own words as a reason carries them: redacted before the cut can split a credential."""
        return kernel_mod.one_line(self._redactor(text), PUBLISHED_DETAIL_CHARS)

    def _keep_cause(self, safe: str) -> None:
        """Keep the first line that could explain a refusal; both channels are unbounded."""
        if not self.first_cause:
            self.first_cause = kernel_mod.one_line(safe, PUBLISHED_DETAIL_CHARS)

    def consume(self, raw_line: str, sink: Callable[[str], None]) -> None:
        line = raw_line.strip()
        if not line:
            return
        try:
            event = json.loads(line)
        except ValueError:
            event = None
        safe = (json.dumps(self._redactor.payload(event), ensure_ascii=False)
                if isinstance(event, dict) else self._redactor(line))
        if not isinstance(event, dict):
            self.malformed += 1
            # Before the first frame the CLI has begun no session, so a line here is its own and
            # explains a refusal exactly as one on the diagnostic channel does. Asked of the counter
            # rather than of `launch_refused`, which is the answer this line helps produce.
            if not self.protocol_events:
                self._keep_cause(safe)
        else:
            self.protocol_events += 1
            if message_blocks.capacity_refusal(event):
                self.awaits_capacity = self.terminal is None
            elif event.get("type") in (message_blocks.EventType.ASSISTANT, message_blocks.EventType.RESULT):
                self.awaits_capacity = False
            if (event.get("type") == message_blocks.EventType.SYSTEM
                    and event.get("subtype") == message_blocks.SystemSubtype.INIT):
                self.working = True
            elif (event.get("type") == message_blocks.EventType.SYSTEM
                    and event.get("subtype") == message_blocks.SystemSubtype.BACKGROUND_TASKS_CHANGED):
                self.background_tasks = len(event.get("tasks") or ())
            elif event.get("type") == message_blocks.EventType.RESULT:
                self._result(message_blocks.TerminalEvent.from_frame(event))
            elif (self.courier is not None and self.terminal is None
                    and (received := message_blocks.receipt_of(event))):
                # A message taken up after the answer did not shape it, so its owner still holds it as unread.
                self.courier.received(received)
        sink(safe)

    def _result(self, terminal: message_blocks.TerminalEvent) -> None:
        """Retain one result frame and decide whether it is the answer, an interim wait or neither."""
        self.terminal_count += 1
        if self._on_terminal is not None:
            self._on_terminal(terminal)
        if self.terminal is not None or self.wait_ended:
            self.results_after_answer += 1
            return
        if self.interrupted and (terminal.is_error or terminal.subtype != message_blocks.ResultSubtype.SUCCESS):
            # The client reports an interrupted turn as an execution error; it is no answer.
            self.input_over.set()
            return
        declared = declared_session_wait(terminal.structured_output)
        if declared is not None:
            first = self.wait.first_declared_at if self.wait else datetime.datetime.now(datetime.UTC)
            self.wait = DeclaredWait(declared, self.background_tasks, first)
        elif terminal.took_no_turn and (self.wait is not None or not terminal.explains_itself):
            # The model has not spoken: a resumed session still owes its answer, and a waiting one still waits.
            return
        else:
            self.terminal = terminal
            self.input_over.set()

    @property
    def interrupted(self) -> bool:
        """The owner stopped the session and it has not answered. An answer already on its way still counts."""
        return (self.terminal is None and not self.blocked
                and self.courier is not None and self.courier.stopping_for is not None)

    def interruption_over(self, grace_seconds: float) -> bool:
        """The interrupted turn has ended, or did not end in the time a client needs for it."""
        return self.interrupted and (self.input_over.is_set() or self.courier.stopping_for > grace_seconds)

    @property
    def answered_before_reading(self) -> bool:
        """The session answered and a message given to it is still unread, so its client starts a turn on it."""
        return self.terminal is not None and self.courier is not None and self.courier.awaits_receipt

    def _wait_subject(self) -> str:
        return self._published(self.wait.wait.description)

    def _idle_wait(self) -> str:
        return f"the session declared a wait for {self._wait_subject()} while none of its background tasks was running"

    @property
    def wait_unanswered(self) -> bool:
        """The session's last word was a wait that ended without an answer, on a stream that otherwise held.

        Its evidence is still in the session, so the same session can be asked to settle from it.
        """
        return (self.terminal is None and self.wait is not None
                and not (self.blocked or self.malformed or self.interrupted))

    @property
    def launch_refused(self) -> bool:
        """The session wrote something and none of it was a protocol frame, so it took no turn.

        Argument validation answers this way every time, which is what `RetryPolicy` means by a cause
        known to reproduce. A session killed before it wrote anything reads as neither refused nor
        settled: an interruption leaves both channels empty, while a refusal always states itself.
        """
        return bool(self.first_cause) and not self.protocol_events

    def settle(
        self, status: int, *, exit_reason: session_registry.ProcessExitReason = session_registry.ProcessExitReason.EXIT,
    ) -> tuple[dict | None, str]:
        """Return the structured result only when the stream honoured the protocol."""
        refusal = self._stream_refusal() or self._answer_refusal(status, exit_reason)
        return (None, refusal) if refusal else (self.terminal.structured_output, "")

    def _stream_refusal(self) -> str:
        """Why the stream itself cannot settle — a refused launch, corruption, a stop, an unanswered wait — or ""."""
        if self.launch_refused:
            # Quoted only here: with no protocol frame the session ran no tool, so whichever channel
            # the line came from it is the CLI's own, and carries no credential out of a process tree
            # this redactor cannot read.
            quoted = f", the first being: {self.first_cause}" if self.first_cause else ""
            refusal = f"session produced no protocol event{quoted}"
            # A refused launch closes stdin as it exits, so a blocked stream is usually its
            # consequence rather than a second fact. Both are published, the cause first.
            return f"{refusal}; {self.blocked}" if self.blocked else refusal
        if self.malformed:
            return f"session produced {self.malformed} non-protocol lines"
        if self.blocked:
            return self.blocked
        if self.interrupted:
            return "the session was stopped at its owner's request"
        if self.terminal is None and self.wait is not None:
            # A client with nothing left to run exits at once, often before the supervisor's next poll.
            unanswered = (self._idle_wait() if not self.wait.running_tasks else
                          f"the session ended during its declared wait for {self._wait_subject()} without answering")
            return self.wait_ended or unanswered
        return ""

    def _answer_refusal(self, status: int, exit_reason: session_registry.ProcessExitReason) -> str:
        """Why the session's answer, or its absence, does not settle the job, or ""."""
        if self.terminal is None:
            return f"session exited {status} without a terminal result event"
        terminal = self.terminal
        if terminal.is_error or terminal.subtype != message_blocks.ResultSubtype.SUCCESS:
            return (f"session terminated as {terminal.subtype or 'error'}: "
                    f"{self._published(terminal.explanation)}")
        if not isinstance(terminal.structured_output, dict) or not terminal.structured_output:
            return "terminal result event carried no structured_output for the required schema"
        if not session_registry.completed_process_exit(session_registry.process_exit_event(status, reason=exit_reason)):
            return f"session exited {status} after its terminal result event"
        return ""


def recovered_response(runs_dir, run_id, *, session_id, attempt):
    """Replay transport validation only after a recorded completed namespace exit.

    Use the last host invocation of this attempt (a correction is a different invocation). Its receipts
    are replayed through the same stream, so the answer recovered is the one that settled live.
    """
    row = session_registry.lookup(runs_dir, run_id, session_id=session_id)
    if (row is None or row.process_state != session_registry.ProcessState.EXITED
            or not session_registry.completed_process_exit(row.terminal_event)):
        return None
    receipts = [value for value in row.terminal_responses if value.attempt == attempt]
    if not receipts:
        return None
    invocation = receipts[-1].invocation
    stream = OneShotStream(secret_scrub.ProjectRedactor((), ()))
    for receipt in receipts:
        if receipt.invocation == invocation:
            stream.consume(json.dumps(receipt.event), lambda _line: None)
    structured, _detail = stream.settle(0)
    return structured


def launch_one_shot_job(
    request: OneShotRequest,
    services: OneShotServices,
) -> SessionOutcome:
    """Send one packet, publish the stream live, and retain one terminal result."""
    if not services.arm_activity(
        request.project_root,
        request.run_id,
        request.session_identity,
        run=request.engine_run,
    ):
        return SessionOutcome(
            1, None, "activity evidence could not be armed for this session", process_started=False,
        )
    try:
        return _run_armed_session(request, services)
    except OSError as error:
        logger.error(
            "run %s: job process %s could not start: %s",
            request.run_id,
            request.attribution.job_id,
            error,
        )
        return SessionOutcome(1, None, f"job process could not run: {error}")
    finally:
        services.arm_activity(
            request.project_root,
            request.run_id,
            request.session_identity,
            disarm=True,
            run=request.engine_run,
        )


def _run_armed_session(
    request: OneShotRequest,
    services: OneShotServices,
) -> SessionOutcome:
    with contextlib.ExitStack() as cleanup:
        return _run_connected_session(request, services, cleanup)


def _run_connected_session(request, services, cleanup):
    layout = services.job_layout(request.project_root, request.scan_run_dir)
    org = org_config.load_org_config(layout.project_root)
    # A job waits on its own background work under the same operator ceiling as a delegated experiment.
    ceiling = org_config.operation_policy(org).maximum_seconds if request.waits_allowed else 0
    request = dataclasses.replace(request, wait_ceiling_seconds=ceiling)
    try:
        connection = request.connection or cleanup.enter_context(claude_backend.prepare_connection(
            org, state_directory=Path(layout.history_dir), acceptance_directory=Path(layout.history_dir),
            inherited=os.environ,
            redactor=services.project_redactor(layout.project_root, layout.database_path),
        ))
    except (ValueError, OSError) as error:
        return SessionOutcome(1, None, f"Claude backend could not be configured: {error}", process_started=False)
    store = WorkflowStore(os.path.dirname(request.scan_run_dir))
    attribution = request.attribution
    unreadable_told = False

    def requested():
        """Lost authority, observed in a ledger read whole; an unreadable ledger is asked again next poll."""
        nonlocal unreadable_told
        try:
            jobs = store.ledger(request.run_id).jobs
        except (OSError, ValueError, LookupError) as error:
            if not unreadable_told:
                unreadable_told = True
                logger.warning("run %s: job %s cannot read its ledger, asking again: %s",
                               request.run_id, attribution.job_id, error)
            return False
        job = next((row for row in jobs if row.job_id == attribution.job_id), None)
        if job is None:
            return bool(jobs)
        return bool(job.disposition) or job.attempt != attribution.attempt or job.status != JobStatus.RUNNING

    with services.open_session_log(request.run_id, request.session_identity) as log_file, services.stream_appender(
        request.runs_root, request.run_id,
    ) as mirror:
        outcome = invoke_process(
            request, connection, log_file,
            register=partial(services.register_session, os.path.dirname(request.scan_run_dir), request.run_id,
                             session_id=request.session_identity),
            requested=requested, record=mirror, popen=request.popen, thread=services.thread,
            watch_for_stop=services.watch_for_stop,
        )
    try:
        job = next((row for row in store.ledger(request.run_id).jobs if row.job_id == attribution.job_id), None)
    except (OSError, ValueError, LookupError):
        # The claim settles through the store, which refuses a cancelled job; an unreadable ledger
        # here must not replace the outcome the session already produced.
        return outcome
    if job is not None and job.disposition:
        return SessionOutcome(outcome.exit_status, None, "operator disposition: namespace supervisor has exited")
    return outcome


class _StopPolicy:
    """Why one session is stopped and how long it is owed first, judged at each poll of its watcher.

    Lost authority and a run stop refuse the result. An answer is owed only the drain. A session that waits is
    owed nothing, on its own background work as on the backend's limit: it takes no turn meanwhile. When the
    policy itself ended the wait, a correction turn settles the evidence instead.
    """

    def __init__(self, request: ProcessRequest, stream: OneShotStream, guard: Callable[[], bool], *,
                 waits_out_capacity: bool) -> None:
        self._request = request
        self._waits_out_capacity = waits_out_capacity
        self._stream = stream
        self._guard = guard
        self.authority_lost = False
        self.stopped_idle = False
        self.stop_signal = None

    def requested(self) -> bool:
        stream = self._stream
        try:
            lost = self._guard()
        except Exception:  # noqa: BLE001 — a guard that raises is how a caller says its authority is gone
            lost = True
        if lost:
            self.authority_lost = True
            stream.note_stream_failure("session authority was lost; the session was stopped")
        elif (self._request.watches_stop or (self._waits_out_capacity and stream.awaits_capacity)
              ) and self._run_stopped():
            self._judge_idle()
            stream.note_stream_failure("the run was stopped; a result after the stop is not applied")
        else:
            refusal = stream.wait_refusal(self._request.wait_ceiling_seconds, datetime.datetime.now(datetime.UTC))
            if refusal:
                stream.note_wait_ended(refusal)
        if stream.courier is not None:
            # Here as well as where messages are written: a client that takes no input is stopped all the same.
            stream.courier.look_for_stop()
        return (bool(stream.blocked) or stream.terminal is not None or bool(stream.wait_ended)
                or stream.interruption_over(self._request.grace_seconds))

    def _run_stopped(self) -> bool:
        return bool(self._request.sentinel_path) and os.path.exists(self._request.sentinel_path)

    def _judge_idle(self) -> None:
        """Keep that the run stop found the session waiting: the wait may end before the session is stopped."""
        stream = self._stream
        if stream.waiting:
            stream.note_stream_failure("the run was stopped while the session waited on its background work")
        elif stream.awaits_capacity:
            stream.note_stream_failure("the run was stopped while the session waited out the model backend's limit")
        else:
            return
        self.stopped_idle = True

    def owed_grace(self, run_stop: bool) -> float:
        stream = self._stream
        if run_stop:
            # The watcher stops asking `requested` once it sees the run stop, so the stop is judged here.
            self._judge_idle()
        if self.authority_lost or stream.wait_ended or self.stopped_idle or stream.answered_before_reading:
            return 0
        if stream.interrupted and not stream.input_over.is_set():
            return 0
        if stream.terminal is not None or stream.interrupted:
            return min(self._request.grace_seconds, RESULT_DRAIN_SECONDS)
        return self._request.grace_seconds

    def stopped(self, sent) -> None:
        """Keep the signal only when it stopped a session that had answered, which is a completed exit."""
        if self._stream.terminal is not None:
            self.stop_signal = sent


def invoke_process(
    request: ProcessRequest, connection, log_file, *, register, requested, record=None,
    popen=subprocess.Popen, thread=threading.Thread, watch_for_stop=session_processes.watch_for_stop,
) -> SessionOutcome:
    """Own launch, live capture, terminal receipts and confirmed process exit for one turn."""
    invocation = uuid.uuid4().hex
    attribution = session_registry.SessionUpdate(**request.attribution.model_dump())

    def retain_terminal(terminal):
        safe_frame = connection.redact.payload(terminal.payload)
        register(facts=attribution, terminal_response=message_blocks.TerminalEvent.from_frame(safe_frame),
                 response_invocation=invocation)

    courier = MessageCourier(request.inbox) if request.inbox is not None else None
    stream = OneShotStream(connection.redact, on_terminal=retain_terminal, courier=courier)
    policy = _StopPolicy(request, stream, requested, waits_out_capacity=connection.waits_out_capacity)

    def publish(line):
        log_file.write(line + "\n")
        log_file.flush()
        if record is not None:
            record(line)

    try:
        process = popen(
            [*request.command, *(LIVE_INPUT_FLAGS if courier else ()), *connection.arguments], cwd=request.project_root,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, errors="replace", start_new_session=True, env=connection.environment,
        )
    except OSError as error:
        return SessionOutcome(
            1, None, connection.redact(f"job process could not start: {error}"), process_started=False,
        )
    writer = monitor = None
    try:
        register(facts=attribution.model_copy(update={
            "process_id": process.pid, "process_state": session_registry.ProcessState.RUNNING,
        }))
        monitor = thread(target=watch_for_stop, kwargs={
            "process": process, "sentinel_path": request.sentinel_path if request.watches_stop else "",
            "mirror_path": request.mirror_path,
            "grace_seconds": request.grace_seconds, "poll_seconds": request.poll_seconds, "requested": policy.requested,
            "on_stopped": policy.stopped, "owed_grace": policy.owed_grace,
        }, daemon=True)
        monitor.start()
        writer = thread(target=feed_session, args=(process, request, stream), daemon=True,
                        name=f"dast-stdin-{request.attribution.job_id}")
        writer.start()
        consume_process_output(process, stream, publish, thread=thread, identity=request.attribution.job_id)
        status = int(process.wait())
    finally:
        stream.input_over.set()
        if process.poll() is None:
            session_processes.stop_owned_process(process, grace_seconds=request.grace_seconds,
                                           poll_seconds=request.poll_seconds)
        for helper in (writer, monitor):
            if helper is not None:
                helper.join(timeout=THREAD_DRAIN_SECONDS)
        exit_reason = _register_exit(process, stream, policy, register, attribution)
    structured, detail = stream.settle(status, exit_reason=exit_reason)
    if stream.results_after_answer:
        logger.warning("%s: %d result frames after the answer were retained and settle nothing",
                       request.attribution.job_id, stream.results_after_answer)
    return SessionOutcome(status, structured, connection.redact(detail), wait_unanswered=stream.wait_unanswered,
                          launch_refused=stream.launch_refused, interrupted=stream.interrupted,
                          took_no_turn=not stream.working if stream.interrupted else
                          stream.terminal is not None and stream.terminal.took_no_turn)


def _register_exit(process, stream: OneShotStream, policy: _StopPolicy, register, attribution) -> str:
    """Record the confirmed exit and why the owner ended it, and return that reason for settlement."""
    if policy.stop_signal is not None:
        policy.requested()
    exit_reason = session_registry.ProcessExitReason.EXIT
    if stream.settle(0)[0] is None:
        exit_reason = session_registry.ProcessExitReason.RESULT_REJECTED
    elif session_registry.owner_signal_exit(process.poll(), policy.stop_signal):
        exit_reason = session_registry.ProcessExitReason.RESULT_STOP
    terminal = stream.terminal or message_blocks.TerminalEvent()
    register(facts=attribution.model_copy(update={
        "process_id": process.pid, "process_state": session_registry.ProcessState.EXITED,
        "terminal_event": session_registry.process_exit_event(process.poll(), reason=exit_reason),
    }), usage=session_registry.SessionUsage.from_platform_response(terminal.usage, num_turns=terminal.num_turns))
    return exit_reason


def consume_process_output(process, stream: OneShotStream, record: Callable[[str], None], *,
                           thread=threading.Thread, identity: str):
    """Drain both channels and detach their sink before its caller closes it."""
    recording = threading.Lock()
    recordable = True

    def publish(line: str) -> None:
        with recording:
            if not recordable:
                return
            try:
                record(line)
            except OSError as error:
                if stream.note_stream_failure(f"the session's stream could not be recorded: {error}"):
                    logger.error("%s stream is not being recorded: %s", identity, error)

    diagnostics = thread(target=_drain_diagnostics, args=(process.stderr, stream, publish, identity),
                         daemon=True, name=f"dast-stderr-{identity}")
    diagnostics.start()
    try:
        for raw_line in process.stdout:
            stream.consume(raw_line, publish)
    finally:
        # Detached descendants may retain stderr. Revoke the sink before the caller closes its log.
        diagnostics.join(timeout=THREAD_DRAIN_SECONDS)
        if diagnostics.is_alive():
            abandoned = ("the session still holds its diagnostic channel; "
                         f"the rest of it is not recorded for job {identity}")
            publish(abandoned)
            logger.error("%s", abandoned)
        with recording:
            recordable = False


def _drain_diagnostics(
    pipe: Any, stream: OneShotStream, publish: Callable[[str], None], identity: str
) -> None:
    """Keep the session's diagnostic channel empty, recording what it carries, until it ends.

    Emptying it is the half the session depends on: a reader that stops reading lets the channel fill
    and the session block on its own write, which no wait above this can end. So a line this cannot
    record costs that line and says so, and the draining goes on.
    """
    for raw_line in pipe:
        try:
            stream.note_diagnostic(raw_line, publish)
        except Exception:  # noqa: BLE001 — the channel keeps draining whatever one line turns out to be
            logger.exception(
                "%s diagnostic line could not be recorded", identity
            )


def feed_session(process: Any, request: ProcessRequest, stream: OneShotStream) -> None:
    """Write the complete packet, then the job's messages until the session answers, and close stdin.

    A closed stdin is what lets the client exit after its answer.
    """
    def send(text: str) -> None:
        process.stdin.write(text)
        process.stdin.flush()

    try:
        send(user_frame(request.instruction) if stream.courier else request.instruction)
    except (OSError, ValueError) as error:
        if stream.interrupted:
            # Stopping a client that had not read its packet is what broke the pipe.
            return
        stream.note_stream_failure(
            f"the job's packet could not be delivered to its session: {error}"
        )
        logger.error("one-shot session did not receive its whole packet: %s", error)
    else:
        # A session that ended while a message was being written has its own exit to report.
        with contextlib.suppress(OSError, ValueError):
            while stream.courier and not stream.input_over.wait(request.poll_seconds):
                stream.courier.deliver(send, working=stream.working)
        if stream.courier:
            stream.courier.record_receipts()
    finally:
        with contextlib.suppress(OSError, ValueError):
            process.stdin.close()
