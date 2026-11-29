"""Launch and supervise the one-packet protocol used by runner job sessions."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import subprocess
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dastlib import claude_backend, kernel as kernel_mod, message_blocks, org_config, secret_scrub
from dastlib.domain.workflow_models import JobStatus
from dastlib.run import runner_host, session_registry
from dastlib.run.runner_models import SessionOutcome
from dastlib.workflow.store import WorkflowStore

logger = logging.getLogger("dast-runner")

#: How much of a session's own text a settled failure publishes. One bound, because both sentences
#: `settle` composes are the same operator-facing detail and a pair that drifts truncates one of them
#: differently with nothing reporting it.
PUBLISHED_DETAIL_CHARS = 300

#: How long the owner waits for a helper thread before continuing without it. One bound, because at
#: both waits the turn's outcome is already decided and the thread is only finishing.
THREAD_DRAIN_SECONDS = 5


@dataclass(frozen=True)
class OneShotRequest:
    """Process and durable identity for one protocol turn."""

    runs_root: str
    project_root: str
    run_id: str
    command: list[str]
    instruction: str
    session_identity: str
    job_id: str
    attempt: int
    phase: str
    scan_run_dir: str
    spool_dir: str
    grace_seconds: int
    poll_seconds: int
    popen: Callable[..., Any]
    engine_run: Callable[..., Any]
    mirror_stop: bool = True
    watch_stop: bool = True
    connection: claude_backend.ClaudeConnection | None = None


@dataclass(frozen=True)
class OneShotServices:
    """Late-bound filesystem and process operations owned by the entry point."""

    arm_activity: Callable[..., bool]
    job_layout: Callable[..., Any]
    project_redactor: Callable[..., secret_scrub.ProjectRedactor]
    #: `register`'s return type. What guards the facts crossing this seam is `SessionUpdate`'s
    #: `extra="forbid"`, not this annotation: `Callable[..., X]` declares no parameters.
    register_session: Callable[..., session_registry.SessionRecord | None]
    session_usage_from_response: Callable[..., Any]
    watch_for_stop: Callable[..., None]
    thread: Callable[..., Any]
    open_session_log: Callable[..., Any]
    stream_appender: Callable[..., Any]
    stop_sentinel_filename: str


class OneShotStream:
    """Collect exactly one successful terminal event while publishing redacted logs.

    The session writes on two channels and they are read as two: `consume` reads the protocol channel,
    where a line that is not a frame is corruption, and `note_diagnostic` reads the channel the CLI
    writes its own messages on, which carries no protocol and so settles nothing.
    """

    def __init__(self, redactor: Callable[[str], str], *, on_terminal=None) -> None:
        self._redactor = redactor
        self._on_terminal = on_terminal
        self.terminal: message_blocks.TerminalEvent | None = None
        self.terminal_count = 0
        self.malformed = 0
        self.first_cause = ""
        self.protocol_events = 0
        self.blocked = ""
        self.conflicting_terminals = False

    def note_stream_failure(self, reason: str) -> bool:
        """Record that the session's stream broke, and answer whether this is the cause it kept.

        First cause wins, decided here rather than at each writer, so a later failure cannot mask the
        one that started it and no caller can disagree with what `settle` publishes.
        """
        if self.blocked:
            return False
        self.blocked = reason
        return True

    def note_diagnostic(self, raw_line: str, sink: Callable[[str], None]) -> None:
        """Record a line from the session's diagnostic channel, which is never protocol."""
        line = raw_line.strip()
        if not line:
            return
        safe = self._redactor(line)
        self._keep_cause(safe)
        sink(safe)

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
        safe = (json.dumps(secret_scrub.redact_payload(event, self._redactor), ensure_ascii=False)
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
            if event.get("type") == message_blocks.EventType.RESULT:
                terminal = message_blocks.TerminalEvent.from_frame(event)
                self.terminal_count += 1
                if self._on_terminal is not None:
                    self._on_terminal(terminal)
                if self.terminal is None:
                    self.terminal = terminal
                elif self._answers_differently(terminal):
                    self.conflicting_terminals = True
        sink(safe)

    def _answers_differently(self, later: message_blocks.TerminalEvent) -> bool:
        """Whether a second terminal frame settles the turn other than the retained one did."""
        held = self.terminal
        return held is not None and (
            (held.structured_output, held.subtype, held.is_error)
            != (later.structured_output, later.subtype, later.is_error)
        )

    @property
    def launch_refused(self) -> bool:
        """The session wrote something and none of it was a protocol frame, so it took no turn.

        Argument validation answers this way every time, which is what `RetryPolicy` means by a cause
        known to reproduce. A session killed before it wrote anything reads as neither refused nor
        settled: an interruption leaves both channels empty, while a refusal always states itself.
        """
        return bool(self.first_cause) and not self.protocol_events

    def settle(self, status: int) -> tuple[dict | None, str]:
        """Return the structured result only when the stream honoured the protocol."""
        if self.launch_refused:
            # Quoted only here: with no protocol frame the session ran no tool, so whichever channel
            # the line came from it is the CLI's own, and carries no credential out of a process tree
            # this redactor cannot read.
            quoted = f", the first being: {self.first_cause}" if self.first_cause else ""
            refusal = f"session produced no protocol event{quoted}"
            # A refused launch closes stdin as it exits, so a blocked stream is usually its
            # consequence rather than a second fact. Both are published, the cause first.
            return None, f"{refusal}; {self.blocked}" if self.blocked else refusal
        if self.malformed:
            return None, f"session produced {self.malformed} non-protocol lines"
        if self.blocked:
            return None, self.blocked
        if self.terminal_count == 0:
            return None, f"session exited {status} without a terminal result event"
        if self.conflicting_terminals:
            return (
                None,
                f"session produced {self.terminal_count} conflicting terminal result events; first result retained",
            )
        terminal = self.terminal or message_blocks.TerminalEvent()
        if terminal.is_error or terminal.subtype != message_blocks.ResultSubtype.SUCCESS:
            return None, (
                f"session terminated as {terminal.subtype or 'error'}: "
                f"{kernel_mod.one_line(terminal.result, PUBLISHED_DETAIL_CHARS)}"
            )
        structured = terminal.structured_output
        if not isinstance(structured, dict) or not structured:
            return None, (
                "terminal result event carried no structured_output for the required schema"
            )
        if status != 0:
            return None, f"session exited {status} after its terminal result event"
        return structured, ""


def recovered_response(runs_dir, run_id, *, session_id, attempt):
    """Replay transport validation only after a recorded clean namespace exit.

    Use the last host invocation of this attempt (a correction is a different invocation).
    Conflicting notifications are retained for diagnosis and never selected by guesswork.
    """
    row = session_registry.lookup(runs_dir, run_id, session_id=session_id)
    if (row is None or row.process_state != session_registry.ProcessState.EXITED
            or row.terminal_event != session_registry.CLEAN_PROCESS_EXIT):
        return None
    receipts = [value for value in row.terminal_responses if value.attempt == attempt]
    if not receipts:
        return None
    invocation = receipts[-1].invocation
    stream = OneShotStream(lambda value: value)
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
            request.job_id,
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
    try:
        connection = request.connection or cleanup.enter_context(claude_backend.prepare_connection(
            org_config.load_org_config(layout.project_root), state_directory=Path(layout.history_dir),
            inherited=os.environ, confined=False,
            redactor=services.project_redactor(layout.project_root, layout.database_path),
        ))
    except (ValueError, OSError) as error:
        return SessionOutcome(1, None, f"Claude backend could not be configured: {error}", process_started=False)
    invocation = uuid.uuid4().hex

    def retain_terminal(terminal):
        # The same capture redactor protects this canonical transport receipt and the operator stream.
        # Over the structure, not over its serialized text: the redactor matches a credential by exact
        # value, and serializing first hides any credential holding a character JSON escapes.
        safe_frame = secret_scrub.redact_payload(terminal.payload, connection.redact)
        services.register_session(
            os.path.dirname(request.scan_run_dir), request.run_id, session_id=request.session_identity,
            facts=session_registry.SessionUpdate(
                job_id=request.job_id, attempt=request.attempt, phase=request.phase,
            ),
            terminal_response=message_blocks.TerminalEvent.from_frame(safe_frame),
            response_invocation=invocation,
        )

    stream = OneShotStream(connection.redact, on_terminal=retain_terminal)
    try:
        process = request.popen(
            [*request.command, *connection.arguments], cwd=request.project_root,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            # A byte the session's process tree writes is evidence, not a decoding contract: strict
            # decoding would raise on the reader rather than record what arrived, and a reader that
            # stops reading lets the channel fill and the session block on its own write.
            stderr=subprocess.PIPE, text=True, errors="replace", start_new_session=True,
            env=connection.environment,
        )
    except OSError as error:
        return SessionOutcome(1, None, f"job process could not start: {error}", process_started=False)
    try:
        return _supervise_process(request, services, process, stream)
    finally:
        if process.poll() is None:
            runner_host.stop_owned_process(process, grace_seconds=request.grace_seconds,
                                           poll_seconds=request.poll_seconds)


def _supervise_process(request, services, process, stream):
    _register_process(request, services, process, state=session_registry.ProcessState.RUNNING)
    _start_stop_watch(request, services, process, stream)
    writer = services.thread(
        target=feed_one_shot_packet,
        args=(process, request.instruction, stream),
        daemon=True,
        name=f"dast-job-stdin-{request.job_id}",
    )
    writer.start()
    _consume_output(request, services, process, stream)
    status = int(process.wait())
    writer.join(timeout=THREAD_DRAIN_SECONDS)
    terminal = stream.terminal or message_blocks.TerminalEvent()
    usage = services.session_usage_from_response(terminal.usage, num_turns=terminal.num_turns)
    _register_process(request, services, process, state=session_registry.ProcessState.EXITED,
                      status=status, usage=usage)
    store = WorkflowStore(os.path.dirname(request.scan_run_dir))
    job = next((row for row in store.ledger(request.run_id).jobs if row.job_id == request.job_id), None)
    if job is not None and job.disposition:
        return SessionOutcome(status, None, "operator disposition: namespace supervisor has exited")
    structured, detail = stream.settle(status)
    return SessionOutcome(
        status, structured, detail,
        protocol_conflict=stream.conflicting_terminals,
        launch_refused=stream.launch_refused,
    )


def _register_process(
    request: OneShotRequest,
    services: OneShotServices,
    process: Any,
    *,
    state: str,
    status: int | None = None,
    usage: Any = None,
) -> None:
    services.register_session(
        os.path.dirname(request.scan_run_dir),
        request.run_id,
        session_id=request.session_identity,
        facts=session_registry.SessionUpdate(
            job_id=request.job_id,
            attempt=request.attempt,
            phase=request.phase,
            process_id=process.pid,
            process_state=state,
            **({"terminal_event": session_registry.process_exit_event(status)} if status is not None else {}),
        ),
        **({"usage": usage} if status is not None else {}),
    )


def _start_stop_watch(
    request: OneShotRequest,
    services: OneShotServices,
    process: Any,
    stream: OneShotStream,
) -> None:
    store = WorkflowStore(os.path.dirname(request.scan_run_dir))

    def requested():
        # A terminal transport receipt starts a bounded drain, not another model invocation.
        # Never publish it until the namespace supervisor exits cleanly.
        if stream.terminal is not None:
            return True
        try:
            job = next(row for row in store.ledger(request.run_id).jobs if row.job_id == request.job_id)
            return bool(job.disposition) or job.attempt != request.attempt or job.status != JobStatus.RUNNING
        except (OSError, ValueError, StopIteration):
            # If the ownership record became unreadable, fail closed by stopping the process.
            return True
    services.thread(
        target=services.watch_for_stop,
        kwargs={
            "process": process,
            "sentinel_path": (
                os.path.join(request.spool_dir, services.stop_sentinel_filename) if request.watch_stop else ""
            ),
            "grace_seconds": request.grace_seconds,
            "poll_seconds": request.poll_seconds,
            "requested": requested,
            "mirror_path": (
                os.path.join(
                    request.scan_run_dir, services.stop_sentinel_filename
                )
                if request.mirror_stop and request.watch_stop
                else ""
            ),
        },
        daemon=True,
    ).start()


def _consume_output(
    request: OneShotRequest,
    services: OneShotServices,
    process: Any,
    stream: OneShotStream,
) -> None:
    with services.open_session_log(
        request.run_id, request.session_identity
    ) as log_file, services.stream_appender(
        request.runs_root, request.run_id
    ) as mirror:
        def record(line: str) -> None:
            log_file.write(line + "\n")
            log_file.flush()
            if mirror is not None:
                mirror(line)

        consume_process_output(process, stream, record, thread=services.thread,
                               identity=f"job {request.job_id}")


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
            abandoned = f"the session still holds its diagnostic channel; the rest of it is not recorded for {identity}"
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


def feed_one_shot_packet(process: Any, instruction: str, stream: OneShotStream) -> None:
    """Write the complete packet and close stdin so the session takes one turn."""
    try:
        process.stdin.write(instruction)
        process.stdin.flush()
    except (OSError, ValueError) as error:
        stream.note_stream_failure(
            f"the job's packet could not be delivered to its session: {error}"
        )
        logger.error("one-shot session did not receive its whole packet: %s", error)
    finally:
        with contextlib.suppress(OSError, ValueError):
            process.stdin.close()
