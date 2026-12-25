"""Render bounded operator log lines from session streams and durable run records."""

from __future__ import annotations

import functools
import json
import os
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass, field

from dastlib import kernel as kernel_mod, message_blocks, run_folder
from dastlib.domain import workflow_models as workflow_models_mod
from dastlib.domain.workflow_models import EventLevel, JobStatus
from dastlib.message_blocks import BlockType
from dastlib.observability import token_usage as token_usage_mod
from dastlib.reporting.command_display import EngineSubcommand, engine_invocations
from dastlib.run import session_registry as session_registry_mod
from dastlib.run.activity_writer import ActivityAlert

# Core milestones; scenario milestones are added from the registry.
_CORE_MILESTONES = (
    (EngineSubcommand.SNAPSHOT, "run armed"),
    (EngineSubcommand.PLAN_BUILD, "check plan built"),
    (EngineSubcommand.SET_ANALYSIS, "change analysis recorded"),
    (EngineSubcommand.EXPORT_FINDINGS, "integrator report exported"),
    (EngineSubcommand.SYNC, "durability snapshot taken"),
)
#: Time-based heartbeat interval; one tool call may run for many minutes.
HEARTBEAT_SECONDS = 300

#: Closed published-level vocabulary, mildest first, derived from `EventLevel` rather than restated:
#: this tuple only renders — a level outside it is published as the mildest one — so a member added to
#: the enum and not here reaches the operator as INFO. The validator is `WorkflowStore.record_event`.
LOG_LEVELS = tuple(level.value for level in EventLevel)


def log_line(level, text):
    """One published line: its level marker, then the text. `level_of` reads the marker back."""
    return f"[{level}] {text}"


def level_of(line):
    """The level a published line carries, or the mildest one for a line that carries none."""
    return next((level for level in EventLevel if line.startswith(f"[{level}]")), EventLevel.INFO)


def parse_line(line):
    """A published line read back as its level and its text. A line with no level marker is the
    mildest level, and all of it is text."""
    level = level_of(line)
    return level, line.removeprefix(f"[{level}]").strip()


#: The shape of a tool name, so a refusal names the tool rather than whatever else that field held.
_TOOL_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")

#: Shape admitted for coverage unit and asset names.
_ASSET_NAME = re.compile(r"[a-z0-9][a-z0-9.-]{0,62}")

#: Character shape for job ids shown in session-end lines; line rendering bounds length.
_JOB_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]*")

#: Display bounds only; callers remain responsible for redaction.
_PROSE_CHARS = 300
_VALUE_CHARS = 140
_DETAIL_CHARS = 300
_TASK_CHARS = 160


@dataclass(frozen=True, slots=True)
class PendingPhrase:
    """One tool call's line, held until its result settles it. `level` is None for a line already
    published at issue, which only a failure of that call corrects. `phrase` is text, or a callable
    resolved with the result that settles it."""

    level: EventLevel | None
    phrase: str | Callable
    failure: str = ""


@dataclass(slots=True)
class StreamCounters:
    """One run stream's running state, carried across every line mapped from it."""

    calls: int = 0
    started: bool = False
    pending: dict[str, PendingPhrase] = field(default_factory=dict)
    rate_limit_state: tuple[str, bool] | None = None
    rate_limited: bool = False
    published_phase_at: str = ""
    workflow_mtime: int | None = None
    workflow_events: set[str] = field(default_factory=set)
    activity_alert_sequences: set[int] = field(default_factory=set)
    heartbeat_activity_count: int = 0
    heartbeat_spend_at: float | None = None
    heartbeat_spend_line: str = ""


@dataclass(frozen=True)
class ActivityProgress:
    """Durable work observed while a one-shot model process is still running."""

    count: int = 0
    last_sequence: int = 0


@dataclass(frozen=True)
class WorkflowProgress:
    """Current assignment names and mechanical completion for the active phase."""

    assignments: tuple[str, ...] = ()
    settled: int = 0
    total: int = 0


def _activity_progress(runs_dir, run_id):
    count = 0
    last_sequence = 0
    try:
        for row, _raw in kernel_mod.jsonl_rows(run_folder.activity_log_file(runs_dir, run_id)):
            if row is None:
                continue
            count += 1
            try:
                last_sequence = max(last_sequence, int(row.get("seq") or 0))
            except (TypeError, ValueError):
                continue
    except OSError:
        pass
    return ActivityProgress(count=count, last_sequence=last_sequence)


def _workflow_progress(runs_dir, run_id, phase):
    payload = kernel_mod.json_file_or_default(run_folder.workflow_jobs_file(runs_dir, run_id), None)
    if not isinstance(payload, dict):
        return WorkflowProgress()
    ledger = workflow_models_mod.JobLedger.model_validate(payload)
    assignments = []
    for job in ledger.jobs:
        if job.status != JobStatus.RUNNING or not (job.objective or job.job_id):
            continue
        objective = _one_line(job.objective or job.job_id, _TASK_CHARS)
        surfaces = tuple(_one_line(value, _VALUE_CHARS) for value in job.scope if value)
        assignments.append(f"{objective} @ {', '.join(surfaces[:2])}" if surfaces else objective)
    phase_jobs = tuple(job for job in ledger.jobs if not phase or job.phase == phase)
    settled_statuses = {JobStatus.COMPLETED, JobStatus.FAILED, JobStatus.PUBLICATION_PENDING}
    settled = sum(job.status in settled_statuses for job in phase_jobs)
    return WorkflowProgress(assignments=tuple(assignments), settled=settled, total=len(phase_jobs))


def activity_alert_lines(runs_dir, run_id, counter=None):
    """Publish newly-observed shell actions whose tool did not do its work, without waiting for the next heartbeat.

    A recognised failure signature makes one, not the exit status alone: a probe of a closed port, a `grep`
    with no match and a `test` all exit non-zero as their ordinary answer. A kill for memory makes its own
    line, which does not call the command failed: the process may have been a neighbouring session's.
    """
    seen = counter.activity_alert_sequences if counter is not None else set()
    lines = []
    try:
        for row, _raw in kernel_mod.jsonl_rows(run_folder.activity_log_file(runs_dir, run_id)):
            alert = ActivityAlert.of(row or {})
            if not alert.seq or alert.seq in seen:
                continue
            seen.add(alert.seq)
            job_id = _one_line(alert.job_id, _VALUE_CHARS)
            subject = f"job {job_id}" if job_id else "current job"
            if alert.memory_killed:
                lines.append(log_line(EventLevel.WARN, f"{subject}: the kernel killed a DAST process for lack of "
                                                       f"memory before evidence seq {alert.seq} was recorded"))
            if not alert.signals:
                continue
            description = _one_line(alert.description, _DETAIL_CHARS)
            suffix = f" — {description}" if description else ""
            lines.append(
                log_line(EventLevel.WARN, f"{subject}: shell action failed at evidence seq {alert.seq} "
                                         f"({', '.join(alert.signals)}){suffix}")
            )
    except OSError:
        pass
    return tuple(lines)


@functools.cache
def _milestones():
    """Return cached core and registered-scenario milestones."""
    from dastlib.scenarios import registry as scenarios_registry

    scenario_rows = tuple((row.name, row.milestone) for row in scenarios_registry.subcommands() if row.milestone)
    return _CORE_MILESTONES + scenario_rows


@functools.cache
def _gate_names():
    """Return the closed set of publishable core and scenario gate names."""
    from dastlib.scenarios import registry as scenarios_registry
    from dastlib.workflow import gates as workflow_gates

    return frozenset(scenarios_registry.gate_names()) | {gate.name for gate in workflow_gates.UNIVERSAL_GATES}


#: How every free-form value on this page is bounded; `kernel` owns the one implementation.
_one_line = kernel_mod.one_line


def _sized(tokens):
    """A token count as a short figure: `1.2M`, `340k`."""
    return f"{tokens / 1e6:.1f}M" if tokens >= 1e6 else f"{round(tokens / 1e3):,}k"


def recorded_coverage(runs_dir, run_id):
    """Read this run's coverage at publication time, or return ``{}``."""
    state = kernel_mod.jload(run_folder.run_state_file(runs_dir, run_id), {}) or {}
    return state.get("coverage") if isinstance(state.get("coverage"), dict) else {}


def recorded_token_usage(runs_dir, run_id):
    """This run's own spend record, or `{}`. Read per publication, for the same reason coverage is."""
    payload = kernel_mod.jload(run_folder.token_usage_file(runs_dir, run_id), {}) or {}
    return payload if isinstance(payload, dict) else {}


def _published_phase_cost(token_reader, counter=None):
    """Return one publishable phase-cost phrase, suppressing an already-seen transition."""
    from dastlib.domain import plan_models as plan_models_mod

    record = (token_reader() if token_reader else {}).get("last_closed_phase") or {}
    if not isinstance(record, dict) or not record.get("calls"):
        return ""
    phase = str(record.get("phase") or "")
    if phase not in plan_models_mod.PHASES:
        return ""
    at = str(record.get("at") or "")
    if not at:
        # Suppression requires a stable publication identity.
        return ""
    if counter is not None:
        if at == counter.published_phase_at:
            return ""
        counter.published_phase_at = at
    return (
        f"step {phase} done — {plan_models_mod.phase_name(phase)} — "
        f"{int(record['calls'])} model calls, {_sized(int(record.get('tokens') or 0))} tokens "
        f"({int(record.get('share_percent') or 0)}% of run so far)"
    )


def _published_run_economy(token_reader):
    """Return the run's measured per-check cost as a publishable phrase."""
    from dastlib.domain import spend_models as spend_models_mod

    record = spend_models_mod.RunEconomy.model_validate((token_reader() if token_reader else {}).get("economy"))
    if not record.measured():
        # No figure rather than a zero one: the milestone still publishes through the caller's fallback.
        return ""
    phrase = f"audit executed — {record.tokens_per_check:,} tokens/check over {record.checks} checks"
    overheads = []
    if record.waits:
        overheads.append(f"{record.waits} wait loops")
    if record.artifact_reads:
        overheads.append(f"{record.artifact_reads} hand-reads of artifacts a query answers for")
    if record.contract_reads:
        overheads.append(f"{record.contract_reads} contract files opened rather than carried in a spawn")
    return f"{phrase} ({', '.join(overheads)})" if overheads else phrase


def _published_coverage(coverage_reader):
    """Render validated durable coverage, or ``""`` when no surface was recorded."""
    from dastlib.domain import plan_models as plan_models_mod

    record = plan_models_mod.SurfaceCoverage.of(coverage_reader() if coverage_reader else {})
    if not record.recorded():
        return ""
    unit = _ASSET_NAME.fullmatch(record.unit) and record.unit
    if not unit:
        return ""
    counts = (
        f"{record.discovered} discovered, {record.reachable} reachable, "
        f"{record.analysed} analysed of {record.planned} planned"
    )
    names = _shaped_names(record.analysed_names)
    beyond = _shaped_names(record.beyond_plan_names)
    phrase = f"{unit} coverage: {counts}"
    if names:
        phrase += f" — {', '.join(names)}"
    if beyond:
        phrase += f" (beyond the plan: {', '.join(beyond)})"
    return phrase


def _shaped_names(names):
    """Return sorted names matching the coverage asset vocabulary."""
    if not isinstance(names, list):
        return []
    return sorted(str(name) for name in names if isinstance(name, str) and _ASSET_NAME.fullmatch(name))


def _flag_raw(command_text, flag):
    """Parse ``--flag value`` or ``--flag=value``; return ``""`` on malformed shell text."""
    try:
        tokens = shlex.split(command_text or "", posix=True) if command_text else []
    except ValueError:
        return ""
    for index, token in enumerate(tokens):
        candidate = ""
        if token == flag:
            candidate = tokens[index + 1] if index + 1 < len(tokens) else ""
        elif token.startswith(flag + "="):
            candidate = token.partition("=")[2]
        if candidate:
            return candidate
    return ""


def _flag_value(command_text, flag, allowed):
    """Return a parsed flag value only when it belongs to the allowed vocabulary."""
    candidate = _flag_raw(command_text, flag)
    return candidate if candidate in allowed else ""


def _flag_text(command_text, flag, limit=_VALUE_CHARS):
    """One free-form flag's value as one clipped line — what the agent wrote, e.g. `--item`, `--detail`."""
    return _one_line(_flag_raw(command_text, flag), limit)


def _at_issue(block, counter, phrase):
    """Publish a milestone at issue time and retain it for a possible failure correction."""
    _hold(block, counter, None, phrase)
    return log_line(EventLevel.INFO, _resolved(phrase, None))


def _on_success(block, counter, phrase, level=EventLevel.INFO, failure=""):
    """Hold a phrase until its result says the step succeeded.

    A verdict and a degraded gate state a fact about the run rather than where it has got to. Published
    at issue, a command that then fails leaves the integrator holding a verdict that was never recorded.
    With no counter to hold state the line is published at issue, which is the best available without
    somewhere to keep it.

    `phrase` may be a callable, and coverage is why: what it reports is what the command WROTE, so reading
    it when the command is issued reads the previous run's record or none at all. A callable is resolved
    when the result settles it, and receives that result.
    """
    if _hold(block, counter, level, phrase, failure):
        return None
    return log_line(level, _resolved(phrase, None))


def _resolved(phrase, result_block):
    """A held phrase as text — called with the result that settled it, if it was deferred."""
    return phrase(result_block) if callable(phrase) else phrase


def _hold(block, counter, level, phrase, failure=""):
    """Remember a phrase and failure label against its tool call when state is available."""
    use_id = block.get("id")
    if counter is None or not isinstance(use_id, str) or not use_id:
        return False
    counter.pending[use_id] = PendingPhrase(level, phrase, failure)
    return True


def _failure_reason(block):
    """Return the first actionable result line after any exit-status marker."""
    for line in message_blocks.result_text(block).splitlines():
        if line.strip() and not line.strip().startswith("Exit code"):
            return _one_line(line, _VALUE_CHARS)
    return ""


def _resolve_pending(event, counter):
    """Resolve every pending tool call represented by one result event, in event order."""
    if counter is None:
        return ()
    published = []
    for block in message_blocks.content_blocks(event):
        if block.get("type") != BlockType.TOOL_RESULT:
            continue
        held = counter.pending.pop(block.get("tool_use_id"), None)
        if held is None:
            continue
        if block.get("is_error"):
            # Never the deferred form here: it would report what the failed command did not write, which
            # is why a deferred phrase is held with a `failure` naming its step.
            reason = _failure_reason(block)
            step = held.failure or (held.phrase if isinstance(held.phrase, str) else "a step")
            published.append(
                log_line(EventLevel.WARN, f"step did not complete: {step}" + (f" — {reason}" if reason else ""))
            )
            continue
        if held.level is None:
            continue
        text = _resolved(held.phrase, block)
        # An empty deferred phrase means the command wrote nothing to report; a bare level marker with
        # no sentence is not a log line.
        if text:
            published.append(log_line(held.level, text))
    return tuple(published)


def _narration_line(event, block, job_reader=None):
    """Render the first bounded narration line with its session or agent identity."""
    text = str(block.get("text") or "").strip()
    if not text:
        return None
    lines = text.splitlines()
    head = _one_line(lines[0], _PROSE_CHARS)
    if not head:
        return None
    agent = _one_line(event.get("subagent_type"), _VALUE_CHARS)
    task = _one_line(event.get("task_description"), 40)
    job = job_reader(event.get("session_id")) if job_reader else ""
    who = f"{agent} [{task}]" if agent and task else (agent or (f"job {job}" if job else "orchestrator"))
    more = f" (+{len(lines) - 1} more lines)" if len(lines) > 1 else ""
    return log_line(EventLevel.INFO, f"{who}: {head}{more}")


#: Rate-limit statuses that still permit calls, a blank one included.
_UNRESTRICTED_RATE_LIMIT = ("", *message_blocks.RateLimitStatus)


def _rate_limit_line(event, counter):
    """Render only changes in the session's rate-limit state."""
    info = event.get("rate_limit_info") or {}
    status = _one_line(info.get("status"), 40)
    window = _one_line(info.get("rateLimitType"), 40)
    overage = bool(info.get("isUsingOverage"))
    state = (status, overage)
    previous = counter.rate_limit_state if counter is not None else None
    if counter is not None:
        counter.rate_limit_state = state
        counter.rate_limited = status not in _UNRESTRICTED_RATE_LIMIT
    if state == previous:
        return None
    if status in ("", message_blocks.RateLimitStatus.ALLOWED) and not overage:
        return log_line(EventLevel.INFO, "model rate limit cleared") if previous else None
    return log_line(
        EventLevel.WARN,
        f"model rate limit: {status or 'reached'}"
        + (f" on the {window} window" if window else "")
        + (", spending overage" if overage else ""),
    )


def rate_limited(counter):
    """Return whether the backend blocks model calls: refused since any session's last answer."""
    return counter is not None and counter.rate_limited


def _capacity_refusal_line(event, counter):
    """Say once that the backend refuses calls for capacity: a compatible one sends no rate-limit event."""
    error = message_blocks.capacity_refusal(event)
    if counter is None or counter.rate_limited or not error:
        return None
    counter.rate_limited = True
    status = _one_line(event.get("error_status"), 10)
    return log_line(
        EventLevel.WARN,
        f"model backend refuses calls: {error}" + (f" (HTTP {status})" if status else "")
        + "; the session waits and repeats the call. If this outlasts the plan's limit, check the account's balance",
    )


def _answered_line(counter):
    """Say that the backend serves calls again, on the first answer after it refused them."""
    if counter is None or not counter.rate_limited:
        return None
    counter.rate_limited = False
    return log_line(EventLevel.INFO, "model backend answers calls again")


def session_job(runs_dir, run_id, session_id):
    """Return the registry's shaped, bounded job id for a session."""
    row = session_registry_mod.lookup(runs_dir, run_id, session_id=str(session_id or ""))
    job_id = str(row.job_id if row else "")
    return _one_line(job_id, _VALUE_CHARS) if _JOB_ID.fullmatch(job_id) else ""


def _session_end_line(event, job_reader=None):
    """Render one job/session end with the platform's closing usage figures."""
    terminal = message_blocks.TerminalEvent.from_frame(event)
    usage = session_registry_mod.SessionUsage.from_platform_response(terminal.usage)
    figures = []
    # Read once: each property re-parses the platform's value on every access.
    turns, cost = terminal.num_turns, terminal.total_cost_usd
    if turns:
        figures.append(f"{turns} turns")
    # All four counts, because they are priced differently and only together say where a session's money
    # went: a large cached prefix re-read every turn costs nothing visible in an output-token figure.
    counted = [
        ("in", usage.input),
        ("out", usage.output),
        ("cache-write", usage.cache_creation),
        ("cache-read", usage.cache_read),
    ]
    if any(count for _key, count in counted):
        figures.append(", ".join(f"{key} {count:,}" for key, count in counted if count))
    if cost:
        figures.append(f"${cost:.2f}")
    job_id = job_reader(terminal.session_id) if job_reader else ""
    subject = f"job {job_id} finished" if job_id else "session finished"
    phrase = f"{subject}: {terminal.subtype or 'unknown'}"
    return log_line(EventLevel.INFO, phrase + (f" — {', '.join(figures)}" if figures else ""))


def _tool_use_line(block, counter, coverage_reader, token_reader):
    """Render mechanical tool milestones; durable domain outcomes come from workflow events."""
    command_text = message_blocks.command_text(block)
    subcommand = next(
        (name for name, arguments in engine_invocations(command_text) if not {"-h", "--help"} & set(arguments)), "",
    )
    if subcommand == EngineSubcommand.GATE_DEGRADED:
        # Work the run was asked for and did not do. Published as a warning so a smaller run does not
        # read as a clean one; the gate name comes from the scenarios' own closed set, and the detail is
        # why the gate could not be met, which is what decides whether an operator must intervene.
        gate = _flag_value(command_text, "--gate", _gate_names())
        detail = _flag_text(command_text, "--detail", _DETAIL_CHARS)
        phrase = f"gate degraded, work skipped: {gate}" if gate else "gate degraded, work skipped"
        return _on_success(block, counter, f"{phrase} — {detail}" if detail else phrase, level=EventLevel.WARN)
    if subcommand == EngineSubcommand.STATE_SET:
        # Deferred: the command refreshes the spend record, so at issue it still holds the
        # previous phase's figure.
        if counter is not None:
            # Counted like every other call, so the heartbeat's "N tool calls" keeps describing
            # the work that went by.
            counter.calls += 1
        return _on_success(
            block, counter, lambda _result: _published_phase_cost(token_reader, counter), failure="recording run state"
        )
    if subcommand == EngineSubcommand.AUDIT:
        # Deferred: `audit` refreshes the spend record as it runs, so at issue it still holds the
        # figure from before the run's closing steps.
        return _on_success(
            block,
            counter,
            lambda _result: _published_run_economy(token_reader) or "audit executed",
            failure="auditing the run",
        )
    if subcommand == EngineSubcommand.RECORD_COVERAGE:
        # Deferred: the phrase reports the record this command writes, so it is read when the result
        # settles the step rather than when the command is issued.
        return _on_success(
            block,
            counter,
            lambda _result: _published_coverage(coverage_reader) or "surface coverage recorded",
            failure="recording surface coverage",
        )
    for prefix, phrase in _milestones():
        if subcommand == prefix:
            return _at_issue(block, counter, phrase)
    # Everything else is one of hundreds of interchangeable probe calls. Counted, so the heartbeat
    # the reader emits on its own clock can say how much work went by; not published one per call.
    if counter is not None:
        counter.calls += 1
    return None


def _permission_denied_line(event, _counter):
    """The WARN line for one refused tool call. A refusal costs the run the way it was taking its next
    step, and which command was refused decides whether the operator has to allow it."""
    tool = str(event.get("tool_name") or "")
    named = f"tool refused: {tool}" if _TOOL_NAME.fullmatch(tool) else "a tool call was refused"
    message = _one_line(event.get("message"), _DETAIL_CHARS)
    return log_line(EventLevel.WARN, named + (f" — {message}" if message else ""))


def _session_start_line(_event, counter):
    """Once per run. The harness resumes a headless session when a background task it started
    completes, and each segment opens with its own init — published every time, one run reads as
    several starts."""
    if counter is not None and counter.started:
        return None
    if counter is not None:
        counter.started = True
    return log_line(EventLevel.INFO, "autonomous session started")


def _task_started_line(event, _counter):
    """A `local_agent` fan-out only: how many runners a wave put out, and what each was given to do."""
    if event.get("task_type") != message_blocks.TaskType.LOCAL_AGENT:
        return None
    return log_line(EventLevel.INFO, f"subagent started: {_one_line(event.get('description'), _TASK_CHARS)}")


def _task_notification_line(event, _counter):
    """Only the ones that did not complete. A completed task's own work is already in its narration,
    while a failed or stopped one explains a plan row that never got a verdict."""
    if event.get("status") == message_blocks.TaskStatus.COMPLETED:
        return None
    return log_line(
        EventLevel.WARN,
        f"task {_one_line(event.get('status'), 40) or 'did not complete'}: "
        f"{_one_line(event.get('summary'), _TASK_CHARS)}",
    )


#: One renderer per system subtype, so the router below stays a router. Each takes the event and the
#: counter and answers one line or nothing.
_SYSTEM_LINES = {
    message_blocks.SystemSubtype.PERMISSION_DENIED: _permission_denied_line,
    message_blocks.SystemSubtype.INIT: _session_start_line,
    message_blocks.SystemSubtype.TASK_STARTED: _task_started_line,
    message_blocks.SystemSubtype.TASK_NOTIFICATION: _task_notification_line,
    message_blocks.SystemSubtype.API_RETRY: _capacity_refusal_line,
}


@dataclass(frozen=True, slots=True)
class _StreamReaders:
    """What a renderer may consult beyond the event: the stream's running state and the three
    run-state readers."""

    counter: StreamCounters | None = None
    coverage_reader: object = None
    token_reader: object = None
    job_reader: object = None


def _system_lines(event, readers):
    render = _SYSTEM_LINES.get(str(event.get("subtype") or ""))
    line = render(event, readers.counter) if render else None
    return (line,) if line else ()


def _rate_limit_lines(event, readers):
    line = _rate_limit_line(event, readers.counter)
    return (line,) if line else ()


def _session_end_lines(event, readers):
    return (_session_end_line(event, readers.job_reader),)


def _tool_result_lines(event, readers):
    return _resolve_pending(event, readers.counter)


def _assistant_lines(event, readers):
    """Every block. A message that narrates and then acts carries both, and a tool call whose block is
    never handled registers nothing to hold: its verdict, its milestone and the correction if the step
    then fails are all lost, and the call goes uncounted — a shorter log that reads exactly like a
    working one. The narration comes first because that is the order the session wrote them in.
    """
    published = [line for line in (_answered_line(readers.counter),) if line]
    for block in message_blocks.content_blocks(event):
        if block.get("type") == BlockType.TEXT:
            line = _narration_line(event, block, readers.job_reader)
        elif block.get("type") == BlockType.TOOL_USE:
            line = _tool_use_line(block, readers.counter, readers.coverage_reader, readers.token_reader)
        else:
            line = None
        if line:
            published.append(line)
    return tuple(published)


#: One renderer per event kind. A kind with no entry publishes nothing, which is how an event this
#: log does not report stays silent rather than needing a branch of its own.
_EVENT_LINES = {
    message_blocks.EventType.SYSTEM: _system_lines,
    message_blocks.EventType.RATE_LIMIT: _rate_limit_lines,
    message_blocks.EventType.RESULT: _session_end_lines,
    message_blocks.EventType.USER: _tool_result_lines,
    message_blocks.EventType.ASSISTANT: _assistant_lines,
}


def map_stream_line(
    raw_line,
    counter=None,
    coverage_reader=None,
    token_reader=None,
    job_reader=None,
):
    """Map one stream event to ordered operator log lines.

    ``counter`` holds issued calls until result events settle them and aggregates ordinary probes.
    """
    try:
        event = json.loads(raw_line)
    except (json.JSONDecodeError, TypeError):
        return ()
    render = _EVENT_LINES.get(str(event.get("type") or ""))
    if render is None:
        return ()
    return render(event, _StreamReaders(counter, coverage_reader, token_reader, job_reader))


def workflow_lines(runs_dir, run_id, counter=None):
    """Render new durable workflow events, re-reading only after ledger mtime changes."""
    path = run_folder.workflow_jobs_file(runs_dir, run_id)
    try:
        stamp = os.stat(path).st_mtime_ns
    except OSError:
        return ()
    if counter is not None and counter.workflow_mtime == stamp:
        return ()
    if counter is not None:
        counter.workflow_mtime = stamp
    payload = kernel_mod.json_file_or_default(path, None)
    if not isinstance(payload, dict):
        # This mirror exists to put a workflow failure in front of an operator, so a ledger it cannot
        # read is itself published — silence here is indistinguishable from a run with no transitions.
        return (
            log_line(
                EventLevel.WARN,
                "The run's workflow job ledger could not be read; job transitions are not "
                "being mirrored into this log.",
            ),
        )
    ledger = workflow_models_mod.JobLedger.model_validate(payload)
    published_ids = counter.workflow_events if counter is not None else set()
    lines = []
    for event in ledger.events:
        level = event.level.upper() if event.level.upper() in LOG_LEVELS else EventLevel.INFO
        message = _one_line(event.message, 900)
        if not event.event_id or event.event_id in published_ids or not message:
            continue
        published_ids.add(event.event_id)
        lines.append(log_line(level, message))
    return tuple(lines)


def heartbeat_line(counter, runs_dir, run_id, elapsed_seconds):
    """Render liveness plus durable phase, activity, workflow, and verdict progress."""
    from dastlib.domain import plan_models as plan_models_mod
    from dastlib.findings import check_publication

    state = kernel_mod.jload(run_folder.run_state_file(runs_dir, run_id), {}) or {}
    phase = str(state.get("phase") or "")
    tally = check_publication.projected_recorded_results(runs_dir, run_id).counts_by_status()
    activity = _activity_progress(runs_dir, run_id)
    previous_activity = counter.heartbeat_activity_count
    counter.heartbeat_activity_count = activity.count
    activity_delta = max(activity.count - previous_activity, 0)
    workflow = _workflow_progress(runs_dir, run_id, phase)
    parts = [
        f"{int(elapsed_seconds // 60)} min elapsed",
        f"{activity.count} recorded shell actions (+{activity_delta} since last update)",
    ]
    if activity.last_sequence:
        parts.append(f"last evidence seq {activity.last_sequence}")
    if phase:
        parts.append(f"phase {phase} — {plan_models_mod.phase_name(phase)}")
    if workflow.total:
        percentage = round(100 * workflow.settled / workflow.total)
        parts.append(f"phase jobs {workflow.settled}/{workflow.total} settled (~{percentage}%)")
    if workflow.assignments:
        parts.append("active: " + "; ".join(workflow.assignments[:2]))
    if tally:
        parts.append("verdicts " + ", ".join(f"{count} {status}" for status, count in sorted(tally.items())))
    spend = _heartbeat_spend(runs_dir, run_id, counter, float(elapsed_seconds))
    if spend:
        parts.append(spend)
    return log_line(EventLevel.INFO, "still working: " + ", ".join(parts))


#: How stale the heartbeat's cached display of the host-published sample may be.
_SPEND_REFRESH_SECONDS = 300


def _heartbeat_spend(runs_dir, run_id, counter, now):
    """Return published model spend; host-only transcripts never cross the gateway boundary."""
    collected_at = counter.heartbeat_spend_at
    if collected_at is None or now - collected_at >= _SPEND_REFRESH_SECONDS:
        counter.heartbeat_spend_at = now
        counter.heartbeat_spend_line = _spend_summary(token_usage_mod.read(runs_dir, run_id).total)
    return counter.heartbeat_spend_line


def _spend_summary(total):
    """One line of the four counts that are priced separately, plus the calls that produced them."""
    if not total.calls:
        return ""
    return (
        f"spend {total.calls:,} calls "
        f"(in {total.input:,}, out {total.output:,}, "
        f"cache-write {total.cache_creation:,}, "
        f"cache-read {total.cache_read:,})"
    )


def spend_lines(runs_dir, run_id):
    """Render the canonical host-published spend, including the last sample before a stop."""
    report = token_usage_mod.read(runs_dir, run_id)
    total = report.total
    if not total.calls:
        return []
    lines = [
        log_line(
            EventLevel.INFO,
            f"model spend: {total.calls:,} calls, {_sized(token_usage_mod.total_tokens(total))} "
            f"tokens (output {total.output:,}, thinking {total.thinking:,})",
        )
    ]
    for title, buckets, describe in (
        (
            "spend by step",
            report.by_phase,
            lambda name: f"{_one_line(name, _VALUE_CHARS)} {report.phase_label(name)}".strip(),
        ),
        ("spend by agent", report.by_agent_type, lambda name: _one_line(name, _VALUE_CHARS)),
    ):
        rows = sorted(buckets.items(), key=lambda row: -token_usage_mod.total_tokens(row[1]))
        described = " · ".join(
            f"{describe(name)}: "
            f"{_sized(token_usage_mod.total_tokens(usage))}, {usage.calls:,} calls"
            for name, usage in rows
            if usage.calls
        )
        if described:
            lines.append(log_line(EventLevel.INFO, f"{title}: {described}"))
    return lines
