"""Durable provenance for every model session that contributes to one run.

Workflow mode creates one top-level session per job and attended mode may use one platform child-agent
transcript per job. The registry is append-by-identity/update-by-fact: the runner knows the job before
launch, while hooks learn the transcript and agent attribution later.
"""

from __future__ import annotations

import fcntl
import functools
import hashlib
import json
import os
import signal
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from dastlib import kernel as kernel_mod, message_blocks, run_folder


class SessionAttribution(BaseModel):
    model_config = ConfigDict(frozen=True)
    job_id: str = ""
    attempt: int = 0
    phase: str = ""


class SessionUsage(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")
    input: int = 0
    output: int = 0
    cache_read: int = 0
    cache_creation: int = 0
    thinking: int = 0
    calls: int = 0

    @model_validator(mode="before")
    @classmethod
    def _non_negative_counts(cls, value):
        value = value if isinstance(value, dict) else {}
        normalized = {}
        for field in cls.model_fields:
            item = value.get(field)
            try:
                parsed = int(item or 0)
            except (TypeError, ValueError):
                parsed = 0
            normalized[field] = max(parsed, 0)
        return normalized

    @classmethod
    def from_platform_response(cls, value: Any, *, num_turns: Any = 0):
        value = value if isinstance(value, dict) else {}
        details = value.get("output_tokens_details")
        details = details if isinstance(details, dict) else {}

        usage = cls(
            input=value.get("input_tokens"),
            output=value.get("output_tokens"),
            cache_read=value.get("cache_read_input_tokens"),
            cache_creation=value.get("cache_creation_input_tokens"),
            thinking=details.get("thinking_tokens"),
            calls=num_turns,
        )
        if not usage.calls and any(
            (
                usage.input,
                usage.output,
                usage.cache_read,
                usage.cache_creation,
                usage.thinking,
            )
        ):
            return usage.model_copy(update={"calls": 1})
        return usage

    @classmethod
    def from_model_usage(cls, value: Any):
        """The spend a client's per-model account states, every model added together; it counts no calls."""
        models = [usage for usage in (value.values() if isinstance(value, dict) else ()) if isinstance(usage, dict)]
        # Each model through the counting validator, which reads an unusable count as zero.
        return functools.reduce(cls.plus, (cls.model_validate({
            "input": usage.get("inputTokens"), "output": usage.get("outputTokens"),
            "cache_read": usage.get("cacheReadInputTokens"), "cache_creation": usage.get("cacheCreationInputTokens"),
            "thinking": usage.get("thinkingTokens"),
        }) for usage in models), cls())

    def observed(self):
        return any(self.model_dump().values())

    def beyond(self, recorded):
        """What this account holds that `recorded` does not, per counter and never negative; no calls."""
        return SessionUsage(**{
            field: max(getattr(self, field) - getattr(recorded, field), 0)
            for field in type(self).model_fields if field != "calls"
        })

    def plus(self, later):
        """This session's spend after one more turn of it. Every field, so a counter added to the shape
        later is summed rather than silently dropped from the total."""
        return SessionUsage(
            **{field: getattr(self, field) + getattr(later, field) for field in type(self).model_fields}
        )


class ProcessState(StrEnum):
    """What the host last observed of a session's own process."""

    RUNNING = "running"
    EXITED = "exited"


class ProcessExitReason(StrEnum):
    EXIT = "process-exit"
    RESULT_STOP = "process-result-stop"
    RESULT_REJECTED = "process-result-rejected"


def process_exit_event(status, *, reason: ProcessExitReason = ProcessExitReason.EXIT) -> str:
    """Preserve the actual status and whether the owner stopped a completed turn."""
    return f"{reason}:{status}"


#: The one terminal event that proves the namespace supervisor finished of its own accord.
CLEAN_PROCESS_EXIT = process_exit_event(0)


def owner_signal_exit(status, sent) -> bool:
    """Whether an exit status reports the signal its owner sent: killed by it, or exiting `128 + signal` as a
    client that handles the signal itself does."""
    return sent is not None and status in (-sent, 128 + sent)


def completed_process_exit(event: str) -> bool:
    """A natural clean exit or a confirmed owner signal after the terminal result."""
    return event == CLEAN_PROCESS_EXIT or event in {
        process_exit_event(status, reason=ProcessExitReason.RESULT_STOP)
        for sig in (signal.SIGTERM, signal.SIGKILL) for status in (-sig, 128 + sig)
    }

#: Left unset when a row is opened, because a writer after this one fills them: spend arrives with a
#: receipt, and the time of work belongs to the writer that did it.
_FILLED_BY_A_LATER_WRITER = {"updated_at", "usage", "terminal_responses", "cost_usd"}


class TerminalReceipt(BaseModel):
    """Redacted transport evidence; receipt is not acknowledgement of publication or process exit."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    attempt: int
    invocation: str
    digest: str
    received_at: str
    event: dict[str, Any]


class SessionRecord(BaseModel):
    model_config = ConfigDict(extra="allow")

    session_id: str = ""
    agent_id: str = ""
    job_id: str = ""
    attempt: int = 0
    session_attempt: int = 0
    phase: str = ""
    agent_type: str = ""
    transcript: str = ""
    #: A transcript path a writer reported for a file that did not exist. Kept beside `transcript`
    #: rather than in it, so the audit can say the platform wrote no transcript for this session
    #: without that answer joining the ones it treats as a prevented reconciliation.
    transcript_unwritten: str = ""
    task: str = ""
    process_id: int = 0
    process_state: str = ""
    terminal_event: str = ""
    registered_at: str = ""
    updated_at: str = ""
    usage: SessionUsage | None = None
    terminal_responses: list[TerminalReceipt] = Field(default_factory=list)
    cost_usd: float = 0.0


class SessionRegistry(BaseModel):
    model_config = ConfigDict(extra="allow")

    version: int = 1
    run_id: str = ""
    sessions: list[SessionRecord] = Field(default_factory=list)


class SessionUpdate(BaseModel):
    """What one writer learned about a session. A blank or zero field is one it learned nothing about,
    which is what lets several writers merge into one row without erasing each other.

    `extra="forbid"` so a misspelt fact fails at the call instead of writing a row that looks complete
    and carries nothing — two of the writers are hook scripts swallowing every exception by design.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    job_id: str = ""
    attempt: int = 0
    session_attempt: int = 0
    phase: str = ""
    agent_type: str = ""
    transcript: str = ""
    transcript_unwritten: str = ""
    task: str = ""
    process_id: int = 0
    process_state: str = ""
    terminal_event: str = ""

    @model_validator(mode="before")
    @classmethod
    def _stated_the_same_way(cls, value):
        """Normalize here rather than at each builder, so `None` and a padded string mean one thing.

        Which fields are counted is read off their own annotations, so a numeric field added later
        keeps in step without a second list of names.
        """
        if not isinstance(value, dict):
            return value
        counted = {
            name for name, field in cls.model_fields.items() if field.annotation is int
        }
        return {
            key: int(item or 0) if key in counted else _text(item)
            for key, item in value.items()
        }


def _text(value):
    return str(value or "").strip()


def _registry(runs_dir, run_id):
    payload = kernel_mod.json_file_or_default(
        run_folder.session_registry_file(runs_dir, run_id), {"version": 1, "sessions": []}
    )
    if isinstance(payload, dict):
        payload = dict(payload)
        rows = payload.get("sessions")
        payload["sessions"] = [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []
    return SessionRegistry.model_validate(payload if isinstance(payload, dict) else {})


def _rows(runs_dir, run_id):
    return list(_registry(runs_dir, run_id).sessions)


def records(runs_dir, run_id):
    """Return the registry in stable insertion order, with no mutable internal object exposed."""
    return tuple(_rows(runs_dir, run_id))


class SessionRegistryUnreadable(OSError):
    """The registry file is there and cannot be read, so what this run registered is unknown."""


def strict_records(runs_dir, run_id):
    """`records`, refusing a registry that is present and not complete JSON.

    The tolerant read answers an unparsable registry with no rows, which a caller cannot tell from a
    run that registered no session. For a projection that is the right trade; for the reconciliation
    that attests the command log was checked, the two answers are opposite, and reading the first as
    the second is how a run with no checkable transcripts is certified as reconciling.
    """
    try:
        kernel_mod.json_if_present(run_folder.session_registry_file(runs_dir, run_id), {})
    except ValueError as error:
        raise SessionRegistryUnreadable(str(error)) from error
    return records(runs_dir, run_id)


def execution_by_job(runs_dir, run_id):
    """Bounded public process and cumulative-spend metadata, without transcripts or result payloads."""
    grouped = {}
    for row in records(runs_dir, run_id):
        if not row.job_id:
            continue
        grouped.setdefault(row.job_id, []).append(row.model_dump(include={
            "session_id", "agent_id", "attempt", "session_attempt", "process_id", "process_state",
            "registered_at", "updated_at", "usage", "cost_usd", "agent_type",
        }))
    return grouped


def lookup(runs_dir, run_id, *, session_id, agent_id="", transcript=""):
    """The canonical provenance row for one session identity or transcript."""
    wanted = (_text(session_id), _text(agent_id))
    transcript = _text(transcript)
    for row in records(runs_dir, run_id):
        if wanted[0] and _identity(row) == wanted:
            return row
        if transcript and _text(row.transcript) == transcript:
            return row
    return None


def attribution(runs_dir, run_id, *, session_id, agent_id="", transcript=""):
    """Typed job provenance already registered by the runner for this model session."""
    row = lookup(runs_dir, run_id, session_id=session_id, agent_id=agent_id, transcript=transcript)
    if row is None and agent_id:
        row = lookup(runs_dir, run_id, session_id=session_id)
    return SessionAttribution(
        job_id=_text(row.job_id if row else ""),
        attempt=int(row.attempt if row else 0),
        phase=_text(row.phase if row else ""),
    )


def _identity(row):
    return (_text(row.session_id), _text(row.agent_id))


def _opened_row(rows, session_id, agent_id):
    """This identity's row, opened from its parent session's identity when the agent is new here.

    Every field but the four a later writer fills is stated rather than left unset, because the
    registry is written with `exclude_unset` and an unset field is absent from the file instead of
    empty in it. Keep `opened` built from keyword arguments: `SessionRecord` allows extras, and a dict
    expansion here would carry a parent's extras into every row opened from it.
    """
    row = next((candidate for candidate in rows if _identity(candidate) == (session_id, agent_id)), None)
    if row is not None:
        return row
    parent = next((candidate for candidate in rows if _identity(candidate) == (session_id, "")), None)
    opened = SessionRecord(
        session_id=session_id,
        agent_id=agent_id,
        job_id=_text(parent.job_id if parent else ""),
        attempt=int(parent.attempt if parent else 0),
        #: Which attempt opened this session, as against which one it is serving. The two differ
        #: whenever a job is handed back for the same question, and the reader that decides what
        #: is live derives the session's identity from this one.
        session_attempt=int(parent.session_attempt if parent else 0),
        phase=_text(parent.phase if parent else ""),
        registered_at=kernel_mod.now_iso(),
    )
    # Re-validating a full dump is what marks every remaining field set, so each one's blank comes
    # from `SessionRecord`'s own default and a field added there is opened without being listed here.
    row = SessionRecord.model_validate(opened.model_dump(exclude=_FILLED_BY_A_LATER_WRITER))
    rows.append(row)
    return row


def _transcript_the_platform_wrote(facts: SessionUpdate, *, agent_id: str) -> SessionUpdate:
    """A CHILD AGENT's transcript moves to `transcript_unwritten` while the path names no file.

    A spawn that stops before its first turn still reaches the stop hook, which reports the path the
    platform would have written; left in `transcript` it is indistinguishable from one removed after
    the fact, and the reconciliation fails the whole run's audit over a session that logged no command.
    Moved rather than dropped, so a writer's report leaves a trace. A parent session's transcript is
    the file every other one hangs off, so one that does not resolve stays in `transcript` and keeps
    failing the audit.
    """
    if not agent_id or not facts.transcript or os.path.isfile(facts.transcript):
        return facts
    return facts.model_copy(update={"transcript": "", "transcript_unwritten": facts.transcript})


def _merge_facts(row, facts: SessionUpdate) -> None:
    """Write every fact this writer states, and leave the ones it says nothing about.

    A writer reporting an earlier attempt than the row already serves is stale and writes nothing.

    The transcript pair is one fact in two fields, so whichever of them this writer states clears the
    other: a later writer that finds the file leaves no "never written" behind it to be reported.
    """
    if facts.attempt and facts.attempt < row.attempt:
        return
    if facts.transcript:
        row.transcript_unwritten = ""
    elif facts.transcript_unwritten:
        row.transcript = ""
    # `exclude_defaults` is the model's own answer to "did this writer state this fact?", so a field
    # added later with a different default needs no second list of blanks here.
    for field, value in facts.model_dump(exclude_defaults=True).items():
        setattr(row, field, value)


def _retain_receipt(row, terminal, attempt, invocation) -> None:
    """One receipt per answer per host invocation, adding the spend that receipt reports.

    A repeat inside one invocation is not a turn; the same answer under a later invocation is, because
    a correction is a different invocation. The cost is kept at its high-water mark.
    """
    # The canonical form is shared; the bare hex is this receipt's own, because a run in flight
    # compares new digests against ones it already stored.
    digest = hashlib.sha256(kernel_mod.canonical_json(terminal.payload).encode()).hexdigest()
    if not any(response.digest == digest and response.invocation == invocation
               for response in row.terminal_responses):
        row.terminal_responses = [*row.terminal_responses, TerminalReceipt(
            attempt=attempt, invocation=invocation, digest=digest,
            received_at=kernel_mod.now_iso(), event=terminal.payload,
        )]
        observed = SessionUsage.from_platform_response(terminal.usage, num_turns=terminal.num_turns)
        row.usage = (row.usage or SessionUsage()).plus(observed)
    row.cost_usd = max(row.cost_usd, terminal.total_cost_usd)


def _add_unreceipted_usage(row, usage: SessionUsage, attempt: int) -> None:
    """Add spend observed by a launch whose own answer left no receipt on this attempt.

    Added, not assigned: a row is one SESSION's spend and a session has as many turns as its job was
    handed back — a correction repairing its own result, a continuation answering the same question
    about changed material. Each turn is observed once, by the launch that watched it end, so the
    row's total is what the session actually cost rather than what its last turn did.
    """
    if not usage.observed():
        return
    if any(response.attempt == attempt for response in row.terminal_responses):
        return
    row.usage = (row.usage or SessionUsage()).plus(usage)


def register(
    runs_dir,
    run_id,
    *,
    session_id,
    agent_id="",
    facts: SessionUpdate | None = None,
    usage=None,
    terminal_response: message_blocks.TerminalEvent | None = None,
    response_invocation="",
):
    """Merge facts about one session/agent identity without erasing facts learned by another writer."""
    session_id, agent_id = _text(session_id), _text(agent_id)
    if not run_id or not session_id:
        return None
    facts = _transcript_the_platform_wrote(facts or SessionUpdate(), agent_id=agent_id)
    registry = run_folder.session_registry_file(runs_dir, run_id)
    lock_path = run_folder.session_registry_lock_file(runs_dir, run_id)
    os.makedirs(os.path.dirname(registry), exist_ok=True)
    with open(lock_path, "w", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        payload = _registry(runs_dir, run_id)
        rows = list(payload.sessions)
        row = _opened_row(rows, session_id, agent_id)
        _merge_facts(row, facts)
        attempt = facts.attempt or row.attempt
        if terminal_response is not None:
            if not response_invocation:
                raise ValueError("terminal response needs its host invocation identity")
            _retain_receipt(row, terminal_response, attempt, response_invocation)
        _add_unreceipted_usage(
            row,
            usage if isinstance(usage, SessionUsage) else SessionUsage.model_validate(usage or {}),
            attempt,
        )
        row.updated_at = kernel_mod.now_iso()
        payload = payload.model_copy(update={"version": 1, "run_id": run_id, "sessions": rows})
        kernel_mod.atomic_write(
            registry,
            json.dumps(payload.model_dump(mode="json", exclude_unset=True), indent=2) + "\n",
        )
        return row.model_copy(deep=True)


def transcript_records(runs_dir, run_id):
    """Every existing transcript once, from the one canonical session registry."""
    found, seen = [], set()
    for row in records(runs_dir, run_id):
        path = _text(row.transcript)
        if path and path not in seen and os.path.isfile(path):
            found.append(row)
            seen.add(path)
    return tuple(found)


def subagent_directories(runs_dir, run_id):
    """All platform subagent directories implied by every registered parent transcript."""
    directories = []
    for row in transcript_records(runs_dir, run_id):
        path = _text(row.transcript)
        if not path.endswith(run_folder.TRANSCRIPT_SUFFIX):
            continue
        candidate = run_folder.subagents_dir(path)
        if os.path.isdir(candidate) and candidate not in directories:
            directories.append(candidate)
    return tuple(directories)
