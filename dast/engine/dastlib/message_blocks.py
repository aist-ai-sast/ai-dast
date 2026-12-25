"""The shapes a platform session emits: the frames of its stream and the blocks inside a message.

One owner for reading them, because the engine reads them from two places — a session transcript on
disk and the live stream-json feed — and a reader that answers differently in one of them makes the
two disagree about what a session did.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

logger = logging.getLogger("dast-runner")


class BlockType(StrEnum):
    """The content-block kinds this engine reads. The platform owns the vocabulary; naming it here,
    in the module that reads the blocks, is what stops two readers spelling one kind differently."""

    TEXT = "text"
    THINKING = "thinking"
    TOOL_USE = "tool_use"
    TOOL_RESULT = "tool_result"


#: The tool the client offers a session for returning its structured result.
HAND_IN_TOOL = "StructuredOutput"


class EventType(StrEnum):
    """The stream frames this engine decides on. A frame outside this set is one it reads nothing from."""

    SYSTEM = "system"
    RATE_LIMIT = "rate_limit_event"
    RESULT = "result"
    USER = "user"
    ASSISTANT = "assistant"
    #: A transcript record rather than a stream frame: the client's running account of the session's spend,
    #: per model and across resumes. It also counts calls that leave no assistant message — a page a fetch
    #: summarised on a small model, a request a model's safeguards stopped before the client fell back.
    CLIENT_ACCOUNT = "cost-state"


class SystemSubtype(StrEnum):
    """The `system` frames this engine answers: each one costs or starts work an operator acts on."""

    INIT = "init"
    PERMISSION_DENIED = "permission_denied"
    TASK_STARTED = "task_started"
    TASK_NOTIFICATION = "task_notification"
    #: Carries the whole set of background tasks the session still runs; the client stays alive while
    #: any is listed and wakes the session when one ends.
    BACKGROUND_TASKS_CHANGED = "background_tasks_changed"
    #: The backend refused a model call and the client will repeat it; sent again while a long wait lasts.
    API_RETRY = "api_retry"


class ResultSubtype(StrEnum):
    """The one `result` subtype that settles a turn as done; every other value names how it failed."""

    SUCCESS = "success"


class CapacityRefusal(StrEnum):
    """The `api_retry` errors that mean the backend has no capacity for this account now."""

    RATE_LIMIT = "rate_limit"
    OVERLOADED = "overloaded"


def receipt_of(event) -> str:
    """The id of the input frame the client took into the session's work just now, or `""` for any other frame."""
    replayed = event.get("type") == EventType.USER and event.get("isReplay")
    return str(event.get("uuid") or "") if replayed else ""


def capacity_refusal(event) -> str:
    """The capacity error one frame reports the client is waiting out, or `""` for any other frame."""
    error = str(event.get("error") or "")
    reported = event.get("type") == EventType.SYSTEM and event.get("subtype") == SystemSubtype.API_RETRY
    return error if reported and error in tuple(CapacityRefusal) else ""


class TaskType(StrEnum):
    """The `task_started` task type this engine reports: a subagent the session fanned out."""

    LOCAL_AGENT = "local_agent"


class TaskStatus(StrEnum):
    """The `task_notification` status that needs no report: the task's own narration covers it."""

    COMPLETED = "completed"


class RateLimitStatus(StrEnum):
    """The `rate_limit_info` statuses that still permit calls; any other one restricts them."""

    ALLOWED = "allowed"
    ALLOWED_WARNING = "allowed_warning"


class ToolName(StrEnum):
    """The platform tool names this engine decides on. Only the ones a decision keys on are named."""

    BASH = "Bash"
    MONITOR = "Monitor"
    WEB_FETCH = "WebFetch"
    WRITE = "Write"
    EDIT = "Edit"


#: The tools whose call runs a shell command. Each such call enters the activity trail, is what the audit
#: reconciles the transcript against, and is judged by the pre-tool engagement guard.
SHELL_TOOLS = frozenset({ToolName.BASH, ToolName.MONITOR})


def _as_number(name, value, kind):
    """A platform figure as `kind`, or zero and a published warning.

    Zero rather than a refusal, because the platform owns the figure and the frame around it carries
    the session's result; the warning is there because the figure reaches the session registry's
    durable spend, where a silent zero reads as a session that took no turns and cost nothing.
    """
    try:
        return kind(value or 0)
    except (TypeError, ValueError):
        logger.warning("platform sent %s as %r, which is not a number; recording zero", name, value)
        return kind(0)


@dataclass(frozen=True, slots=True)
class TerminalEvent:
    """The `result` frame that ends a session's turn, with the facts this engine reads named once.

    Holds the frame rather than a copy of its values: the session registry keeps the frame whole as
    transport evidence, and a second place to hold one of its facts is a second place for the two to
    disagree. A dataclass rather than a validated model, because the platform owns this shape and
    refusing a frame over one unexpected value costs the run a result it has already paid for.
    """

    payload: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_frame(cls, frame) -> TerminalEvent:
        """One `result` frame; anything that is not a mapping carries no facts, so it becomes empty."""
        return cls(frame if isinstance(frame, dict) else {})

    @property
    def subtype(self) -> str:
        """How the turn ended, against `ResultSubtype`."""
        return str(self.payload.get("subtype") or "")

    @property
    def is_error(self) -> bool:
        return bool(self.payload.get("is_error"))

    @property
    def result(self) -> Any:
        """The session's own closing text."""
        return self.payload.get("result")

    @property
    def explanation(self) -> str:
        """Why the turn ended as it did: its closing text, or the client's own errors when no turn wrote one."""
        errors = self.payload.get("errors")
        return str(self.result or "; ".join(map(str, errors if isinstance(errors, list) else [])))

    @property
    def structured_output(self) -> Any:
        """What the job's result schema asked for, left unread here for that schema to validate."""
        return self.payload.get("structured_output")

    @property
    def usage(self) -> dict[str, Any]:
        """The platform's closing spend figures, read by `SessionUsage.from_platform_response`."""
        usage = self.payload.get("usage")
        return usage if isinstance(usage, dict) else {}

    @property
    def num_turns(self) -> int:
        return _as_number("num_turns", self.payload.get("num_turns"), int)

    @property
    def took_no_turn(self) -> bool:
        """The client settled this turn itself, as it does for a task that ended: the model answered nothing."""
        return not self.num_turns and not self.structured_output

    @property
    def explains_itself(self) -> bool:
        """The frame says why the session has no answer, so it can stand as the reason."""
        return self.is_error or bool(self.explanation)

    @property
    def total_cost_usd(self) -> float:
        return _as_number("total_cost_usd", self.payload.get("total_cost_usd"), float)

    @property
    def session_id(self) -> str:
        """The platform's own id for the session, which the registry maps back to a job."""
        return str(self.payload.get("session_id") or "")


def content_blocks(row):
    """The dict-shaped content blocks one message row carries; empty when it carries no block list.

    Accepts the row whole: the message may be the row itself or sit under its `message` key, and a
    caller should not have to know which.
    """
    message = row.get("message", row) if isinstance(row, dict) else None
    blocks = message.get("content") if isinstance(message, dict) else None
    return [block for block in blocks if isinstance(block, dict)] if isinstance(blocks, list) else []


def result_text(block):
    """A tool result's payload as text, whichever of the shapes the platform sent it in."""
    content = block.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for part in content:
            # A part that carries text and declares no type still carries text: dropping that shape
            # costs an operator the reason a step failed, which is the whole content of the line
            # `_failure_reason` publishes.
            if isinstance(part, dict) and part.get("type", BlockType.TEXT) == BlockType.TEXT:
                parts.append(str(part.get("text", "")))
            elif isinstance(part, str):
                parts.append(part)
        return "\n".join(parts)
    if isinstance(content, dict):
        return str(content.get("text", "") or content.get("content", "") or "")
    return ""


def command_text(block):
    """The shell command a tool-use block asked for, or empty when it carries no usable input."""
    block_input = block.get("input")
    return str(block_input.get("command", "") or "") if isinstance(block_input, dict) else ""
