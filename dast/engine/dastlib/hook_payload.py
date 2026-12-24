"""What a harness hook receives on stdin about one tool call, read once into a typed record, and how it refuses one.

Standard library only, on any Python: the hooks read it for every tool call of every session, armed or not.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

#: The name a session's own agent is recorded under; the harness names only its subagents.
MAIN_AGENT = "main"


class HookEvent(str, Enum):  # noqa: UP042 - StrEnum needs 3.11; this module loads on any Python
    """The harness events the engine's hooks answer (`str, Enum` rather than `StrEnum`: this module loads on
    any Python, so a hook can tell an armed session from one that armed nothing before the engine loads)."""

    PRE_TOOL_USE = "PreToolUse"
    POST_TOOL_USE = "PostToolUse"
    #: A call that ran and failed: a non-zero exit, a timeout. `PostToolUse` does not fire for it.
    POST_TOOL_USE_FAILURE = "PostToolUseFailure"
    SUBAGENT_STOP = "SubagentStop"


def _text(value) -> str:
    return str(value) if value is not None else ""


@dataclass(frozen=True)
class HookPayload:
    """The fields the engine's hooks read; a field the harness left out reads as empty."""

    session_id: str = ""
    hook_event_name: str = ""
    agent_id: str = ""
    agent_type: str = ""
    transcript_path: str = ""
    #: A finished subagent's own transcript and the task it was given (`SubagentStop`).
    agent_transcript_path: str = ""
    task_description: str = ""
    tool_name: str = ""
    tool_use_id: str = ""
    tool_input: dict = field(default_factory=dict)
    tool_response: Any = None
    #: What came back from a call that failed (`PostToolUseFailure`), in place of `tool_response`.
    error: str = ""

    @classmethod
    def read(cls, stream):
        """The payload on `stream`, or `None` when it is not a JSON object."""
        try:
            data = json.load(stream)
        except (ValueError, OSError):
            return None
        if not isinstance(data, dict):
            return None
        return cls(
            session_id=_text(data.get("session_id")),
            hook_event_name=_text(data.get("hook_event_name")),
            agent_id=_text(data.get("agent_id")),
            agent_type=_text(data.get("agent_type")),
            transcript_path=_text(data.get("transcript_path")),
            agent_transcript_path=_text(data.get("agent_transcript_path")),
            task_description=_text(data.get("task_description")),
            tool_name=_text(data.get("tool_name")),
            tool_use_id=_text(data.get("tool_use_id")),
            tool_input=data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {},
            tool_response=data.get("tool_response"),
            error=_text(data.get("error")),
        )


def denial(reason: str) -> str:
    """A `PreToolUse` hook's answer that stops the call and gives the session the reason."""
    return json.dumps({
        "hookSpecificOutput": {
            "hookEventName": HookEvent.PRE_TOOL_USE.value,
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    })
