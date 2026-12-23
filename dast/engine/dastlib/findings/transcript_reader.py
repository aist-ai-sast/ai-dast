"""What one session transcript shows about the Bash calls it recorded."""

from __future__ import annotations

from dataclasses import dataclass

from dastlib import kernel as kernel_mod, message_blocks
from dastlib.message_blocks import BlockType


class TranscriptUnreadable(OSError):
    """A registered transcript cannot be read far enough to say what it shows.

    An `OSError`, because that is the one failure its callers already distinguish from a transcript
    showing no call, and because a row this reader cannot parse leaves it unable to make that claim.
    """


@dataclass(frozen=True, slots=True)
class TranscriptShellCall:
    """One shell call (`message_blocks.SHELL_TOOLS`) a transcript shows, identified by the platform's own
    tool-use id."""

    tool_use_id: str
    ts: str
    command: str
    tool: message_blocks.ToolName = message_blocks.ToolName.BASH
    output: str = ""
    exit_code: int | None = None
    #: The platform's own mark on the result.
    failed: bool = False


def _stamped_blocks(transcript_path):
    """Each content block the transcript carries, with the timestamp of the row carrying it.

    An unparsable last line is the tail of a transcript still being appended to and is skipped. One
    anywhere else is corruption, and raises: silently dropping it would lower the count the audit
    reconciles against the hook's log, which moves that check toward reporting a lost firing as OK.
    """
    unparsed, unparsed_chars, row_number = 0, 0, 0
    for row, line in kernel_mod.jsonl_rows(transcript_path):
        row_number += 1
        if unparsed:
            raise TranscriptUnreadable(
                f"unparsable row {unparsed} of {row_number} or more, {unparsed_chars} character(s), "
                f"before the end of the transcript"
            )
        if row is None:
            # The row's position and size, never its content: a transcript is not redacted, and this
            # reason reaches the audit's stdout and the operator stream. The sibling that records the
            # same failure as an operator issue redacts; not carrying the bytes needs no redactor at
            # all, and says as much for a reader deciding whether the file is truncated or corrupt.
            unparsed, unparsed_chars = row_number, len(line)
            continue
        timestamp = str(row.get("timestamp") or "")
        for block in message_blocks.content_blocks(row):
            yield timestamp, block


def shell_calls(transcript_path) -> tuple[TranscriptShellCall, ...]:
    """Every distinct shell call one transcript shows, in the order it first appears.

    Distinct by the call's own tool-use id: a transcript carries one assistant message in more than
    one row, so a second row bearing an id is the same call rather than another one, and the call is
    stamped by the first of those rows that carries a timestamp. A block the platform left without an
    id is not counted, because nothing downstream can tell it from a repeat.

    Raises OSError when the transcript cannot be read — a different answer from a transcript that
    shows no call.
    """
    started: dict[str, tuple[str, str]] = {}
    tools: dict[str, str] = {}
    outputs: dict[str, str] = {}
    exit_codes: dict[str, int | None] = {}
    failed: set[str] = set()
    for timestamp, block in _stamped_blocks(transcript_path):
        if block.get("type") == BlockType.TOOL_USE and block.get("name") in message_blocks.SHELL_TOOLS:
            tool_use_id = str(block.get("id") or "")
            if tool_use_id:
                tools.setdefault(tool_use_id, str(block.get("name")))
                # The first STAMPED row settles the call: it is the platform's own record of what it
                # sent, and a repeat carries no timestamp — so keying the stamp on first occurrence
                # would leave the call unstamped whenever a repeat comes first, and an unstamped call
                # is counted whatever the run window says. Its command wins for the same reason; an
                # unstamped row's command is kept only to fill what the stamped row left empty, and
                # the first such row wins so repeats cannot overwrite one another.
                stamp, known_command = started.get(tool_use_id, ("", ""))
                command = message_blocks.command_text(block)
                settles = bool(timestamp) and not stamp
                started[tool_use_id] = (
                    stamp or timestamp,
                    command if settles and command else (known_command or command),
                )
        elif block.get("type") == BlockType.TOOL_RESULT and str(block.get("tool_use_id") or "") in started:
            # Only for a shell call this transcript already showed. Every other tool's result — a Read,
            # a Grep, a fetched page — would otherwise be held in full for a caller that wants nothing
            # from it: the audit reads these calls to count them.
            content = block.get("content")
            outputs[str(block["tool_use_id"])] = message_blocks.result_text(block)
            if block.get("is_error"):
                failed.add(str(block["tool_use_id"]))
            if isinstance(content, dict):
                exit_codes[str(block["tool_use_id"])] = content.get("exit_code")
    return tuple(
        TranscriptShellCall(
            tool_use_id=tool_use_id,
            ts=timestamp,
            command=command,
            tool=message_blocks.ToolName(tools[tool_use_id]),
            output=outputs.get(tool_use_id, ""),
            exit_code=exit_codes.get(tool_use_id),
            failed=tool_use_id in failed,
        )
        for tool_use_id, (timestamp, command) in started.items()
    )
