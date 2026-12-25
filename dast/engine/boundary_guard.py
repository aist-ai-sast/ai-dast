#!/usr/bin/env python3
"""PreToolUse hook — refuses a tool call that names a host the run's engagement excludes.

The harness runs this before every tool call; it judges a shell call (`message_blocks.SHELL_TOOLS`), a
WebFetch, and a Write or Edit of a file that runs (`_tool_fields`), and lets every other call through. It
reads the run this session armed (`current_run.read_for_session`, as the activity logger does) and asks
that run's one boundary statement (`workflow.facts.engagement_boundary`) about every host the call names.
A call naming an excluded host is denied with the reason, which the agent reads and works around; the
network itself is not restricted.

Whether the session armed a run is read with the standard library alone, before the engine loads, so a
session that armed none is never guarded, whatever interpreter runs the hook. Inside an armed run the guard
fails closed: a call it cannot judge — the engine cannot load, or the boundary cannot be read — is refused
(exit 2), because a guard that lets through what it could not read guards nothing. A refused shell call is
then written to the activity trail as refused-before-execution, after the refusal is given, so a trail that
cannot be written costs the record and never the refusal.
"""

import os
import re
import shlex
import sys
import urllib.parse
from dataclasses import dataclass

try:
    # Standard library only, on any Python: enough to tell whether this session armed a run.
    from dastlib import current_run as current_run_mod
    from dastlib.hook_payload import HookPayload, denial
    from dastlib.layout import resolve_project_layout

    _LAYOUT = resolve_project_layout(module_file=__file__)
except Exception as unloaded:  # noqa: BLE001 - without them no session can be told armed or not
    print(f"boundary_guard: the hook cannot read which run this session armed ({type(unloaded).__name__}: "
          f"{unloaded}); this call was not run.", file=sys.stderr)
    sys.exit(2)

#: A token that can name a host in free text: a URL's authority, a dotted name (internationalised labels
#: included) or IPv4 address, an IPv6 address (IPv4-mapped included), an address with its `/prefix` — a range a
#: scanner sweeps. Free text has no grammar to parse; each candidate is then read by `host_scope.canonical_host`,
#: which refuses non-hosts. A URL's authority ends where shell syntax begins, so `http://h;echo` and
#: `(curl http://h)` still name `h`. A scheme and a first label are bounded, a label at DNS's 63 characters: a
#: long unbroken token, such as encoded data, is otherwise read again from each of its characters.
_HOST_TOKEN = re.compile(
    r"[a-zA-Z][a-zA-Z0-9+.-]{0,30}://\[?[^\s/?#\]'\"`;|&()<>,{}$\\]+\]?"
    r"|[\w*](?:[\w-]{0,61}\w)?(?:\.[\w-]+)+(?:/\d{1,3}(?!\w))?"
    r"|\[?[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:\.\d{1,3}){0,3}\]?(?:/\d{1,3}(?!\w))?"
)

#: Files whose content runs: a host written into one is contacted when it runs.
_SCRIPT_SUFFIXES = (".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".ts", ".rb", ".pl", ".php", ".go", ".ps1")

def _tool_fields(message_blocks):
    """The fields of each tool's input that can carry a host; a tool not listed reaches none."""
    return {
        message_blocks.ToolName.BASH: ("command",),
        message_blocks.ToolName.MONITOR: ("command", "ws"),
        message_blocks.ToolName.WEB_FETCH: ("url",),
        message_blocks.ToolName.WRITE: ("content",),
        message_blocks.ToolName.EDIT: ("new_string",),
    }


def _subject(message_blocks, tool_name, tool_input):
    """The text of this call that can carry a host, `""` for a call the guard does not judge."""
    fields = _tool_fields(message_blocks).get(tool_name, ())
    if not fields or not isinstance(tool_input, dict):
        return ""
    text = "\n".join(str(tool_input.get(name) or "") for name in fields)
    if tool_name in (message_blocks.ToolName.WRITE, message_blocks.ToolName.EDIT):
        path = str(tool_input.get("file_path") or "")
        if not (path.endswith(_SCRIPT_SUFFIXES) or text.startswith("#!")):
            return ""
    if tool_name in message_blocks.SHELL_TOOLS and (argv := _engine_cli_argv(text)) is not None:
        # The engine's own CLI runs no shell text: a host it reaches is a one-word argument, and an argument
        # holding whitespace is prose — a verdict's reasoning that names an excluded host contacts nothing.
        return "\n".join(token for token in argv if not any(char.isspace() for char in token))
    return text


def _engine_cli_argv(command):
    """The argv of `command` when it is exactly one call of the engine's `dast` CLI and nothing else, else
    `None`: any substitution, operator, redirection or second line makes it shell text, judged whole."""
    if any(mark in command for mark in ("$(", "`", "<(", ">(", "\n")):
        return None
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    # bash starts a comment only at the start of a word; shlex's default would end the command at a `#`
    # inside one (`x#y; curl …`) and hide the rest of the line from the guard.
    lexer.commenters = ""
    try:
        argv = list(lexer)
    except ValueError:
        return None
    if not argv or os.path.basename(argv[0]) != "dast":
        return None
    if any(token and set(token) <= set(lexer.punctuation_chars) for token in argv):
        return None
    return argv


def _excluded_host(text, boundary):
    """`(token, exclude entry)` for the first excluded host the text names, or `None`.

    A client splits a URL before it decodes any part, so a URL's authority is read as written: decoding first
    turns an escape in its user part (`p%5Bw@`) into URL syntax and hides the host. Everything else is read
    decoded, as the server it reaches reads it: `q=%25.app.test` names `app.test`, not `25.app.test`.
    """
    as_written = [token for token in _HOST_TOKEN.findall(text) if "://" in token]
    for token in (*as_written, *_HOST_TOKEN.findall(urllib.parse.unquote(text))):
        # A `/digits` after an address is a range, or a path on a bare address: both readings are judged.
        for candidate in dict.fromkeys((token, token.split("/", 1)[0])):
            if entry := boundary.exclusion_of(candidate):
                return candidate, entry
    return None


def _refusal(run_id, text):
    """The reason this call is refused, or `""` when the engagement admits every host it names."""
    # Imported only for a session that armed a run, and the boundary only for a target that excludes
    # anything: every tool call of every session pays for this hook.
    from dastlib.registry import targets as targets_mod

    if not targets_mod.engagement_exclusions(_LAYOUT.runs_dir, run_id):
        return ""
    from dastlib.workflow import facts as facts_mod

    hit = _excluded_host(text, facts_mod.engagement_boundary(_LAYOUT.runs_dir, run_id))
    if hit is None:
        return ""
    token, entry = hit
    return (
        f"{token} is outside this engagement (the target excludes {entry!r}); this call was not run. Do not "
        "contact it by any route. If what you saw there matters, report it as a scope relation without "
        "contacting it."
    )


def _record_refusal(run_id, payload, text, reason):
    """Write the refused shell call to the trail; the refusal stands whether or not this succeeds."""
    try:
        from dastlib.run import activity_writer as activity_writer_mod, hook_activity as hook_activity_mod

        hook_activity_mod.record(
            _LAYOUT, run_id, payload, hook_activity_mod.HookedCall(command=text, output=reason),
            source=activity_writer_mod.ActivitySource.REFUSED_BEFORE_EXECUTION,
        )
    except Exception as unrecorded:  # noqa: BLE001 - the refusal was already given; only the record is lost
        print(f"boundary_guard: refusal not recorded: {type(unrecorded).__name__}: {unrecorded}", file=sys.stderr)


@dataclass(frozen=True)
class _ArmedCall:
    """A call of a session that armed a run."""

    payload: HookPayload
    run_id: str


def _armed_call(stdin):
    """The call on `stdin` when its session armed a run that exists, or `None` — read with the standard library
    alone."""
    payload = HookPayload.read(stdin)
    if payload is None:
        return None
    run_id = current_run_mod.read_for_session(_LAYOUT.history_dir, payload.session_id)
    if not run_id or not os.path.isdir(os.path.join(_LAYOUT.runs_dir, run_id)):
        return None
    return _ArmedCall(payload, run_id)


def _judged(call):
    """`(text, reason)` for an armed call: the text it can name a host in, and why it is refused (`""` when it
    is not). Loads the engine, which an armed run needs."""
    from dastlib import message_blocks

    text = _subject(message_blocks, call.payload.tool_name, call.payload.tool_input)
    return text, (_refusal(call.run_id, text) if text else "")


def main():
    """The hook's exit status: 0 to let the call run or deny it by its JSON answer, 2 to refuse it."""
    call = _armed_call(sys.stdin)
    if call is None:
        return 0
    try:
        text, reason = _judged(call)
    except Exception as unjudged:  # noqa: BLE001 - an armed run's call the guard cannot judge is refused
        print(
            f"boundary_guard: this call was not run, because the engagement boundary could not be judged "
            f"({type(unjudged).__name__}: {unjudged}). Report this; do not retry the call another way.",
            file=sys.stderr,
        )
        return 2
    if not reason:
        return 0
    print(denial(reason), flush=True)
    from dastlib import message_blocks

    if call.payload.tool_name in message_blocks.SHELL_TOOLS:
        _record_refusal(call.run_id, call.payload, text, reason)
    return 0


if __name__ == "__main__":
    sys.exit(main())
