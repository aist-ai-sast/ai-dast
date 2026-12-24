#!/usr/bin/env python3
"""PreToolUse, PostToolUse and PostToolUseFailure hook — ground-truth activity logger for dast-engine.

Claude Code runs this after every tool call, whether it succeeded or failed; it records the shell calls
(`message_blocks.SHELL_TOOLS`), and after any call tells the agent when the kernel killed a process for memory,
which an empty output hides. Before a call it only marks where that agent's watch for kills starts.
It reads the hook JSON on stdin and appends a tamper-evident record to the CURRENT run's
activity.jsonl. The HARNESS invokes this, not the agent — so a step the agent
skipped or fabricated simply has no entry here. Never raises; always exit 0.

The row's shape is `run.activity_writer.ActivityRow`, which every capture path constructs, and the
full output is saved under runs/<id>/evidence/auto/<seq>.txt for reproducibility.
"""
import json
import os
import sys
from contextlib import contextmanager

from dastlib import current_run as current_run_mod, message_blocks
from dastlib.hook_payload import MAIN_AGENT, HookEvent, HookPayload
from dastlib.layout import resolve_project_layout

_LAYOUT = resolve_project_layout(module_file=__file__)

def current_run(session_id=""):
    """The run THIS session armed, or None — then we skip logging.

    Scoped to the session on purpose: a global pointer made an unrelated concurrent session's Bash
    calls land in whichever run was armed, so a run's evidence carried another session's commands.
    """
    return current_run_mod.read_for_session(_LAYOUT.history_dir, session_id)

@contextmanager
def _kill_watch():
    """A watch for kills (`memory_kills`) that cannot be kept costs the notice, never the row."""
    try:
        yield
    except (OSError, ValueError, TypeError, KeyError) as unwatched:
        print(f"activity_logger: kills for memory not watched: {type(unwatched).__name__}: {unwatched}",
              file=sys.stderr)


def main():
    # A payload this hook cannot read names no run, so there is nothing to attribute a report to.
    data = HookPayload.read(sys.stdin)
    rid = current_run(data.session_id) if data is not None else None
    if not rid:
        return  # no active DAST run — don't log normal-session commands
    from dastlib import run_folder
    from dastlib.run import memory_kills

    session, agent = current_run_mod.session_id(data.session_id), data.agent_id or MAIN_AGENT
    marks = run_folder.memory_marks_file(_LAYOUT.runs_dir, rid, session) if session else ""
    if data.hook_event_name == HookEvent.PRE_TOOL_USE.value:
        if marks:
            with _kill_watch():
                memory_kills.watch(marks, agent)
        return
    is_shell = data.tool_name in message_blocks.SHELL_TOOLS
    kill, result = memory_kills.KillNews(), None
    if marks:
        with _kill_watch():
            kill = memory_kills.news(marks, agent, writes_row=is_shell)
    try:
        if is_shell:
            result = _record_shell_call(data, rid, kill.record is not None)
    finally:
        # A row that could not be written must not take the notice with it: the kill is marked as told.
        recorded = result is not None and result.appended
        if kill.tell or recorded:
            print(json.dumps(hook_response(
                result if recorded else None, data.hook_event_name or HookEvent.POST_TOOL_USE.value,
                killed=kill.tell)))
    if recorded and kill.record is not None:
        with _kill_watch():
            memory_kills.mark_recorded(marks, agent, kill.record)


def _record_shell_call(data, rid, killed):
    """Append the row for this shell call and register the session and subagent that made it."""
    command = str(data.tool_input.get("command") or "")
    description = str(data.tool_input.get("description") or "")
    tr = data.tool_response
    # normalise tool_response into text + exit code
    out, exit_code = "", None
    failed = data.hook_event_name == HookEvent.POST_TOOL_USE_FAILURE.value
    if failed:
        out = data.error   # the platform's own account of the failure, which opens with the exit status if there is one
    elif isinstance(tr, dict):
        out = (tr.get("stdout") or "") + (("\n[stderr]\n" + tr["stderr"]) if tr.get("stderr") else "")
        exit_code = tr.get("exit_code", tr.get("returnCodeInterpretation"))
    elif isinstance(tr, str):
        out = tr

    # Imported only for a shell call of an armed run: the hook runs after every tool call of every session,
    # and these modules are slow to load.
    from dastlib.run import hook_activity as hook_activity_mod, session_registry as session_registry_mod

    rdir = os.path.join(_LAYOUT.runs_dir, rid)
    os.makedirs(rdir, exist_ok=True)
    # record the platform transcript path so the audit can reconcile against an independent source
    tp = data.transcript_path
    if tp:
        session_registry_mod.register(
            _LAYOUT.runs_dir,
            rid,
            session_id=data.session_id or current_run_mod.session_id(),
            agent_id="",
            facts=session_registry_mod.SessionUpdate(transcript=tp),
        )
    # agent/subagent id. A subagent (Task/Agent tool) tool-call carries `agent_id` + `agent_type` in
    # the hook payload; the MAIN agent's payload has neither, and session_id/transcript_path are
    # the PARENT's for both, so they cannot distinguish subagents. Stamp the real agent_id so the
    # engine attributes each command to the exact subagent that ran it.
    atype = data.agent_type
    if data.agent_id:
        session_registry_mod.register(
            _LAYOUT.runs_dir,
            rid,
            session_id=data.session_id or current_run_mod.session_id(),
            agent_id=data.agent_id,
            facts=session_registry_mod.SessionUpdate(agent_type=atype),
        )
    return hook_activity_mod.record(
        _LAYOUT, rid, data,
        hook_activity_mod.HookedCall(command=command, output=out, description=description, exit_code=exit_code,
                                      failed=failed, memory_killed=killed),
    )


def hook_response(result, event, *, killed=False):
    """Return what the model is told, as the answer to `event`: the platform reads the context only under the
    name of the event it fired. That is the reference for the sequence the writer actually allocated, where the
    call has a row, and the notice of a process killed for memory, where there is one.

    A matched failure signature is named here as well as in the row, because the agent is the party that
    knows whether this command was meant to run the tool — and it is the party that would otherwise draw a
    conclusion from empty output.
    """
    parts = []
    if result is not None:
        evidence = f"DAST evidence: activity seq {result.seq}, evidence/auto/{result.seq:04d}.txt"
        if result.signals:
            evidence += (
                f". Tool-failure signature(s) in this output: {', '.join(result.signals)}"
                " — confirm the tool ran before concluding anything from its output."
            )
        parts.append(evidence)
    if killed:
        from dastlib.run.memory_kills import SERVICE_NOTICE

        parts.append(SERVICE_NOTICE)
    return {
        "hookSpecificOutput": {
            "hookEventName": event,
            "additionalContext": "\n".join(parts),
        }
    }

if __name__ == "__main__":
    try:
        main()
    except Exception as unlogged:  # noqa: BLE001 - a hook that raises breaks the tool call it follows
        # Named on stderr rather than swallowed: `SessionUpdate` raises on a misspelt fact precisely so
        # the write fails loudly, and a caller that discards the exception spends that protection.
        print(f"activity_logger: {type(unlogged).__name__}: {unlogged}", file=sys.stderr)
    sys.exit(0)
