#!/usr/bin/env python3
"""SubagentStop hook — ingest a finished subagent's Bash calls into the run log.

Main-session PostToolUse hooks do NOT fire for tool calls made inside a subagent
(subagents run isolated). The documented mechanism to capture them is the
`SubagentStop` event, whose payload carries `agent_transcript_path` — the path to
the subagent's own transcript. Claude Code invokes this after every subagent
finishes; we read that transcript and append the subagent's real Bash
command+output pairs to the CURRENT run's activity.jsonl (idempotent).

Docs: https://code.claude.com/docs/en/hooks.md (SubagentStop),
      https://code.claude.com/docs/en/sub-agents.md (transcript location).
Never raises; always exit 0.
"""
import json
import sys

from dastlib import current_run as current_run_mod, run_folder
from dastlib.findings import agent_ingest as agent_ingest_mod
from dastlib.layout import resolve_project_layout
from dastlib.run import session_registry as session_registry_mod

_LAYOUT = resolve_project_layout(module_file=__file__)
HIST = _LAYOUT.history_dir


def current_run(session_id=""):
    """The run THIS session armed, or None — then we skip logging.

    Scoped to the session on purpose: a global pointer made an unrelated concurrent session's Bash
    calls land in whichever run was armed, so a run's evidence carried another session's commands.
    """
    return current_run_mod.read_for_session(HIST, session_id)


def main():
    try:
        data = json.load(sys.stdin)
    except (ValueError, OSError, AttributeError):
        # A payload this hook cannot read names no run, so there is nothing to attribute a report to.
        # Narrow rather than blind: anything else reaches the trailer below, which says so on stderr.
        return
    if data.get("hook_event_name") not in (None, "", "SubagentStop"):
        return
    run_id = current_run(data.get("session_id") or "")
    if not run_id:
        return  # no active DAST run
    transcript_path = data.get("agent_transcript_path")
    agent_id = data.get("agent_id") or ""
    agent_type = data.get("agent_type") or ""
    # Fallback: compose the child's path from the parent transcript the payload carries plus `agent_id`.
    # Whether the derived path names a file is `session_registry.register`'s to decide, like any other
    # path this hook reports.
    if not transcript_path and agent_id and data.get("transcript_path"):
        base = data["transcript_path"]
        if base.endswith(run_folder.TRANSCRIPT_SUFFIX):
            transcript_path = run_folder.subagent_transcript(base, agent_id)
    if transcript_path:
        session_id = data.get("session_id") or current_run_mod.session_id()
        attribution = session_registry_mod.attribution(
            _LAYOUT.runs_dir, run_id, session_id=session_id)
        session_registry_mod.register(
            _LAYOUT.runs_dir,
            run_id,
            session_id=session_id,
            agent_id=agent_id,
            facts=session_registry_mod.SessionUpdate(
                agent_type=agent_type,
                transcript=transcript_path,
                job_id=attribution.job_id,
                attempt=attribution.attempt,
                phase=attribution.phase,
                task=data.get("task_description") or "",
            ),
        )
        agent_ingest_mod.ingest_transcript(_LAYOUT, run_id, transcript_path, agent_id, agent_type)


if __name__ == "__main__":
    try:
        main()
    except Exception as unlogged:  # noqa: BLE001 - a hook that raises breaks the tool call it follows
        # Named on stderr rather than swallowed: `SessionUpdate` raises on a misspelt fact precisely so
        # the write fails loudly, and a caller that discards the exception spends that protection.
        print(f"activity_logger_subagent: {type(unlogged).__name__}: {unlogged}", file=sys.stderr)
    sys.exit(0)
