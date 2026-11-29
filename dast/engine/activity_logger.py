#!/usr/bin/env python3
"""PostToolUse hook — ground-truth activity logger for dast-engine.

Claude Code runs this after every tool call (matcher: Bash). It reads the hook
JSON on stdin and appends a tamper-evident record to the CURRENT run's
activity.jsonl. The HARNESS invokes this, not the agent — so a step the agent
skipped or fabricated simply has no entry here. Never raises; always exit 0.

The row's shape is `run.activity_writer.ActivityRow`, which every capture path constructs, and the
full output is saved under runs/<id>/evidence/auto/<seq>.txt for reproducibility.
"""
import datetime
import json
import os
import sys

from dastlib import current_run as current_run_mod, message_blocks, secret_scrub as secret_scrub_mod
from dastlib.domain.workflow_models import OperatorClassification, OperatorImpact
from dastlib.layout import resolve_project_layout
from dastlib.run import (
    activity_writer as activity_writer_mod,
    operator_actions as operator_actions_mod,
    session_registry as session_registry_mod,
)
from dastlib.workflow import store as workflow_store_mod

_LAYOUT = resolve_project_layout(module_file=__file__)
HIST = _LAYOUT.history_dir
PROJ = _LAYOUT.project_root
DB = _LAYOUT.database_path
RUNS = _LAYOUT.runs_dir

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
    if data.get("tool_name") != message_blocks.ToolName.BASH:
        return
    ti = data.get("tool_input") or {}
    tr = data.get("tool_response")
    command = ti.get("command", "") if isinstance(ti, dict) else str(ti)
    description = ti.get("description", "") if isinstance(ti, dict) else ""
    # normalise tool_response into text + exit code
    out, exit_code = "", None
    if isinstance(tr, dict):
        out = (tr.get("stdout") or "") + (("\n[stderr]\n" + tr["stderr"]) if tr.get("stderr") else "")
        exit_code = tr.get("exit_code", tr.get("returnCodeInterpretation"))
    elif isinstance(tr, str):
        out = tr

    rid = current_run(data.get("session_id") or "")
    if not rid:
        return  # no active DAST run — don't log normal-session commands
    rdir = os.path.join(RUNS, rid)
    os.makedirs(rdir, exist_ok=True)
    # record the platform transcript path so the audit can reconcile against an independent source
    tp = data.get("transcript_path")
    if tp:
        session_registry_mod.register(
            RUNS,
            rid,
            session_id=data.get("session_id") or current_run_mod.session_id(),
            agent_id="",
            facts=session_registry_mod.SessionUpdate(transcript=tp),
        )
    # agent/subagent id. A subagent (Task/Agent tool) tool-call carries `agent_id` + `agent_type` in
    # the PostToolUse payload; the MAIN agent's payload has neither, and session_id/transcript_path are
    # the PARENT's for both, so they cannot distinguish subagents. Stamp the real agent_id so the
    # engine attributes each command to the exact subagent that ran it.
    aid = data.get("agent_id") or "main"
    atype = data.get("agent_type") or ""
    if data.get("agent_id"):
        session_registry_mod.register(
            RUNS,
            rid,
            session_id=data.get("session_id") or current_run_mod.session_id(),
            agent_id=data.get("agent_id") or "",
            facts=session_registry_mod.SessionUpdate(agent_type=atype),
        )
    provenance = session_registry_mod.lookup(
        RUNS,
        rid,
        session_id=data.get("session_id") or current_run_mod.session_id(),
        agent_id=data.get("agent_id") or "",
        transcript=tp or "",
    ) or session_registry_mod.SessionRecord()
    rec_ts = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    # Redact before ANYTHING is written: evidence and the activity row both leave the scanning host.
    redactor = secret_scrub_mod.project_redactor(PROJ, DB)
    command = redactor(command)
    description = redactor(description)
    out = redactor(out)
    rec = activity_writer_mod.ActivityRow(
        ts=rec_ts,
        # Retain session identity so a foreign-session entry remains detectable in the run log.
        session=data.get("session_id") or "",
        job_id=provenance.job_id or "",
        attempt=int(provenance.attempt or 0),
        phase=provenance.phase or "",
        # "applied" or "unavailable": an unredacted log must be visible, not assumed clean.
        redaction=redactor.status,
        agent=aid,
        agent_type=atype,
        tool_use_id=str(data.get("tool_use_id") or ""),
        command=command,
        description=description,
        output=out,
        exit_code=exit_code,
    )
    result = activity_writer_mod.append(
        RUNS,
        rid,
        rec,
        evidence_text=f"$ {command}\n\n{out}",
    )
    if result.corruption_ref:
        workflow_store_mod.record_operator_issue(
            RUNS,
            rid,
            operator_actions_mod.OperatorAction(
                classification=OperatorClassification.EVIDENCE_CORRUPT,
                impact=OperatorImpact.AUDIT,
                action_summary="Review the isolated activity tail and the reconciled transcript entries",
                error="The activity log ended in an incomplete or invalid JSONL suffix after a writer crash",
                session_id=str(data.get("session_id") or ""),
                evidence_refs=(result.corruption_ref,),
                audit_impact="Transcript reconciliation must restore the affected tool record before audit",
            ),
            redactor=redactor,
        )
    if result.appended:
        print(json.dumps(hook_response(result)))


def hook_response(result):
    """Return the minimal model-visible reference for the sequence the writer actually allocated.

    A matched failure signature is named here as well as in the row, because the agent is the party that
    knows whether this command was meant to run the tool — and it is the party that would otherwise draw a
    conclusion from empty output.
    """
    context = (
        f"DAST evidence: activity seq {result.seq}, "
        f"evidence/auto/{result.seq:04d}.txt"
    )
    if result.signals:
        context += (
            f". Tool-failure signature(s) in this output: {', '.join(result.signals)}"
            " — confirm the tool ran before concluding anything from its output."
        )
    return {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": context,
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
