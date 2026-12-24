"""Reconcile what a session transcript shows into the run's activity trail."""

import datetime
import os

from dastlib import run_folder, secret_scrub as secret_scrub_mod
from dastlib.domain.workflow_models import OperatorClassification, OperatorImpact
from dastlib.findings import transcript_reader as transcript_reader_mod
from dastlib.hook_payload import MAIN_AGENT
from dastlib.run import (
    activity_writer as activity_writer_mod,
    operator_actions as operator_actions_mod,
    session_registry as session_registry_mod,
)
from dastlib.workflow import store as workflow_store_mod


def _record_unreadable_transcript(layout, run_id, provenance, error_text, redactor):
    """Hand an operator the one session whose commands could not be reconciled."""
    workflow_store_mod.record_operator_issue(
        layout.runs_dir,
        run_id,
        operator_actions_mod.OperatorAction(
            classification=OperatorClassification.EVIDENCE_CORRUPT,
            impact=OperatorImpact.AUDIT,
            action_summary="Recover the unreadable session transcript and reconcile its commands",
            error=error_text,
            session_id=str(provenance.session_id or ""),
            audit_impact="Verdicts resting on this session's commands cannot be reconciled against its transcript",
        ),
        redactor=redactor,
    )


def ingest_transcript(layout, run_id, transcript_path, agent_id, agent_type=""):
    """Reconcile one session transcript's Bash calls into the activity trail. Idempotent.

    Returns the number of NEW entries appended.
    """
    if not (run_id and transcript_path and os.path.exists(transcript_path)):
        return 0
    runs_dir = layout.runs_dir
    run_dir = os.path.join(runs_dir, run_id)
    if not os.path.isdir(run_dir):
        return 0
    provenance = session_registry_mod.lookup(runs_dir, run_id, session_id="", transcript=transcript_path)
    if provenance is None:
        parent = next(
            (
                row
                for row in session_registry_mod.transcript_records(runs_dir, run_id)
                # The emptiness test is this expression's own, not a guarantee borrowed from the
                # reader two functions away: a blank parent would make the prefix `/` and claim every
                # absolute path as its child.
                if (children := run_folder.subagents_dir(row.transcript))
                and transcript_path.startswith(children + os.sep)
            ),
            None,
        )
        provenance = session_registry_mod.register(
            runs_dir,
            run_id,
            session_id=str(parent.session_id if parent else "agent-" + (agent_id or "unknown")),
            agent_id=agent_id or "subagent",
            facts=session_registry_mod.SessionUpdate(
                agent_type=agent_type,
                transcript=transcript_path,
                job_id=str(parent.job_id if parent else ""),
                attempt=int(parent.attempt if parent else 0),
                phase=str(parent.phase if parent else ""),
            ),
        )
    provenance = provenance or session_registry_mod.SessionRecord()
    redactor = secret_scrub_mod.project_redactor(layout.project_root, layout.database_path)
    try:
        calls = transcript_reader_mod.shell_calls(transcript_path)
    except OSError as unreadable:
        # Recorded rather than returned as a bare zero, which the caller cannot tell from a transcript
        # holding no Bash call: the commands this session ran are then absent from the trail and the
        # audit downgrades the verdicts resting on them with nothing saying why.
        _record_unreadable_transcript(
            layout, run_id, provenance,
            f"{type(unreadable).__name__} reading {os.path.basename(transcript_path)}: {unreadable}",
            redactor,
        )
        return 0
    if not calls:
        return 0
    agent_id = agent_id or "subagent"
    appended = 0
    corruption_refs = set()
    for call in calls:
        # Same redaction as the live hook, and for the same reason: credentials are routinely present
        # on a scanner command line and both artifacts leave the host.
        output = redactor(call.output)
        command_text = redactor(call.command)
        record = activity_writer_mod.ActivityRow(
            ts=call.ts or datetime.datetime.now().isoformat(timespec="seconds"),
            agent=agent_id,
            agent_type=agent_type or "",
            session=provenance.session_id or "",
            job_id=provenance.job_id or "",
            attempt=int(provenance.attempt or 0),
            phase=provenance.phase or "",
            command=command_text,
            output=output,
            redaction=redactor.status,
            exit_code=call.exit_code,
            failed=call.failed,
            tool=call.tool,
            tool_use_id=call.tool_use_id,
            source=activity_writer_mod.ActivitySource.TRANSCRIPT_RECONCILIATION,
        )
        result = activity_writer_mod.append(
            runs_dir,
            run_id,
            record,
            evidence_text=f"$ {command_text}\n\n{output}",
        )
        appended += int(result.appended)
        if result.corruption_ref:
            corruption_refs.add(result.corruption_ref)
    if corruption_refs:
        workflow_store_mod.record_operator_issue(
            runs_dir,
            run_id,
            operator_actions_mod.OperatorAction(
                classification=OperatorClassification.EVIDENCE_CORRUPT,
                impact=OperatorImpact.AUDIT,
                action_summary="Review the isolated activity tail and transcript reconciliation",
                error="Transcript reconciliation isolated an incomplete or invalid activity JSONL suffix",
                session_id=str(provenance.session_id or ""),
                evidence_refs=tuple(sorted(corruption_refs)),
                recovery_actions=({"action": "transcript-reconciliation", "entries_added": appended},),
                audit_impact="Audit must verify that every cited command exists after reconciliation",
            ),
            redactor=redactor,
        )
    return appended


def ingest_run_subagents(layout, run_id):
    """Backfill: ingest every agent-*.jsonl in the run's session subagents dir. Idempotent.

    Returns (files_ingested, entries_appended).
    """
    import glob

    subagent_dirs = session_registry_mod.subagent_directories(layout.runs_dir, run_id)
    if not subagent_dirs:
        return (0, 0)
    files = 0
    entries = 0
    seen = set()
    for subagents_dir in subagent_dirs:
        pattern = os.path.join(subagents_dir, run_folder.SUBAGENT_TRANSCRIPT_GLOB)
        for transcript_path in sorted(glob.glob(pattern)):
            if transcript_path in seen:
                continue
            seen.add(transcript_path)
            agent_id = run_folder.subagent_id(transcript_path)
            appended = ingest_transcript(layout, run_id, transcript_path, agent_id)
            if appended:
                files += 1
                entries += appended
    return (files, entries)


def ingest_run_transcripts(layout, run_id):
    """Reconcile top-level sessions and their subagents through one idempotent writer."""
    import glob

    files = 0
    entries = 0
    seen = set()
    for row in session_registry_mod.transcript_records(layout.runs_dir, run_id):
        transcript_path = str(row.transcript or "")
        if not transcript_path or transcript_path in seen:
            continue
        seen.add(transcript_path)
        appended = ingest_transcript(
            layout,
            run_id,
            transcript_path,
            str(row.agent_id or MAIN_AGENT),
            str(row.agent_type or ""),
        )
        if appended:
            files += 1
            entries += appended
    for subagents_dir in session_registry_mod.subagent_directories(layout.runs_dir, run_id):
        pattern = os.path.join(subagents_dir, run_folder.SUBAGENT_TRANSCRIPT_GLOB)
        for transcript_path in sorted(glob.glob(pattern)):
            if transcript_path in seen:
                continue
            seen.add(transcript_path)
            appended = ingest_transcript(layout, run_id, transcript_path, run_folder.subagent_id(transcript_path))
            if appended:
                files += 1
                entries += appended
    return files, entries
