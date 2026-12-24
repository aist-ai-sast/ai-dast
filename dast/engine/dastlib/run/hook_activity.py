"""The activity row a harness hook records about one tool call: one builder for every hook that writes one.

The activity logger records a call that ran, succeeded or failed; the pre-tool engagement guard one it
refused. Both attribute the row to the job the session is working, redact it the same way and isolate a torn
trail the same way, so a row's shape and its corruption path do not depend on which hook wrote it.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass

from dastlib import current_run as current_run_mod, message_blocks, secret_scrub as secret_scrub_mod
from dastlib.domain.workflow_models import OperatorClassification, OperatorImpact
from dastlib.hook_payload import MAIN_AGENT
from dastlib.run import (
    activity_writer as activity_writer_mod,
    operator_actions as operator_actions_mod,
    session_registry as session_registry_mod,
)
from dastlib.workflow import store as workflow_store_mod


@dataclass(frozen=True)
class HookedCall:
    """What a hook read about one tool call: the command it carried and what came back."""

    command: str
    output: str = ""
    description: str = ""
    #: As `ActivityRow.exit_code`.
    exit_code: int | str | None = None
    #: As `ActivityRow.failed`.
    failed: bool = False
    #: As `ActivityRow.memory_killed`.
    memory_killed: bool = False


def record(layout, run_id, payload, call, *, source=activity_writer_mod.ActivitySource.LIVE_HOOK):
    """Append the row for the tool call `payload` (`HookPayload`, the hook's stdin) describes; the writer's
    result.

    The redacted command and output are saved under the run's evidence, except for a call refused before
    it ran: it ran nothing and has no evidence to keep.
    """
    keep_evidence = source != activity_writer_mod.ActivitySource.REFUSED_BEFORE_EXECUTION
    provenance = session_registry_mod.lookup(
        layout.runs_dir, run_id, session_id=payload.session_id or current_run_mod.session_id(),
        agent_id=payload.agent_id, transcript=payload.transcript_path,
    ) or session_registry_mod.SessionRecord()
    # Redact before anything is written: evidence and the activity row both leave the scanning host.
    redactor = secret_scrub_mod.project_redactor(layout.project_root, layout.database_path)
    command, description, output = redactor(call.command), redactor(call.description), redactor(call.output)
    row = activity_writer_mod.ActivityRow(
        ts=datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        # Retain session identity so a foreign-session entry remains detectable in the run log.
        session=payload.session_id,
        job_id=provenance.job_id or "",
        attempt=int(provenance.attempt or 0),
        phase=provenance.phase or "",
        # "applied" or "unavailable": an unredacted log must be visible, not assumed clean.
        redaction=redactor.status,
        agent=payload.agent_id or MAIN_AGENT,
        agent_type=payload.agent_type,
        tool=payload.tool_name or message_blocks.ToolName.BASH,
        tool_use_id=payload.tool_use_id,
        command=command,
        description=description,
        output=output,
        exit_code=call.exit_code,
        failed=call.failed,
        memory_killed=call.memory_killed,
        source=source,
    )
    result = activity_writer_mod.append(
        layout.runs_dir, run_id, row, evidence_text=f"$ {command}\n\n{output}" if keep_evidence else None,
    )
    if result.corruption_ref:
        workflow_store_mod.record_operator_issue(
            layout.runs_dir,
            run_id,
            operator_actions_mod.OperatorAction(
                classification=OperatorClassification.EVIDENCE_CORRUPT,
                impact=OperatorImpact.AUDIT,
                action_summary="Review the isolated activity tail and the reconciled transcript entries",
                error="The activity log ended in an incomplete or invalid JSONL suffix after a writer crash",
                session_id=payload.session_id,
                evidence_refs=(result.corruption_ref,),
                audit_impact="Transcript reconciliation must restore the affected tool record before audit",
            ),
            redactor=redactor,
        )
    return result
