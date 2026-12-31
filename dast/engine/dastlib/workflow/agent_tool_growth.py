"""Validation and preparation of agent-requested host tool growth."""

from __future__ import annotations

import os

from dastlib import run_folder
from dastlib.domain import agent_execution_models
from dastlib.domain.agent_execution_models import ToolOutcome
from dastlib.run import host_toolchain as host_toolchain_mod
from dastlib.workflow.agent_input_context import is_unread
from dastlib.workflow.agent_input_models import CloseContext
from dastlib.workflow.agent_result_models import (
    AgentResultInvalid,
    PreparedToolGrowth,
)


def close_tool_estate(layout, decision):
    try:
        supplied = CloseContext.handed(decision.packet, "discovery_tool_growth")
    except ValueError as error:
        raise AgentResultInvalid(f"prepared close input is unavailable: {error}") from error
    if supplied is None or not supplied.tool_growth:
        return ()
    try:
        return host_toolchain_mod.assess_tool_growth(
            layout.project_root,
            [
                agent_execution_models.AgentToolGrowthArtifact.model_validate(artifact)
                for artifact in supplied.tool_growth
                if not is_unread(artifact)
            ],
        )
    except ValueError as error:
        raise AgentResultInvalid(f"tool-growth estate assessment failed: {error}") from error


def prepare_tool_growth(layout, packet, job, result):
    """The tool rows this answer adds to those of the job's earlier attempts, or None when it reports none."""
    if result.tool_growth is None:
        return None
    rows = {(row.binary, row.package): row for earlier in packet.tool_growth_history for row in earlier.tools}
    repeated_missing = any(
        row.outcome == ToolOutcome.NAMED_NOT_SUPPLIED and (row.binary, row.package) in rows
        for row in result.tool_growth.tools
    )
    rows.update({(row.binary, row.package): row for row in result.tool_growth.tools})
    return PreparedToolGrowth(
        artifact=agent_execution_models.AgentToolGrowthArtifact(
            run_id=result.run_id, job_id=result.job_id, tools=list(rows.values())),
        path=os.path.join(run_folder.tool_growth_dir(layout.runs_dir, result.run_id), f"{job.job_id}.json"),
        repeated_missing=repeated_missing,
    )
