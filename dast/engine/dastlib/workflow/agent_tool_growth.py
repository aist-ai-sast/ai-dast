"""Validation and preparation of agent-requested host tool growth."""

from __future__ import annotations

import os

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import agent_execution_models
from dastlib.domain.agent_execution_models import ToolOutcome, is_package_name
from dastlib.run import host_toolchain as host_toolchain_mod
from dastlib.workflow.agent_input_context import is_unread
from dastlib.workflow.agent_result_models import (
    AgentResultInvalid,
    PreparedToolGrowth,
    PreparedToolHistory,
)


def close_tool_estate(layout, decision):
    try:
        packet = agent_execution_models.AgentExecutionInput.model_validate_json(
            decision.agent_input,
            extra="forbid",
        )
    except Exception as error:
        raise AgentResultInvalid(f"prepared close input is unavailable: {error}") from error
    supplied = packet.prepared_context.get("discovery_tool_growth")
    artifacts = supplied.get("tool_growth") if isinstance(supplied, dict) else []
    if not isinstance(artifacts, list) or not artifacts:
        return ()
    try:
        return host_toolchain_mod.assess_tool_growth(
            layout.project_root,
            [
                agent_execution_models.AgentToolGrowthArtifact.model_validate(artifact)
                for artifact in artifacts
                if not is_unread(artifact)
            ],
        )
    except ValueError as error:
        raise AgentResultInvalid(f"tool-growth estate assessment failed: {error}") from error


def evidence_sequences(runs_dir, run_id):
    """The seq of every activity row whose cited evidence file exists in the run folder."""
    found = set()
    try:
        for row, _line in kernel_mod.jsonl_rows(run_folder.activity_log_file(runs_dir, run_id)):
            if row is not None and isinstance(row.get("seq"), int):
                evidence = str(row.get("evidence_file") or "")
                if evidence and os.path.isfile(os.path.join(run_folder.run_dir(runs_dir, run_id), evidence)):
                    found.add(row["seq"])
    except OSError:
        pass
    return found


def prepare_tool_growth(layout, decision, job, result):
    artifact = result.tool_growth
    if artifact is None:
        if result.host_packages:
            raise AgentResultInvalid("host_packages requires one typed tool_growth artifact")
        return None
    _validate_rows(layout, result, artifact)
    history = _prepared_history(decision, result)
    _validate_transition(result, artifact, history)
    merged = _merged_rows(artifact, history)
    persisted = agent_execution_models.AgentToolGrowthArtifact(
        run_id=result.run_id,
        job_id=result.job_id,
        tools=merged,
    )
    return PreparedToolGrowth(
        artifact=persisted,
        path=os.path.join(
            run_folder.tool_growth_dir(layout.runs_dir, result.run_id),
            f"{job.job_id}.json",
        ),
        repeated_missing=any(
            row.outcome == ToolOutcome.NAMED_NOT_SUPPLIED and (row.binary, row.package) in history.by_identity
            for row in artifact.tools
        ),
    )


def _validate_rows(layout, result, artifact):
    if artifact.run_id != result.run_id or artifact.job_id != result.job_id:
        raise AgentResultInvalid("tool_growth identity differs from the held job")
    packages = [row.package for row in artifact.tools]
    binaries = [row.binary for row in artifact.tools]
    if len(packages) != len(set(packages)) or len(binaries) != len(set(binaries)):
        raise AgentResultInvalid("tool_growth may name each package and binary only once")
    if any(not row.binary.strip() or not row.needed_for.strip() for row in artifact.tools):
        raise AgentResultInvalid("tool_growth rows need an exact binary and purpose")
    if any(not is_package_name(row.package) for row in artifact.tools):
        raise AgentResultInvalid("tool_growth accepts distro package names only")
    available = evidence_sequences(layout.runs_dir, result.run_id)
    if any(not row.evidence_seqs or not set(row.evidence_seqs) <= available for row in artifact.tools):
        raise AgentResultInvalid("tool_growth rows need existing job evidence sequences")


def _prepared_history(decision, result):
    try:
        packet = agent_execution_models.AgentExecutionInput.model_validate_json(
            decision.agent_input,
            extra="forbid",
        )
    except Exception as error:
        raise AgentResultInvalid(f"prepared tool history is unavailable: {error}") from error
    previous_rows = [
        row
        for old in packet.tool_growth_history
        if old.run_id == result.run_id and old.job_id == result.job_id
        for row in old.tools
    ]
    previous = {(row.binary, row.package): row for row in previous_rows}
    if len(previous) != len(previous_rows):
        raise AgentResultInvalid("prepared tool history contains duplicate tool rows")
    return PreparedToolHistory(tuple(previous_rows), previous)


def _validate_transition(result, artifact, history):
    requested = set(result.host_packages)
    if requested:
        if any(row.package in requested and (row.binary, row.package) in history.by_identity for row in artifact.tools):
            raise AgentResultInvalid("a previously requested host package cannot be requested again")
        new_requests = [
            row
            for row in artifact.tools
            if row.outcome == ToolOutcome.NAMED_NOT_SUPPLIED and (row.binary, row.package) not in history.by_identity
        ]
        if requested != {row.package for row in new_requests} or any(row.package_version for row in new_requests):
            raise AgentResultInvalid("host_packages must exactly match new named-not-supplied tool_growth rows")
    for row in artifact.tools:
        before = history.by_identity.get((row.binary, row.package))
        if row.outcome == ToolOutcome.INSTALLED:
            if before is None or not row.package_version.strip():
                raise AgentResultInvalid("installed tool_growth needs prior request and exact package version")
        elif row.outcome == ToolOutcome.NAMED_NOT_SUPPLIED and not requested and before is None:
            raise AgentResultInvalid("named-not-supplied without a host request must update a prior tool row")
        elif row.outcome == ToolOutcome.NAMED_NOT_SUPPLIED and before is not None and row.package in requested:
            raise AgentResultInvalid("a previously requested host package cannot be requested again")
        elif row.outcome == ToolOutcome.NOT_ATTEMPTED_ON_TIER and (
            requested or row.package_version or before is not None
        ):
            raise AgentResultInvalid("not-attempted-on-tier is a new no-install observation, not a request or update")


def _merged_rows(artifact, history):
    updates = {(row.binary, row.package): row for row in artifact.tools}
    merged = [updates.pop((row.binary, row.package), row) for row in history.rows]
    merged.extend(updates.values())
    packages = [row.package for row in merged]
    binaries = [row.binary for row in merged]
    if len(packages) != len(set(packages)) or len(binaries) != len(set(binaries)):
        raise AgentResultInvalid("merged tool history may name each package and binary only once")
    return merged
