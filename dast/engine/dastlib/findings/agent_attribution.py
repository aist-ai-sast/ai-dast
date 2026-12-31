"""Which agent recorded a verdict, and which logged probes stand behind it.

Derived from the activity trail and the recorded verdicts; nothing here is written.
"""

from __future__ import annotations

import collections
import os
from dataclasses import dataclass

from dastlib import kernel as kernel_mod, run_folder
from dastlib.findings import check_publication as check_publication_mod
from dastlib.reporting.command_display import EngineSubcommand, engine_invocations
from dastlib.run import activity_writer as activity_writer_mod
from dastlib.scenarios import base as scenarios_base, registry as scenarios_registry


def _engine_check_argument_lists(command):
    """The arguments of every `dast check` in one logged command, in the order they appear.

    Several, routinely: an agent records a whole asset's verdicts in one Bash call, and reading only the
    first leaves every later verdict in that call unattributable to the agent that took it.
    """
    return [
        arguments for subcommand, arguments in engine_invocations(command) if subcommand == EngineSubcommand.CHECK
    ]


def _option(arguments, name, *, multiword=False):
    assigned = next((argument.partition("=")[2] for argument in arguments if argument.startswith(name + "=")), "")
    if assigned:
        return assigned
    try:
        start = arguments.index(name) + 1
    except ValueError:
        return ""
    if start >= len(arguments):
        return ""
    if not multiword:
        return arguments[start]
    end = next((index for index in range(start, len(arguments)) if arguments[index].startswith("--")), len(arguments))
    return " ".join(arguments[start:end])


@dataclass(frozen=True)
class AgentIndex:
    """Who ran what in a run's activity log: the agent of each sequence, each agent's and each job's probes, and
    each agent's `dast check` commands; and who recorded each verdict."""

    seq_agent: dict[int, str]
    agent_probes: dict[str, list[int]]
    job_probes: dict[str, list[int]]
    verdict_authors: dict[str, tuple[str, ...]]
    checkcalls: list[tuple[str, str]]
    #: Whether the log attributes rows to agents at all; a log that does not cannot name a recorder.
    has_agent: bool


def agent_index(runs_dir, run_id) -> AgentIndex:
    """Map activity sequences to agents, probe sequences, per-job probe sequences, and check commands."""
    activity_log_path = run_folder.activity_log_file(runs_dir, run_id)
    sequence_to_agent = {}
    agent_probe_sequences = {}
    job_probe_sequences = {}
    agent_check_commands = []
    has_agent_ids = False
    if os.path.exists(activity_log_path):
        for activity_row, _line in kernel_mod.jsonl_rows(activity_log_path):
            if activity_row is None or not activity_writer_mod.executed(activity_row):
                continue
            if "agent" in activity_row:
                has_agent_ids = True
            agent_id = activity_row.get("agent") or ""
            sequence_number = activity_row.get("seq")
            command = activity_row.get("command", "")
            if sequence_number is not None:
                sequence_to_agent[sequence_number] = agent_id
            invocations = engine_invocations(command)
            if any(subcommand == EngineSubcommand.CHECK for subcommand, _arguments in invocations):
                agent_check_commands.append((agent_id, command))
            elif not invocations and sequence_number is not None:
                agent_probe_sequences.setdefault(agent_id, []).append(sequence_number)
                if job_id := activity_row.get("job_id"):
                    job_probe_sequences.setdefault(job_id, []).append(sequence_number)
    return AgentIndex(
        seq_agent=sequence_to_agent,
        agent_probes=agent_probe_sequences,
        job_probes=job_probe_sequences,
        verdict_authors=_verdict_authors(runs_dir, run_id),
        checkcalls=agent_check_commands,
        has_agent=has_agent_ids,
    )


def verdict_assets(rows, *, target_spec, workspace_dir):
    """Which asset each `(recorded_target, check_id)` row names, keyed by that pair.

    The target's own scenario answers, reached through the registry — this module decides nothing. A scenario
    that answers `""` for every row is stating that its verdicts name a component rather than a host, which is
    what keeps the asset path inert for it: deciding here instead would hand such a run the host out of its own
    recorded URL and credit every verdict with any probe of the single host it tests.

    `{}` for a run with no resolvable spec, so every row falls to the agent path rather than to a guess.
    """
    if target_spec is None:
        return {}
    pairs = [((recorded_target or ""), (check_id or "")) for recorded_target, check_id in rows]
    scenario = scenarios_registry.scenario_for(target_spec)
    assets = scenario.finding_assets(
        target_spec,
        workspace_dir=workspace_dir,
        findings=[
            scenarios_base.RecordedFinding(recorded_target=recorded_target, check_id=check_id)
            for recorded_target, check_id in pairs
        ],
    )
    return {pair: asset for pair, asset in zip(pairs, assets, strict=True) if asset}


def _verdict_authors(runs_dir, run_id):
    """`verdict id -> who recorded it`, the latest revision first."""
    results = check_publication_mod.projected_recorded_results(runs_dir, run_id)
    return {
        row.identity: (row.publication.author, *(revision.author for revision in reversed(row.publication.history)))
        for row in results.rows if row.publication is not None
    }


def verdict_evidence_seqs(verdict_id, item, agent_index_payload):
    """The probes behind one verdict: those of the latest job that recorded it and probed, else its recording
    agent's, for a session that worked outside the ledger."""
    probes = agent_index_payload.job_probes
    author = next((name for name in agent_index_payload.verdict_authors.get(verdict_id, ()) if name in probes), "")
    return probes[author] if author else verdict_agent_seqs(item, agent_index_payload)


def verdict_recording_agent(item, agent_index_payload):
    """The agent whose logged `dast check` recorded this verdict, or `""`.

    Read separately from the verdict's evidence: a later job may have revised the verdict and probed for it.
    """
    if not agent_index_payload.has_agent:
        return ""
    return next(
        (
            agent_id
            for agent_id, command in agent_index_payload.checkcalls
            for arguments in _engine_check_argument_lists(command)
            if item and _option(arguments, "--item", multiword=True) == item
        ),
        "",
    )


def verdict_agent_seqs(item, agent_index_payload):
    """Return probe sequences for the agent that recorded the verdict."""
    recorder = verdict_recording_agent(item, agent_index_payload)
    return agent_index_payload.agent_probes.get(recorder, []) if recorder else []


def agent_labels(agent_index_payload):
    """Derive stable, human-readable labels from each agent's recorded check IDs."""
    check_ids_by_agent = {}
    for agent_id, command in agent_index_payload.checkcalls:
        for arguments in _engine_check_argument_lists(command):
            check_id = _option(arguments, "--check-id")
            if check_id:
                check_ids_by_agent.setdefault(agent_id, []).append(check_id)
    labels = {}
    for agent_id, check_ids in check_ids_by_agent.items():
        real_check_ids = sorted(set(check_ids))
        if len(real_check_ids) == 1:
            labels[agent_id] = real_check_ids[0]
        elif real_check_ids:
            labels[agent_id] = real_check_ids[0] + f" +{len(real_check_ids) - 1}"
        elif len(agent_index_payload.agent_probes.get(agent_id, [])) > 12:
            labels[agent_id] = "discovery"
        else:
            labels[agent_id] = "extras"
    for agent_id in agent_index_payload.agent_probes:
        labels.setdefault(agent_id, "orchestrator")
    return labels


def agent_summary(activities):
    counts = collections.Counter((activity.get("agent_label") or "(unattributed)") for activity in activities)
    return sorted(({"label": label, "count": count} for label, count in counts.items()), key=lambda row: -row["count"])
