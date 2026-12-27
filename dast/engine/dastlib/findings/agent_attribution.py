"""Which agent recorded a verdict, and which logged probes stand behind it.

Derived from the activity trail and the recorded verdicts; nothing here is written.
"""

from __future__ import annotations

import collections
import os
from dataclasses import dataclass

from dastlib import kernel as kernel_mod, run_folder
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
    """Who ran what in a run's activity log: the agent of each sequence, each agent's probes, the probes of
    each asset, and each agent's `dast check` commands."""

    seq_agent: dict[int, str]
    agent_probes: dict[str, list[int]]
    asset_probes: dict[str, list[int]]
    checkcalls: list[tuple[str, str]]
    #: Whether the log attributes rows to agents at all; a log that does not cannot name a recorder.
    has_agent: bool


def agent_index(runs_dir, run_id) -> AgentIndex:
    """Map activity sequences to agents, probe sequences, per-asset probe sequences, and check commands."""
    activity_log_path = run_folder.activity_log_file(runs_dir, run_id)
    sequence_to_agent = {}
    agent_probe_sequences = {}
    probe_sequences = set()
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
                probe_sequences.add(sequence_number)
    return AgentIndex(
        seq_agent=sequence_to_agent,
        agent_probes=agent_probe_sequences,
        asset_probes=_asset_probe_sequences(runs_dir, run_id, probe_sequences),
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


def _asset_probe_sequences(runs_dir, run_id, probe_sequences):
    """`asset -> probe seqs`, from the annotation written beside the run's command trail.

    Only probe rows count, the same rows `agent_probes` holds: a `dast check` names its own asset in its
    arguments, and crediting a verdict with the command that recorded it is not evidence of anything.

    A run with no annotation file yields `{}` — the annotation is derived by `dast audit`, so a run read before
    its audit resolves through the recording agent instead, and `dast backfill-assets` writes one for a run
    audited before this existed. Nothing here reads command text: which assets a command named is the scenario's
    answer, settled once per derivation and never re-derived per verdict from the text.
    """
    sequences_by_asset = {}
    path = run_folder.command_assets_file(runs_dir, run_id)
    if not os.path.exists(path):
        return sequences_by_asset
    for row, _line in kernel_mod.jsonl_rows(path):
        if row is None:
            continue
        sequence_number = row.get("seq")
        if sequence_number not in probe_sequences:
            continue
        for asset in row.get("assets") or []:
            sequences_by_asset.setdefault(str(asset).lower(), []).append(sequence_number)
    return sequences_by_asset


def verdict_asset_seqs(asset, agent_index_payload):
    """Probe sequences that visited this asset, as the annotation beside the command trail records it."""
    if not asset:
        return []
    return agent_index_payload.asset_probes.get(asset.lower(), [])


def verdict_evidence_seqs(asset, item, check_id, agent_index_payload):
    """The probe sequences backing one verdict: those naming its asset, else its recording agent's.

    Asset first because the asset comes from a recorded column, so this path cannot be broken by how the
    recording command happened to be written — the agent path reads that command's text, and a wrapped,
    batched or `$var`-built `dast check` is a verdict it cannot attribute. The agent path is not a residue:
    it carries every scenario whose verdicts name a component rather than a host, where `verdict_asset`
    answers `""` for all of them.
    """
    return verdict_asset_seqs(asset, agent_index_payload) or verdict_agent_seqs(item, check_id, agent_index_payload)


def verdict_recording_agent(item, check_id, agent_index_payload):
    """The agent whose logged `dast check` recorded this verdict, or `""`.

    Read separately from the verdict's evidence because the two answer different questions: a verdict is the
    recorder's claim, while the probes backing it may be anyone's — the asset path credits whoever visited the
    asset. Naming the prober as the author of a verdict it did not record is a misattribution a reader has no
    way to see.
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


def verdict_agent_seqs(item, check_id, agent_index_payload):
    """Return probe sequences for the agent that recorded the verdict."""
    recorder = verdict_recording_agent(item, check_id, agent_index_payload)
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
