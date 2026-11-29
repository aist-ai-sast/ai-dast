"""Derive which of the target's assets each logged command visited, once per run, for `dast audit`.

The audit, the run report and the decision trace all need that answer, and deriving it three times from the
command's text is the defect this retires: every way a host name hides in a command that is not the asset is a
case a text search gets wrong, and the list of those cases does not end. Asked once here, of the target's own
scenario, and recorded beside the trail for all three to look up.

Once per run, not once per command, and after the trail is complete. Both matter. The trail has two writers —
the activity hook and the subagent ingest — and a pass over the finished trail sees every row whichever one
wrote it. And a network run assembles its asset pool AS it probes, so a command annotated at the moment it ran
would be judged against a pool that did not yet hold what discovery was about to find; the pass sees the pool
the run actually ended up with.

The trail itself is never rewritten. It records what happened; this records an answer derived from it, and the
two stay separable, because a derived value a reader cannot tell from a recorded one is one nobody can check.
"""

from __future__ import annotations

import fcntl
import json
import os

from dastlib import kernel as kernel_mod, run_folder
from dastlib.scenarios import registry as scenarios_registry


def _logged_commands(runs_dir, run_id):
    """`(seq, command)` for every logged row, in log order, skipping rows with no seq."""
    path = run_folder.activity_log_file(runs_dir, run_id)
    rows = []
    if not os.path.exists(path):
        return rows
    for row, _line in kernel_mod.jsonl_rows(path):
        if row is None:
            continue
        sequence_number = row.get("seq")
        if sequence_number is not None:
            rows.append((sequence_number, row.get("command", "") or ""))
    return rows


def annotate_run(run_id, *, runs_dir, load_spec, workspace_dir, target_spec=None):
    """Write this run's asset annotation, returning (rows written, distinct assets named, error or "").

    `target_spec` when the caller already resolved one — the audit honours a `--target` override, and resolving
    again here from `snapshot/baseline.json` would annotate a run against a different target than the audit's own
    gates use, which reads downstream as un-probed checks.

    Every logged row is annotated, not only the ones a reader will consult: which rows count as probes is the
    consumer's question, and answering it here would bake one consumer's rule into the artifact.
    """
    if target_spec is None:
        target_name = run_folder.meta(runs_dir, run_id).get("target") or ""
        target_spec = load_spec(target_name) if (load_spec and target_name) else None
    if target_spec is None:
        return 0, 0, ""
    scenario = scenarios_registry.resolve(scenarios_registry.scenario_type_for(target_spec.to_dict()))
    try:
        return _derive(run_id, scenario, target_spec, runs_dir=runs_dir, workspace_dir=workspace_dir)
    except OSError as error:
        # A run folder this caller can read but not write is ordinary: `runs/` holds folders the gateway created
        # under its own uid. The audit's other write into a run folder degrades the same way rather than
        # aborting, because a missing annotation costs a verdict its asset evidence while a raised error costs
        # the whole run its audit — and with it the delivery of every finding the run did confirm.
        return 0, 0, str(error)


def _derive(run_id, scenario, target_spec, *, runs_dir, workspace_dir):
    # The trail's lock covers reading it and nothing else. The trail's two appenders hold that lock per command,
    # so deriving under it would block a live hook for the length of a whole run's derivation — and a hook that
    # then exceeds its harness timeout loses its row, which the audit reads as a lost log entry. Nothing but this
    # module writes the annotation, so its write needs no lock of the trail's.
    lock_path = run_folder.activity_lock_file(runs_dir, run_id)
    os.makedirs(os.path.dirname(lock_path), exist_ok=True)
    with open(lock_path, "w") as lock_file:
        fcntl.flock(lock_file, fcntl.LOCK_EX)
        try:
            logged = _logged_commands(runs_dir, run_id)
        finally:
            fcntl.flock(lock_file, fcntl.LOCK_UN)
    if not logged:
        return 0, 0, ""
    named_per_command = scenario.command_assets(
        target_spec, workspace_dir=workspace_dir, command_texts=[command for _seq, command in logged])
    named_assets = set()
    lines = []
    for (sequence_number, _command), assets in zip(logged, named_per_command, strict=True):
        named_assets.update(assets)
        lines.append(json.dumps({"seq": sequence_number, "assets": list(assets)}))
    # Replaced whole rather than appended, and atomically: this derives one answer per logged row from the whole
    # trail, so appending would leave two for every row and double the seqs credited to an asset — and its
    # readers take no lock, so a reader landing mid-write would see a prefix and read the missing rows as
    # commands that visited nothing.
    path = run_folder.command_assets_file(runs_dir, run_id)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    kernel_mod.atomic_write(path, "\n".join(lines) + "\n")
    return len(lines), len(named_assets), ""
