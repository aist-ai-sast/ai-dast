"""The activity rows a result may cite as evidence, and why a citation proves nothing."""

from __future__ import annotations

import os

from dastlib import kernel as kernel_mod, run_folder
from dastlib.run import activity_writer as activity_writer_mod


def citable(runs_dir, run_id) -> dict[int, activity_writer_mod.ActivityEvidence]:
    """Each activity row whose evidence file exists in the run folder, by its sequence number."""
    folder = run_folder.run_dir(runs_dir, run_id)
    found = {}
    try:
        for row, _line in kernel_mod.jsonl_rows(run_folder.activity_log_file(runs_dir, run_id)):
            if row is None or not isinstance(row.get("seq"), int):
                continue
            evidence = str(row.get("evidence_file") or "")
            if evidence and os.path.isfile(os.path.join(folder, evidence)):
                found[row["seq"]] = activity_writer_mod.ActivityEvidence.of(row)
    except OSError:
        pass
    return found


def fault(cited, available) -> str:
    """Why the cited activity sequences prove nothing, or "" when `available` holds every one of them."""
    if not cited:
        return "cites no activity sequence"
    absent = sorted(set(cited) - set(available))
    return f"cites {absent}, which the activity log holds no evidence for" if absent else ""
