"""What a run has produced: whether an artifact is there, and how much is in it.

One question, one answer — the alternative is a listing of the run folder per asker, whose output is set by
what the folder happens to hold rather than by what was asked. `run_folder.RUN_ARTIFACTS` is the inventory.
"""

from __future__ import annotations

import json
import os
import sys

from dastlib import run_folder

#: What a row means by `rows`: one line, or one element of a list. A mapping is not counted — its length is
#: its number of keys, which is not what a caller asking "how many verdicts" means.
_COUNTED_KINDS = (run_folder.ArtifactKind.JSONL, run_folder.ArtifactKind.JSON)


def _rows_in(path, kind):
    """How many rows the artifact holds. `None` says it could not be read, which is not the same as zero."""
    if kind not in _COUNTED_KINDS:
        return None
    try:
        if kind == run_folder.ArtifactKind.JSONL:
            with open(path, encoding="utf-8", errors="replace") as handle:
                return sum(1 for line in handle if line.strip())
        with open(path, encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, ValueError):
        return None
    return len(payload) if isinstance(payload, list) else None


def _files_in(path, kind):
    """How many files the directory holds — its top level, or recursively where the kind says so."""
    try:
        return len([name for name in os.listdir(path) if not name.startswith(".")])
    except OSError:
        return None


def _describe(runs_dir, run_id, entry):
    """One artifact as the answer to "is it there, and how much is in it"."""
    path = entry.path(runs_dir, run_id)
    answer = {"artifact": entry.name, "present": os.path.exists(path)}
    if not answer["present"]:
        return answer
    if entry.kind == run_folder.ArtifactKind.DIR:
        answer["files"] = _files_in(path, entry.kind)
        return answer
    try:
        answer["bytes"] = os.path.getsize(path)
    except OSError:
        # This query runs while other agents write the folder, so an artifact can be replaced between the
        # existence check and this one. Answered as unreadable rather than raised: a traceback tells the
        # caller nothing about the artifact it asked after.
        answer["bytes"] = None
    if entry.kind in _COUNTED_KINDS:
        # Emitted even as `null`, because "present but unreadable" is a third answer: a caller checking that
        # the artifact it owed has landed must not read a half-written one as landed.
        answer["rows"] = _rows_in(path, entry.kind)
    if entry.content_query:
        # One word, not a sentence: this answer is read to decide a next step, and the rule behind the flag
        # is stated once, in `monthly-dast`'s run-artifact rule.
        answer["queried"] = True
    return answer


def cmd_run_files(a, *, layout):
    """What this run has produced, one JSON object per artifact.

    Answers the three questions a listing was being written for: what the run holds, whether the artifact a
    step is waiting on has appeared, and whether the one a step just wrote landed. `--name` narrows to one.

    Refuses with 3 when the run folder is absent, as the other run queries do: "the folder is not there" and
    "the run produced nothing" are different answers, and a step that reads the second for the first waits
    for an artifact no one is writing.
    """
    folder = run_folder.run_dir(layout.runs_dir, a.run_id)
    if not os.path.isdir(folder):
        print(f"run-files: no run folder at {folder}", file=sys.stderr)
        return 3
    if not os.access(folder, os.R_OK | os.X_OK):
        # A gateway-launched run's folder belongs to the gateway's user, so an operator asking about one
        # meets this. Refused rather than answered, because every artifact would read as absent.
        print(f"run-files: cannot read {folder}", file=sys.stderr)
        return 3
    wanted = (getattr(a, "name", "") or "").strip()
    shown = 0
    present = 0
    for entry in run_folder.RUN_ARTIFACTS:
        if wanted and entry.name != wanted and entry.name.rstrip("/") != wanted.rstrip("/"):
            continue
        answer = _describe(layout.runs_dir, a.run_id, entry)
        present += 1 if answer["present"] else 0
        print(json.dumps(answer, sort_keys=True))
        shown += 1
    if wanted and not shown:
        print(f"run-files: no artifact named {wanted!r} — omit --name to list them", file=sys.stderr)
        return 3
    # On stderr, so the rows stay a clean JSON stream: the tally is what tells a caller "the run has barely
    # started" apart from "my --name matched one absent artifact".
    print(f"run-files: {present} of {shown} present in {a.run_id}", file=sys.stderr)
    return 0
