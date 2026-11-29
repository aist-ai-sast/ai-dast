"""Read a run's command trail: the rows an agent cites as evidence.

The trail is written by the PostToolUse hook and the subagent ingest, and read back to answer one question —
"what did command N actually do" — when a verdict cites `evidence_seqs`. Without a query for it, a caller
loads a file that reaches megabytes to reach a handful of rows.
"""

from __future__ import annotations

import json
import os
import sys

from dastlib import kernel as kernel_mod, run_folder


def rows(runs_dir, run_id):
    """Every readable row of the run's trail, oldest first, skipping any the writer left truncated."""
    path = run_folder.activity_log_file(runs_dir, run_id)
    if not os.path.exists(path):
        return None
    return [row for row, _line in kernel_mod.jsonl_rows(path) if row is not None]


#: Characters that surround a sequence number in the form a caller copies it from — `evidence_seqs` is JSON,
#: so the value pasted is routinely `[222, 340]`.
_SEQ_SURROUND = "[](){}, \t\n"


def _wanted_sequences(raw):
    """The `--seq` argument as a set of sequence numbers, ignoring anything that is not one."""
    tokens = (token.strip(_SEQ_SURROUND) for token in str(raw or "").replace(",", " ").split())
    return {int(token) for token in tokens if token.isdecimal()}


#: The fields that answer "what did command N do". `out_sha1` is among them because a report cites it as the
#: integrity handle for the output it quotes; the rest of a row is bulk the caller already has, since a
#: `command` is routinely a multi-kilobyte heredoc the agent wrote itself and `evidence_file` names where the
#: full output lives.
_ANSWER_FIELDS = ("seq", "ts", "tool", "agent", "exit_code", "output_signals", "out_bytes",
                  "out_sha1", "evidence_file")


def _looks_failed(record):
    """Whether this row is one a caller asking "what failed" wants.

    Two answers, because the trail carries two kinds of evidence and only one of them is reliable. A
    non-zero `exit_code` is definitive but almost never present: the Bash tool response supplies none, so
    the field is null in the overwhelming majority of rows. A recorded failure signature is the other half
    — a tool that answered `command not found` or `No such option` ran and did nothing, which is exactly
    what this filter exists to surface and what an exit-code-only test cannot see.
    """
    return bool(record.get("exit_code")) or bool(record.get("output_signals"))


#: How much of the two free-form fields one row carries. Bounded rather than dropped: the first line of a
#: command identifies it, and the tail of its output is what a verdict cites.
_COMMAND_CHARS = 300
_TAIL_CHARS = 600


#: `kernel` owns the one implementation of this bound.
_clipped = kernel_mod.one_line


def _answer(record):
    """One row as the fields a caller asked for, with the free-form two bounded."""
    answer = {field: record.get(field) for field in _ANSWER_FIELDS if record.get(field) is not None}
    answer["command"] = _clipped(record.get("command"), _COMMAND_CHARS)
    answer["out_tail"] = _clipped(record.get("out_tail"), _TAIL_CHARS)
    return answer


def cmd_activity(args, *, runs_dir):
    """The run's trail rows, one JSON object per line — narrowed by sequence, tool, or outcome.

    Prints the fields that answer the question, not the stored row: `--full` gives the row whole, for a
    caller that needs the command text it did not write.

    Refuses with 3 when the trail is absent, and when `--seq` was given but held no sequence number, for the
    reason `recorded` refuses: a caller citing evidence that reads "could not open" as "no such command"
    cites nothing and cannot tell that it did.
    """
    found = rows(runs_dir, args.run_id)
    if found is None:
        print(f"activity: no trail at {run_folder.activity_log_file(runs_dir, args.run_id)}", file=sys.stderr)
        return 3
    asked = str(getattr(args, "seq", "") or "").strip()
    wanted = _wanted_sequences(asked)
    if asked and not wanted:
        # Not answered as "no filter": that prints the whole trail, which is the megabyte dump this query
        # exists to avoid, and its stderr count reads the same as a legitimate answer.
        print(f"activity: no sequence number in --seq {asked!r}", file=sys.stderr)
        return 3
    tool = (getattr(args, "tool", "") or "").strip()
    failed_only = bool(getattr(args, "failed", False))
    shown = 0
    for record in found:
        if wanted and record.get("seq") not in wanted:
            continue
        if tool and (record.get("tool") or "") != tool:
            continue
        if failed_only and not _looks_failed(record):
            continue
        print(json.dumps(record if getattr(args, "full", False) else _answer(record), sort_keys=True))
        shown += 1
    # Printed to stderr so the rows stay a clean JSON stream on stdout, and named so a caller whose
    # sequence numbers matched nothing can tell that from a trail that holds nothing.
    print(f"activity: {shown} of {len(found)} row(s)", file=sys.stderr)
    return 0
