"""The single crash-safe writer for a run's append-only command trail."""

from __future__ import annotations

import dataclasses
import fcntl
import hashlib
import json
import os
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from dastlib import kernel as kernel_mod, message_blocks, run_folder

#: Output substrings that mean a tool refused to do its work, paired with the name recorded for the match.
#: Matches are signals for later judgement, not verdicts; quoted output can also match.
TOOL_FAILURE_SIGNATURES = (
    ("command not found", "binary-absent"),
    ("No such file or directory", "path-absent"),
    ("Error: No such option", "wrong-tool-on-path"),
    ("Unable to obtain driver", "browser-driver-absent"),
    ("Connection closed while reading from the driver", "browser-driver-broken"),
    ("ModuleNotFoundError", "python-module-absent"),
    ("before using this command", "tool-unconfigured"),
    ("You are not logged into", "tool-unauthenticated"),
    ("Unmet dependencies", "package-manager-blocked"),
)


def output_signals(text: str) -> tuple[str, ...]:
    """The failure-signature names present in one command's captured output, in declaration order."""
    return tuple(name for signature, name in TOOL_FAILURE_SIGNATURES if signature in (text or ""))


#: How much of a command's captured output the trail keeps, and how wide the digest that cites it is.
#: Policy rather than algorithm: the full output lives in the evidence file the row points at, and the
#: row carries only enough to recognise it in a query.
OUT_TAIL_CHARS = 600
OUT_SHA1_CHARS = 12


class ActivitySource(StrEnum):
    """Which capture path recorded a trail row. The live hook leaves the field empty."""

    LIVE_HOOK = ""
    HOST_OPERATION = "host-operation"
    TRANSCRIPT_RECONCILIATION = "transcript-reconciliation"
    #: A call the pre-tool guard refused, recorded so the trail accounts for it: it never ran, so it is
    #: neither a probe nor evidence.
    REFUSED_BEFORE_EXECUTION = "refused-before-execution"


def executed(row) -> bool:
    """Whether a stored trail row records a command that actually ran."""
    return str((row or {}).get("source") or "") != ActivitySource.REFUSED_BEFORE_EXECUTION


#: `executed` over the indexed `activity` table, for a query that must count only commands that ran.
EXECUTED_SQL = f"source <> '{ActivitySource.REFUSED_BEFORE_EXECUTION.value}'"


@dataclass(frozen=True, slots=True)
class ActivityRow:
    """One command this run performed, as the trail records it.

    The trail has three capture paths — the live hook, the transcript reconciler and the host
    operation runner. Every field is declared here and `published()` derives the size, digest and
    tail of the captured output, so a row's shape cannot depend on which path recorded it.
    `output` is the redacted text: this writer never redacts, and a caller that hands it raw output
    publishes raw output.
    """

    command: str = ""
    output: str = ""
    ts: str = ""
    tool: str = message_blocks.ToolName.BASH
    tool_use_id: str = ""
    session: str = ""
    agent: str = ""
    agent_type: str = ""
    job_id: str = ""
    attempt: int = 0
    phase: str = ""
    description: str = ""
    redaction: str = ""
    #: The exit status the harness reported: a number, or its own reading of the result when it gives none.
    exit_code: int | str | None = None
    #: The call failed, as the platform or the host that ran it reported. The platform gives no `exit_code` then.
    failed: bool = False
    #: The kernel killed a process for memory that no earlier row of this agent shows; calls that end together may
    #: both show it. It may have been a neighbouring session's, so it is a fact beside the command and never a
    #: failure signal of it.
    memory_killed: bool = False
    source: ActivitySource = ActivitySource.LIVE_HOOK

    def published(self) -> dict[str, Any]:
        """The row as the trail stores it: every field but `output`, plus the size, digest and tail
        derived from it. `append` adds the sequence, the evidence path and the failure signals."""
        stored = dataclasses.asdict(self)
        captured = stored.pop("output").encode("utf-8", "ignore")
        return stored | {
            "out_bytes": len(captured),
            "out_sha1": hashlib.sha1(captured).hexdigest()[:OUT_SHA1_CHARS],
            "out_tail": self.output[-OUT_TAIL_CHARS:],
        }


@dataclass(frozen=True, slots=True)
class ActivityEvidence:
    """Who produced one stored trail row: the job, its attempt and the phase it ran in.

    The one reader of those three fields, so every caller judges "is this row that attempt's" alike.
    `attempt` is the number `ActivityRow` stores, or `None` for a row holding anything else, which is
    then no attempt's evidence.
    """

    job_id: str
    attempt: int | None
    phase: str

    @classmethod
    def of(cls, row: dict[str, Any]) -> ActivityEvidence:
        attempt = row.get("attempt")
        return cls(
            job_id=str(row.get("job_id") or ""),
            attempt=attempt if type(attempt) is int else None,
            phase=str(row.get("phase") or ""),
        )


@dataclass(frozen=True, slots=True)
class ActivityAlert:
    """What one stored trail row gives an operator's log line."""

    seq: int
    job_id: str
    description: str
    signals: tuple[str, ...]
    memory_killed: bool

    @classmethod
    def of(cls, row: dict[str, Any]) -> ActivityAlert:
        seq = row.get("seq")
        return cls(
            seq=seq if type(seq) is int else 0,
            job_id=str(row.get("job_id") or ""),
            description=str(row.get("description") or ""),
            signals=tuple(row.get("output_signals") or ()),
            memory_killed=bool(row.get("memory_killed")),
        )


@dataclass(frozen=True)
class AppendResult:
    appended: bool
    seq: int = 0
    corruption_ref: str = ""
    #: What `output_signals` found in this row's captured output, so the caller can tell its agent.
    signals: tuple[str, ...] = ()


def _complete_prefix(path: str) -> tuple[list[dict[str, Any]], bytes]:
    """Return valid complete rows and the suffix that must be reconciled from transcript."""
    if not os.path.exists(path):
        return [], b""
    with open(path, "rb") as handle:
        raw = handle.read()
    complete_length = len(raw) if not raw or raw.endswith(b"\n") else raw.rfind(b"\n") + 1
    complete, suffix = raw[:complete_length], raw[complete_length:]
    rows: list[dict[str, Any]] = []
    offset = 0
    for line in complete.splitlines(keepends=True):
        try:
            row = json.loads(line)
        except (TypeError, ValueError):
            suffix = complete[offset:] + suffix
            break
        if not isinstance(row, dict) or not isinstance(row.get("seq"), int):
            suffix = complete[offset:] + suffix
            break
        rows.append(row)
        offset += len(line)
    return rows, suffix


def _is_duplicate(rows: list[dict[str, Any]], record: ActivityRow) -> bool:
    session, tool_use_id = record.session, record.tool_use_id
    if not session or not tool_use_id:
        return False
    return any(
        str(row.get("session") or "") == session and str(row.get("tool_use_id") or "") == tool_use_id for row in rows
    )


def append(
    runs_dir: str,
    run_id: str,
    record: ActivityRow,
    *,
    evidence_text: str | None,
) -> AppendResult:
    """Write evidence first, then publish exactly one fsynced activity row under the activity lock."""
    runs_root = os.path.abspath(runs_dir)
    run_dir = os.path.abspath(run_folder.run_dir(runs_root, run_id))
    try:
        contained = os.path.commonpath((runs_root, run_dir)) == runs_root
    except ValueError:
        contained = False
    if not run_id or not contained or run_dir == runs_root or not os.path.isdir(run_dir):
        return AppendResult(False)
    log_path = run_folder.activity_log_file(runs_root, run_id)
    lock_path = run_folder.activity_lock_file(runs_root, run_id)
    os.makedirs(run_folder.auto_evidence_dir(runs_root, run_id), exist_ok=True)
    corruption_ref = ""
    with open(lock_path, "w", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        rows, corrupt_suffix = _complete_prefix(log_path)
        if corrupt_suffix:
            digest = hashlib.sha256(corrupt_suffix).hexdigest()[:16]
            corruption_ref = os.path.join("artifacts", f"activity-corrupt-tail-{digest}.txt")
            corruption_path = os.path.join(run_dir, corruption_ref)
            os.makedirs(os.path.dirname(corruption_path), exist_ok=True)
            kernel_mod.atomic_write(
                corruption_path,
                corrupt_suffix.decode("utf-8", errors="replace"),
            )
            # Preserve the original bytes of every valid row rather than reserializing them.
            with open(log_path, "rb+") as trail:
                raw = trail.read()
                valid_length = len(raw) - len(corrupt_suffix)
                trail.seek(valid_length)
                trail.truncate()
                trail.flush()
                os.fsync(trail.fileno())
        if _is_duplicate(rows, record):
            return AppendResult(False, corruption_ref=corruption_ref)
        seq = int(rows[-1]["seq"]) + 1 if rows else 1
        published = record.published()
        published["seq"] = seq
        evidence_rel: str | None = None
        if evidence_text is not None:
            evidence_rel = os.path.join("evidence", "auto", f"{seq:04d}.txt")
            kernel_mod.atomic_write(os.path.join(run_dir, evidence_rel), evidence_text)
        published["evidence_file"] = evidence_rel
        # Derived here rather than by each caller: every capture path writing this trail must produce
        # the same row, and a field one of them stamps is a shape that depends on which path recorded
        # the command.
        signals = output_signals(evidence_text or "")
        published["output_signals"] = list(signals)
        with open(log_path, "a", encoding="utf-8") as trail:
            trail.write(json.dumps(published) + "\n")
            trail.flush()
            os.fsync(trail.fileno())
        return AppendResult(True, seq=seq, corruption_ref=corruption_ref, signals=signals)
