"""Operational audit commands for reconciliation, canaries, and engine self-test."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import shutil
import sys
from enum import StrEnum

from dastlib import current_run as current_run_mod, run_folder
from dastlib.findings.transcript_reconciliation import (
    TranscriptReconciliation as TranscriptReconciliation,
    transcript_reconciliation,
)
from dastlib.store import sync_runtime as sync_runtime_mod


class CanaryHalf(StrEnum):
    """Which half of the logging canary one `canary-selfcheck` call performs."""

    ARM = "arm"
    VERIFY = "verify"


def cmd_reconcile(args, *, runs_dir, history_db):
    reconciliation = transcript_reconciliation(runs_dir, args.run_id)
    db_connection = history_db.connect()
    logger_count = db_connection.execute("SELECT COUNT(*) FROM activity WHERE run_id=?", (args.run_id,)).fetchone()[0]
    db_connection.close()
    print(
        f"reconcile {args.run_id}: logger={logger_count}, "
        f"transcript={reconciliation.calls if reconciliation.countable else 'n/a'}"
    )
    if reconciliation.unreadable:
        # This command's whole question is log integrity, and a transcript it could not read is one the
        # log was never checked against. Answering OK here would report the log intact on evidence that
        # was prevented from checking it.
        print(
            f"  UNREADABLE: {reconciliation.unreadable_summary()} — the log was not checked against "
            f"it.{reconciliation.counted_clause()}"
        )
        sys.exit(1)
    if reconciliation.countable and reconciliation.calls != logger_count:
        print(f"  MISMATCH: {abs(reconciliation.calls - logger_count)} action(s) differ — logging degraded.")
        sys.exit(1)
    if reconciliation.unwritten:
        # Non-fatal, and said anyway: this command's whole question is log integrity, so a session the
        # platform wrote no transcript for is something it must name rather than fold into its OK.
        print(f"  NO TRANSCRIPT WRITTEN: {reconciliation.unwritten_summary()} — nothing to reconcile.")
    print("  OK (or no transcript registered).")


def cmd_canary(args, *, runs_dir):
    """Verify the logging pipeline is live for the specified run."""
    activity_log_path = run_folder.activity_log_file(runs_dir, args.run_id)
    if os.path.exists(activity_log_path):
        with open(activity_log_path) as activity_log_file:
            found_token = any(args.token in line for line in activity_log_file)
    else:
        found_token = False
    if found_token:
        print("CANARY OK: token captured by logger — pipeline live.")
        return
    print(f"CANARY FAIL: token '{args.token}' not in {activity_log_path}. Logging pipeline is broken — ABORT the run.")
    sys.exit(3)


def canary_selfcheck_marker_path(runs_dir, run_id):
    """Where the armed half of the canary records itself. Public because the workflow dispatcher reads it
    as the arming stage's postcondition."""
    return run_folder.run_file(runs_dir, run_id, ".canary_selfcheck_armed")


def cmd_canary_selfcheck(args, *, runs_dir):
    """Self-contained replacement for the manual echo+canary dance — no token to invent or
    repeat. Run the SAME command twice, in two SEPARATE tool calls (the PostToolUse hook logs
    a Bash call only after it completes, so a single call can never observe its own logged
    effect — this is a hook-timing constraint no amount of engine cleverness removes).
    The first call arms; the second call checks activity.jsonl for the first call's own
    logged command text and reports OK/FAIL, aborting the run on FAIL exactly like `canary`.

    `--half arm|verify` says WHICH half this call is, rather than inferring it from the marker. A driven
    run needs that: a verify that failed leaves nothing armed, and the retry would otherwise arm again and
    answer nothing — the run then alternates between arming and failing for ever.

    `--expect` is the command text the second call looks for, because the caller whose call was logged is
    not always this command: a dispatcher-driven run performs the two halves inside two `workflow-next`
    calls, and what the hook logged is that command line. Default: this command's own name.
    """
    run_id = args.run_id
    expected = getattr(args, "expect", "") or "canary-selfcheck"
    half = getattr(args, "half", "") or ""
    marker_path = canary_selfcheck_marker_path(runs_dir, run_id)
    activity_log_path = run_folder.activity_log_file(runs_dir, run_id)
    if half == CanaryHalf.ARM or (not half and not os.path.exists(marker_path)):
        os.makedirs(os.path.dirname(marker_path), exist_ok=True)
        open(marker_path, "w", encoding="utf-8").close()
        print(
            "CANARY-SELFCHECK ARMED. Run `dast canary-selfcheck "
            f"{run_id}` again, in a SEPARATE tool call, to verify the logging pipeline is live."
        )
        return
    found = False
    if os.path.exists(activity_log_path):
        with open(activity_log_path, encoding="utf-8") as activity_log_file:
            found = any(expected in line for line in activity_log_file)
    if found:
        # Removed only on the answer, so a FAILED verify leaves the run armed: a driven run retries this
        # half, and a retry that re-armed instead would answer nothing and never settle.
        if os.path.exists(marker_path):
            os.remove(marker_path)
        print("CANARY-SELFCHECK OK: logging pipeline is live.")
        return
    print(
        f"CANARY-SELFCHECK FAIL: no {expected} command found in activity.jsonl — "
        "logging pipeline is dead. ABORT the run."
    )
    sys.exit(3)


def _activity_logger_module(engine_dir):
    module_path = os.path.join(engine_dir, "activity_logger.py")
    activity_logger_spec = importlib.util.spec_from_file_location("al", module_path)
    activity_logger_module = importlib.util.module_from_spec(activity_logger_spec)
    activity_logger_spec.loader.exec_module(activity_logger_module)
    return activity_logger_module


def _with_stdin(payload_text, fn):
    original_stdin = sys.stdin
    try:
        sys.stdin = io.StringIO(payload_text)
        fn()
    finally:
        sys.stdin = original_stdin


def _line_count(path):
    with open(path) as f:
        return sum(1 for _ in f)


def selftest_ignores_nonbash(runs_dir, activity_logger_module):
    """Whether a non-Bash tool leaves the run's log alone.

    Runs inside `cmd_selftest`'s armed block, so the pointer is already the one the hook resolves. That
    matters for what this returns rather than for tidiness: it asserts that nothing was logged, so if the
    armed pointer is not the one the hook reads, nothing is logged whatever the tool and this passes
    vacuously.
    """
    activity_log_path = run_folder.activity_log_file(runs_dir, "_selftest")
    before_exists = os.path.exists(activity_log_path)
    before_count = _line_count(activity_log_path) if before_exists else 0
    _with_stdin(
        json.dumps({"tool_name": "Read", "tool_input": {}, "tool_response": ""}),
        activity_logger_module.main,
    )
    after_count = _line_count(activity_log_path) if os.path.exists(activity_log_path) else 0
    return after_count == before_count


def cmd_selftest(_args, *, runs_dir, history_dir, engine_dir, settings):
    """The engine's own invariants before a run does any work: the activity logger, and this host.

    `engine_dir` is where `activity_logger.py` sits, which is beside the engine's entry point rather than
    in this package — the caller supplies it because a module may not resolve a location for itself.
    The host rows come from `sync_runtime`, which owns what the durable push walks and what it skips.
    """
    # Answered and printed before the logger section arms anything: arming opens a file inside
    # `history_dir`, so on a host whose resolved tree does not exist that raises — and the row saying
    # exactly that would never reach the operator.
    host_rows = sync_runtime_mod.durable_push_readiness(settings)
    for label, passed, detail in host_rows:
        suffix = f" — {detail}" if detail and not passed else ""
        print(f"  [{'PASS' if passed else 'FAIL'}] {label}{suffix}")

    run_id = "_selftest"
    run_dir = os.path.join(runs_dir, run_id)
    if os.path.isdir(run_dir):
        shutil.rmtree(run_dir)

    # Arm through `current_run`, because the hook reads through it: a session id is present whenever the
    # engine runs inside a session, and the hook then resolves a session-scoped pointer no hand-written
    # global file sets. A check that arms the wrong pointer reports FAIL on every line, which is
    # indistinguishable from the disagreement it exists to detect. `temporarily_armed` puts both pointers
    # back — including on the way out of an exception, so a raise here cannot leave a live run disarmed or
    # this session armed onto a throwaway.
    activity_logger_module = _activity_logger_module(engine_dir)
    event_payload = {
        "tool_name": "Bash",
        "tool_input": {"command": "echo SELFTEST-XYZ", "description": "t"},
        "tool_response": {"stdout": "SELFTEST-XYZ", "stderr": ""},
        "transcript_path": "/nonexistent",
    }
    activity_log_path = run_folder.activity_log_file(runs_dir, run_id)
    try:
        with current_run_mod.temporarily_armed(history_dir, run_id):
            _with_stdin(json.dumps(event_payload), activity_logger_module.main)
            log_exists = os.path.exists(activity_log_path)
            if log_exists:
                with open(activity_log_path) as activity_log_file:
                    first_record = json.loads(activity_log_file.readline())
            else:
                first_record = {}
            checks = {
                "log file created": log_exists,
                "command captured": first_record.get("command", "").endswith("echo SELFTEST-XYZ"),
                "evidence file written": bool(first_record.get("evidence_file"))
                and os.path.exists(os.path.join(run_dir, first_record["evidence_file"])),
                "output sha1 present": len(first_record.get("out_sha1", "")) == 12,
                "non-Bash ignored": selftest_ignores_nonbash(runs_dir, activity_logger_module),
            }
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)

    for label, passed in checks.items():
        print(f"  [{'PASS' if passed else 'FAIL'}] {label}")
    sys.exit(0 if all(checks.values()) and all(passed for _label, passed, _detail in host_rows) else 1)
